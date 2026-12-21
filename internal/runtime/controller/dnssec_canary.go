//go:build linux

package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/dns"
)

// reconcileDNSSECCanary runs the validation canary on its interval. The
// canary executes every round and the counters/latch stay exact; only the
// logging of repeated identical rounds is rate-limited. Visibility:
//   - state transitions (first sighting, healthy -> failing, entry into and
//     exit from skipped, failing -> healthy) always log one
//     dnssec.canary_checked line;
//   - a failing streak logs its first round and the threshold round at WARN,
//     then at WARN on an exponentially spaced schedule
//     (canaryFailLogSchedule); the rounds in between log at DEBUG;
//   - the threshold crossing emits the dnssec.canary_failed event
//     (E_DNSSEC_CANARY) once per latch and healing emits the shared
//     recovered event;
//   - steady healthy and steady skipped rounds stay silent.
//
// It runs only on the ready path (connected + WAN + kresd up): without
// internet the root chain cannot resolve and the round would false-alarm.
func (c *Controller) reconcileDNSSECCanary(ctx context.Context) []contracts.Event {
	if c.config.Kresd == nil || c.config.DNSSECCanaryAddress == "" {
		return nil
	}
	c.mu.Lock()
	kresd := c.kresd
	exited := c.kresdExited || kresd == nil || boundaryDone(kresd.Done())
	nextRun := c.canaryNextRun
	c.mu.Unlock()
	if exited {
		return nil
	}
	interval := c.config.DNSSECCanaryInterval
	if interval <= 0 {
		interval = dns.DefaultDNSSECCanaryInterval
	}
	now := c.now()
	if !nextRun.IsZero() && now.Before(nextRun) {
		return nil
	}
	query := c.dnssecCanaryQuery
	roundCtx := ctx
	var cancel context.CancelFunc
	if query == nil {
		roundCtx, cancel = context.WithTimeout(ctx, dns.CanaryRoundTimeout)
		defer cancel()
		query = func(qCtx context.Context, addr, name string, qtype uint16) (int, bool, []int, error) {
			perCtx, perCancel := context.WithTimeout(qCtx, dns.CanaryPerQueryBudget)
			defer perCancel()
			return dns.QueryDNSSECWithRetry(perCtx, addr, name, qtype)
		}
	}
	attemptBudget, _ := c.mldsaProofBudgets(interval)
	prove := c.MLDSAProofQuery
	if prove == nil {
		proofName := strings.TrimSpace(c.config.MLDSAProofName)
		prove = func(pCtx context.Context, addr string) (int, bool, []int, error) {
			mldsaCtx, mldsaCancel := context.WithTimeout(pCtx, attemptBudget)
			defer mldsaCancel()
			return dns.QueryMLDSAProofForName(mldsaCtx, addr, proofName)
		}
	}
	names := dns.CanaryNames{Positive: c.config.DNSSECCanaryPositiveName, Negative: c.config.DNSSECCanaryNegativeName}
	res, skipped := dns.RunDNSSECCanary(roundCtx, c.config.DNSSECCanaryAddress, names, query)
	c.mu.Lock()
	proven := c.mldsaProven
	c.mu.Unlock()
	// The ML-DSA leg runs until first success (unless disabled for
	// isolated environments), then retires: steady state costs the two
	// classic queries only. Unreachable answers stay "unchecked" and do
	// not taint classic DNSSEC health; answered-bad feeds the shared alarm
	// path so an ML-DSA regression alarms while classic stays green.
	if !skipped && !proven && !c.config.DisableMLDSAProof {
		c.evalMLDSAProofLeg(ctx, prove, interval, &res)
		c.mu.Lock()
		proven = c.mldsaProven
		c.mu.Unlock()
	}
	return c.applyCanaryRound(ctx, now, interval, skipped, res, proven)
}

func (c *Controller) mldsaProofBudgets(probeInterval time.Duration) (attemptBudget, totalBudget time.Duration) {
	attemptBudget = dns.MLDSAProofTimeout
	if queryTimeout := max(c.config.KresdQueryTimeout, 0); queryTimeout != 0 {
		attemptBudget = queryTimeout + dns.MLDSAProofMargin
	}
	retryBackoff := dns.MLDSAProofRetryBase * time.Duration((1<<uint(dns.MLDSAProofMaxAttempts-1))-1)
	totalBudget = attemptBudget*time.Duration(dns.MLDSAProofMaxAttempts) + retryBackoff
	if probeInterval > 0 {
		// Never exceed the probe interval (leave room for the classic round).
		maxRound := probeInterval - dns.CanaryRoundTimeout
		if maxRound <= 0 {
			maxRound = probeInterval
		}
		totalBudget = min(totalBudget, maxRound)
		attemptBudget = min(attemptBudget, totalBudget)
	}
	return attemptBudget, totalBudget
}

func hasCanaryEDE(ede []int, target int) bool {
	for _, code := range ede {
		if code == target {
			return true
		}
	}
	return false
}

func mldsaUncheckedReason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	return gostLevelError
}

func (c *Controller) evalMLDSAProofLeg(ctx context.Context, prove dns.MLDSAProofQuery, probeInterval time.Duration, res *dns.DNSSECCanaryResult) {
	_, totalBudget := c.mldsaProofBudgets(probeInterval)
	totalCtx, totalCancel := context.WithTimeout(ctx, totalBudget)
	defer totalCancel()

	start := time.Now()
	var (
		rcode    int
		ad       bool
		ede      []int
		perr     error
		attempts int
	)
retryLoop:
	for attempt := range dns.MLDSAProofMaxAttempts {
		if attempt > 0 {
			backoff := dns.MLDSAProofRetryBase << uint(max(attempt-1, 0))
			timer := time.NewTimer(backoff)
			select {
			case <-totalCtx.Done():
				timer.Stop()
				if perr == nil {
					perr = totalCtx.Err()
				}
				break retryLoop
			case <-timer.C:
			}
		}
		attempts++
		rcode, ad, ede, perr = prove(totalCtx, c.config.DNSSECCanaryAddress)
		if perr == nil && (rcode != 2 || !hasCanaryEDE(ede, 22)) {
			break
		}
	}
	durationMS := time.Since(start).Milliseconds()
	proofName := strings.TrimSpace(c.config.MLDSAProofName)
	if proofName == "" {
		proofName = dns.MLDSAProofName
	}

	if perr != nil || (rcode == 2 && hasCanaryEDE(ede, 22)) {
		if errors.Is(perr, context.Canceled) && c.isStopped() {
			return
		}
		reason := "timeout"
		errDetail := "kresd EDE 22 (no reachable authority)"
		if perr != nil {
			reason = mldsaUncheckedReason(perr)
			errDetail = perr.Error()
		}
		c.mu.Lock()
		repeat := c.mldsaUncheckedLogged
		c.mldsaUncheckedLogged = true
		c.mu.Unlock()
		level := slog.LevelWarn
		if repeat {
			level = slog.LevelDebug
		}
		logging.Emit(ctx, c.config.Logger, level, logging.Record{
			Component: logging.ComponentKresd,
			Action:    logging.EventDNSSECMLDSACanaryUnchecked,
			Outcome:   logging.OutcomeUnknown,
			Message:   "ML-DSA-44 DNSSEC canary unchecked",
			Attrs: []slog.Attr{slog.Group("dnssec",
				slog.String("name", proofName),
				slog.String("reason", reason),
				slog.Int("attempts", attempts),
				slog.Int64("duration_ms", durationMS),
				slog.String("error", errDetail),
			)},
		})
		return
	}
	res.MLDSAChecked = true
	if rcode == 0 && ad {
		res.MLDSAOK = true
		c.mu.Lock()
		c.mldsaProven = true
		c.mldsaUncheckedLogged = false
		c.mu.Unlock()
		logging.Emit(ctx, c.config.Logger, slog.LevelInfo, logging.Record{
			Component: logging.ComponentKresd,
			Action:    logging.EventDNSSECMLDSAProven,
			Outcome:   logging.OutcomeSuccess,
			Message:   "ML-DSA-44 DNSSEC validation proven",
			Attrs:     []slog.Attr{slog.Group("dnssec", slog.Bool("ad", true))},
		})
		logging.Emit(ctx, c.config.Logger, slog.LevelInfo, logging.Record{
			Component: logging.ComponentKresd,
			Action:    logging.EventDNSSECMLDSACanaryOK,
			Outcome:   logging.OutcomeSuccess,
			Message:   "ML-DSA-44 DNSSEC canary succeeded",
			Attrs: []slog.Attr{slog.Group("dnssec",
				slog.String("name", proofName),
				slog.Int("rcode", rcode),
				slog.Bool("ad", true),
				slog.Int("attempts", attempts),
				slog.Int64("duration_ms", durationMS),
			)},
		})
		return
	}
	if rcode == 0 {
		res.MLDSADetail = "open:no-ad"
		logging.Emit(ctx, c.config.Logger, slog.LevelWarn, logging.Record{
			Component: logging.ComponentKresd,
			Action:    logging.EventDNSSECMLDSACanaryFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "ML-DSA-44 DNSSEC canary failed",
			Attrs: []slog.Attr{slog.Group("dnssec",
				slog.String("name", proofName),
				slog.String("detail", res.MLDSADetail),
				slog.Int("rcode", rcode),
				slog.Bool("ad", false),
				slog.Int("attempts", attempts),
				slog.Int64("duration_ms", durationMS),
			)},
		})
		return
	}
	if ede == nil {
		ede = []int{}
	}
	res.MLDSADetail = fmt.Sprintf("closed:rcode=%d:ede=%v", rcode, ede)
	logging.Emit(ctx, c.config.Logger, slog.LevelWarn, logging.Record{
		Component: logging.ComponentKresd,
		Action:    logging.EventDNSSECMLDSACanaryFailed,
		Outcome:   logging.OutcomeFailure,
		Message:   "ML-DSA-44 DNSSEC canary failed",
		Attrs: []slog.Attr{slog.Group("dnssec",
			slog.String("name", proofName),
			slog.String("detail", res.MLDSADetail),
			slog.Int("rcode", rcode),
			slog.Bool("ad", ad),
			slog.Any("ede", ede),
			slog.Int("attempts", attempts),
			slog.Int64("duration_ms", durationMS),
		)},
	})
}

func (c *Controller) applyCanaryRound(ctx context.Context, now time.Time, interval time.Duration, skipped bool, res dns.DNSSECCanaryResult, proven bool) []contracts.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	fails := c.canaryConsecFails + 1
	line, outcome := dns.CanaryTickLine(skipped, res, proven, c.canaryLastOutcome, fails)
	c.canaryLastOutcome = outcome
	if line != "" {
		tick := canaryTick{outcome: outcome, fails: fails}
		if outcome == dns.CanaryOutcomeFailing {
			tick.suppressed, tick.due = c.canaryFailLog.admit(now, fails)
			c.canaryLastDetail = res.Describe()
		}
		c.emitCanaryTick(ctx, res, proven, tick)
	}
	if skipped {
		c.canaryNextRun = now.Add(dns.CanarySkipBackoffDelay(c.canarySkipBackoffStep, interval, c.canaryJitter))
		c.canarySkipBackoffStep++
		if c.canaryUnknownSince.IsZero() {
			c.canaryUnknownSince = now
		}
		if !c.canaryUnknownAlarmed && !c.canaryAlarmed && now.Sub(c.canaryUnknownSince) >= dns.DNSSECCanaryUnknownAlarmAfter {
			c.canaryUnknownAlarmed = true
			return []contracts.Event{{Type: contracts.EventDNSSECCanaryFailed, Detail: "which=canary cause=unknown-prolonged", Err: errors.New("dnssec validation canary unknown for prolonged duration")}}
		}
		// Transport failure judges nothing: a half-answered round
		// (mldsa ok while classic errored, or vice versa) is network
		// inconsistency on one listener, never a validator verdict.
		return nil
	}
	c.canarySkipBackoffStep = 0
	c.canaryUnknownSince = time.Time{}
	c.canaryNextRun = now.Add(interval)
	if res.Healthy() {
		c.canaryConsecFails = 0
		c.canaryFailLog.reset()
		c.canaryLastDetail = ""
		if c.canaryAlarmed || c.canaryUnknownAlarmed {
			c.canaryAlarmed = false
			c.canaryUnknownAlarmed = false
			return []contracts.Event{{Type: contracts.EventRecovered, Detail: "dnssec-canary cause=healed"}}
		}
		return nil
	}
	c.canaryConsecFails++
	if c.canaryConsecFails >= dns.DNSSECCanaryFailThreshold && !c.canaryAlarmed {
		c.canaryAlarmed = true
		c.canaryUnknownAlarmed = false
		return []contracts.Event{{Type: contracts.EventDNSSECCanaryFailed, Detail: res.Describe(), Err: errors.New("dnssec validation canary failed")}}
	}
	return nil
}

const (
	// CanaryFailLogBaseDelay is the first spacing between WARN lines of one
	// failing streak; it doubles per emitted line up to CanaryFailLogMaxDelay.
	CanaryFailLogBaseDelay = 5 * time.Minute
	CanaryFailLogMaxDelay  = time.Hour
)

// canaryFailLogSchedule rate-limits the dnssec.canary_checked line of a
// failing streak so a permanently broken validator logs O(log n) WARN lines
// instead of one per round. The zero value admits the first failing round.
// Deterministic over the caller's clock; guarded by Controller.mu.
// canaryFailLogMaxShift bounds the doublings of the WARN spacing; the base
// delay shifted by it is still far below the int64 range and above the cap.
const canaryFailLogMaxShift = 16

type canaryFailLogSchedule struct {
	next       time.Time
	emitted    int
	suppressed int
}

// admit reports whether the failing round at streak position fails logs at
// WARN, and how many rounds were demoted since the previous admitted line.
// The first round and the alarm-threshold round are always admitted; later
// rounds only once now has reached the exponentially spaced next deadline.
func (s *canaryFailLogSchedule) admit(now time.Time, fails int) (suppressed int, due bool) {
	if fails != 1 && fails != dns.DNSSECCanaryFailThreshold && now.Before(s.next) {
		s.suppressed++
		return 0, false
	}
	suppressed = s.suppressed
	s.suppressed = 0
	// Doubling per emitted line; the shift is bounded so it cannot overflow
	// long before the cap is reached.
	delay := CanaryFailLogBaseDelay << min(s.emitted, canaryFailLogMaxShift)
	s.next = now.Add(min(delay, CanaryFailLogMaxDelay))
	s.emitted++
	return suppressed, true
}

// reset ends a streak: the next failing streak starts a fresh schedule.
func (s *canaryFailLogSchedule) reset() { *s = canaryFailLogSchedule{} }

// DNSSECCanaryState is the externally visible canary verdict.
type DNSSECCanaryState string

const (
	// DNSSECCanaryStateDisabled: the canary does not run (no kresd).
	DNSSECCanaryStateDisabled DNSSECCanaryState = "disabled"
	// DNSSECCanaryStateUnknown: no verdict yet, or the last round was skipped.
	DNSSECCanaryStateUnknown DNSSECCanaryState = "unknown"
	// DNSSECCanaryStateHealthy: the last verdict round passed.
	DNSSECCanaryStateHealthy DNSSECCanaryState = "healthy"
	// DNSSECCanaryStateFailing: failing rounds below the alarm threshold.
	DNSSECCanaryStateFailing DNSSECCanaryState = "failing"
	// DNSSECCanaryStateUnhealthy: the failure threshold latched; it clears
	// only on a healthy round (a skipped round judges nothing).
	DNSSECCanaryStateUnhealthy DNSSECCanaryState = "unhealthy"
)

// DNSSECCanaryReport is the non-gating canary detail surfaced on /status.
// Detail holds the last failing round's fixed-vocabulary description.
type DNSSECCanaryReport struct {
	State               DNSSECCanaryState `json:"state"`
	ConsecutiveFailures int               `json:"consecutive_failures"`
	Detail              string            `json:"detail,omitempty"`
}

// DNSSECCanaryReport snapshots the canary verdict under the controller lock.
func (c *Controller) DNSSECCanaryReport() DNSSECCanaryReport {
	if c.config.Kresd == nil || c.config.DNSSECCanaryAddress == "" {
		return DNSSECCanaryReport{State: DNSSECCanaryStateDisabled}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	report := DNSSECCanaryReport{ConsecutiveFailures: c.canaryConsecFails, Detail: c.canaryLastDetail}
	if c.canaryConsecFails >= dns.DNSSECCanaryFailThreshold {
		report.State = DNSSECCanaryStateUnhealthy
		return report
	}
	if c.canaryLastOutcome == dns.CanaryOutcomeFailing {
		report.State = DNSSECCanaryStateFailing
		return report
	}
	if c.canaryLastOutcome == dns.CanaryOutcomeHealthy {
		report.State = DNSSECCanaryStateHealthy
		return report
	}
	report.State = DNSSECCanaryStateUnknown
	return report
}

// reconcileLocalDNSProbe checks optional local DNS reachability via
// WDNS_LOCAL_PROBE_NAME. Failure logs a warning once per outage episode and
// never marks the container unhealthy.
func (c *Controller) reconcileLocalDNSProbe(ctx context.Context) {
	name := strings.TrimSpace(c.config.LocalProbeName)
	addr := strings.TrimSpace(c.config.DNSSECCanaryAddress)
	if name == "" || addr == "" {
		return
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	probeCtx, cancel := context.WithTimeout(ctx, dns.CanaryQueryTimeout)
	defer cancel()
	err := dns.ProbeLocalDNS(probeCtx, addr, name, 1)
	if errors.Is(err, context.Canceled) && (ctx.Err() != nil || c.isStopped()) {
		return
	}
	c.mu.Lock()
	wasFailed := c.localProbeFailed
	c.localProbeFailed = err != nil
	c.mu.Unlock()
	if err != nil {
		level := slog.LevelWarn
		if wasFailed {
			level = slog.LevelDebug
		}
		logging.Emit(ctx, c.config.Logger, level, logging.Record{
			Component: logging.ComponentKresd,
			Action:    logging.EventKresdLocalProbeFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Local DNS probe failed",
			Err:       err,
			ErrorCode: contracts.CodeLocalDNSProbe,
			Attrs: []slog.Attr{
				slog.Group("dns", slog.String("probe_name", c.config.LocalProbeName)),
			},
		})
		return
	}
	if wasFailed {
		logging.Emit(ctx, c.config.Logger, slog.LevelInfo, logging.Record{
			Component: logging.ComponentKresd,
			Action:    logging.EventKresdLocalProbeOk,
			Outcome:   logging.OutcomeSuccess,
			Message:   "Local DNS probe recovered",
			Attrs: []slog.Attr{
				slog.Group("dns", slog.String("probe_name", c.config.LocalProbeName)),
			},
		})
	}
}

// canaryTick is one visibility line: the round outcome, its failure streak
// position, and for failing rounds whether the rate-limit schedule admits
// a WARN (due) plus how many identical rounds were demoted since the last one.
type canaryTick struct {
	outcome    string
	fails      int
	due        bool
	suppressed int
}

func (c *Controller) emitCanaryTick(ctx context.Context, res dns.DNSSECCanaryResult, proven bool, tick canaryTick) {
	outcome, fails := tick.outcome, tick.fails
	mldsaStatus := "unchecked"
	switch {
	case c.config.DisableMLDSAProof:
		mldsaStatus = "disabled"
	case proven:
		mldsaStatus = "proven"
	case res.MLDSAChecked:
		mldsaStatus = "ok"
		if !res.MLDSAOK {
			mldsaStatus = res.MLDSADetail
		}
	}
	health := dns.CanaryHealth(outcome == dns.CanaryOutcomeSkipped, res)
	level := slog.LevelInfo
	logOutcome := logging.OutcomeSuccess
	var status logging.Status
	msg := "DNSSEC validation canary healthy"
	attrs := []slog.Attr{
		slog.String("health", health),
		slog.String("mldsa_status", mldsaStatus),
	}
	switch outcome {
	case dns.CanaryOutcomeSkipped:
		logOutcome = ""
		status = logging.StatusSkipped
		msg = "DNSSEC validation canary round skipped"
		attrs = append(attrs, slog.Bool("skipped", true))
	case dns.CanaryOutcomeFailing:
		level = slog.LevelWarn
		if !tick.due {
			level = slog.LevelDebug
		}
		logOutcome = logging.OutcomeFailure
		msg = "DNSSEC validation canary round failing"
		attrs = append(attrs, slog.Bool("healthy", false), slog.Int("consecutive_failures", fails), slog.Int("suppressed_rounds", tick.suppressed),
			slog.String("failure", string(res.FailureKind())),
			slog.String("positive", string(res.PositiveDetail)),
			slog.String("negative", string(res.NegativeDetail)))
	default:
		attrs = append(attrs, slog.Bool("healthy", true))
	}
	logging.Emit(ctx, c.config.Logger, level, logging.Record{
		Component: logging.ComponentKresd,
		Action:    logging.EventDNSSECCanaryChecked,
		Outcome:   logOutcome,
		Status:    status,
		Message:   msg,
		Attrs:     []slog.Attr{{Key: "dnssec", Value: slog.GroupValue(attrs...)}},
	})
}

// triggerDNSSECCanary runs the DNSSEC canary synchronously when unit-test
// hooks are installed and asynchronously in production so a slow external
// ML-DSA authority (e.g. mldsa44.frankenmodel.com EDE 22 retries) never stalls Recover().
func (c *Controller) triggerDNSSECCanary(ctx context.Context) []contracts.Event {
	if c.dnssecCanaryQuery != nil || c.MLDSAProofQuery != nil {
		return c.reconcileDNSSECCanary(ctx)
	}
	if c.config.DNSSECCanaryAddress == "" || c.config.Kresd == nil {
		return nil
	}
	bgCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 50*time.Second)
	c.mu.Lock()
	if c.canaryRunning || c.stopped || (!c.canaryNextRun.IsZero() && c.now().Before(c.canaryNextRun)) {
		c.mu.Unlock()
		cancel()
		return nil
	}
	c.canaryRunning = true
	c.canaryCancel = cancel
	c.canaryWG.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.canaryWG.Done()
		defer cancel()
		defer func() {
			c.mu.Lock()
			c.canaryRunning = false
			c.canaryCancel = nil
			c.mu.Unlock()
		}()
		c.runDNSSECCanaryBackground(bgCtx)
	}()
	return nil
}

func (c *Controller) runDNSSECCanaryBackground(ctx context.Context) {
	c.mu.Lock()
	stopped := c.stopped
	c.mu.Unlock()
	if stopped {
		return
	}
	// The events of a background round never reach the controller's
	// event loop, so this is the only place that can log them.
	c.logDNSSECCanaryEvents(ctx, c.reconcileDNSSECCanary(ctx))
}

func (c *Controller) logDNSSECCanaryEvents(ctx context.Context, events []contracts.Event) {
	for _, ev := range events {
		if c.config.Logger == nil || c.isStopped() {
			continue
		}
		if ev.Type == contracts.EventRecovered || ev.Type == contracts.EventDNSSECCanaryFailed {
			logging.Emit(ctx, c.config.Logger, contracts.EventLevel(ev), contracts.EventToLogRecord(ev))
			continue
		}
		if ev.Err != nil {
			logging.Emit(ctx, c.config.Logger, contracts.EventLevel(ev), contracts.EventToLogRecord(ev))
		}
	}
}
