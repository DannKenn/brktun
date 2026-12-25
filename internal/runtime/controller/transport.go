//go:build linux

package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	appconfig "github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/health"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/recovery"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/netpath"
	"github.com/dannkenn/brktun/internal/runtime/wireguard"
)

// WireGuardTransportSettings returns the resolved wireguard-mode lifecycle
// timing configuration (with defaults applied).
func (c *Controller) WireGuardTransportSettings() netpath.WireGuardTransportConfig {
	return c.config.WireGuardTransport.WithDefaults()
}

// validateControllerDependencies enforces the dependency set of the selected
// transport. Non-WARP modes structurally refuse every WARP dependency, so a
// wiring mistake can never start warp-svc, D-Bus or registration there.
func validateControllerDependencies(config ControllerConfig) error {
	switch config.Transport {
	case "", appconfig.TransportWARP:
		return validateWARPDependencies(config)
	case appconfig.TransportWireGuard:
		return validateWireGuardDependencies(config)
	case appconfig.TransportNone:
		return validateNoneDependencies(config)
	default:
		return fmt.Errorf("runtime controller: unknown transport %q", config.Transport)
	}
}

func validateWARPDependencies(config ControllerConfig) error {
	if config.DBus == nil || config.WarpService == nil || config.CLI == nil || config.ObserveRegistration == nil || config.WAN == nil || config.DataPlane == nil {
		return errControllerDependenciesIncomplete
	}
	if config.TransportPolicy != nil || config.WireGuard != nil {
		return errors.New("runtime controller: TransportPolicy and WireGuard do not apply to the warp transport")
	}
	return nil
}

func validateWireGuardDependencies(config ControllerConfig) error {
	if err := rejectWarpDependencies(config); err != nil {
		return err
	}
	if config.TransportPolicy == nil || config.PolicyVerifier == nil || config.DataPlane == nil ||
		config.Stub == nil || config.WireGuard == nil || (config.Gost == nil) != (config.ProxyDataPlane == nil) {
		return errControllerDependenciesIncomplete
	}
	if _, ok := config.WireGuard.(wireguard.WGTransportBringer); !ok {
		return errors.New("runtime controller: wireguard transport requires a WGTransportBringer")
	}
	return nil
}

func validateNoneDependencies(config ControllerConfig) error {
	if err := rejectWarpDependencies(config); err != nil {
		return err
	}
	if config.Gost != nil || config.Kresd != nil || config.Stub != nil || config.WireGuard != nil || config.DataPlane != nil || config.ProxyDataPlane != nil || config.Routes != nil {
		return errors.New("runtime controller: none transport must not start GOST, kresd, the stub or WireGuard")
	}
	if config.TransportPolicy == nil || config.PolicyVerifier == nil {
		return errControllerDependenciesIncomplete
	}
	return nil
}

func (c *Controller) applyRoutes(ctx context.Context) error {
	if c.config.Routes == nil {
		return nil
	}
	if err := c.config.Routes.ApplyRoutes(ctx); err != nil {
		return fmt.Errorf("apply routes: %w", err)
	}
	return nil
}

func rejectWarpDependencies(config ControllerConfig) error {
	if config.DBus != nil || config.WarpService != nil || config.CLI != nil || config.ObserveRegistration != nil || config.WAN != nil ||
		config.BootstrapPolicy != nil || config.EgressPolicy != nil || config.LicenseKey != "" {
		return fmt.Errorf("%w in the %s transport", errWARPDependenciesNotAllowed, config.Transport)
	}
	return nil
}

// transport resolves the selected transport; the zero value is the legacy
// WARP lifecycle.
func (c *Controller) transport() appconfig.Transport {
	if c.config.Transport == "" {
		return appconfig.TransportWARP
	}
	return c.config.Transport
}

// publishState writes the state file. A failure never fails the lifecycle
// (the policy, not the file, is the safety boundary; a stale file makes the
// health check fail instead) but is logged once per distinct failure.
func (c *Controller) publishState(ctx context.Context, phase netpath.TransportPhase, policy netpath.TransportPolicyLabel, detail string) {
	writer := c.config.TransportState
	if writer == nil {
		return
	}
	err := writer.WriteTransportState(netpath.TransportState{
		Transport: c.transport(), Phase: phase, Policy: policy, Detail: detail, UpdatedUnix: c.now().Unix(),
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		c.stateErrLogged = ""
		return
	}
	if c.stateErrLogged == err.Error() {
		return
	}
	c.stateErrLogged = err.Error()
	if c.config.Logger != nil {
		logging.Emit(ctx, c.config.Logger, slog.LevelError, logging.Record{
			Component: logging.ComponentController,
			Action:    logging.EventControllerStateWriteFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to write transport state file",
			Err:       err,
			ErrorCode: contracts.CodeControllerStart,
		})
	}
}

func (c *Controller) warpPolicyLabel() netpath.TransportPolicyLabel {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.strictActive {
		return netpath.TransportPolicyStrict
	}
	return netpath.TransportPolicyBootstrap
}

func (c *Controller) publishWarpStartState(ctx context.Context, err error) {
	if err != nil {
		c.publishState(ctx, netpath.TransportPhaseDegraded, c.warpPolicyLabel(), "startup failed")
		return
	}
	c.publishState(ctx, netpath.TransportPhaseReady, c.warpPolicyLabel(), "ready")
}

func warpRecoverPhaseDetail(events []contracts.Event, err error, wanAvailable, verified bool) (netpath.TransportPhase, string) {
	if err != nil {
		return netpath.TransportPhaseDegraded, "recovery error"
	}
	if !wanAvailable {
		return netpath.TransportPhaseDegraded, "wan unavailable"
	}
	if !verified {
		return netpath.TransportPhaseDegraded, "recovering"
	}
	for _, event := range events {
		if event.Err != nil {
			return netpath.TransportPhaseDegraded, "recovering"
		}
	}
	return netpath.TransportPhaseReady, "ready"
}

// publishWarpRecoverState requires a verified data plane and a healthy
// recovery tick before publishing ready.
func (c *Controller) publishWarpRecoverState(ctx context.Context, events []contracts.Event, err error, wanAvailable, verified bool) {
	phase, detail := warpRecoverPhaseDetail(events, err, wanAvailable, verified)
	if phase == netpath.TransportPhaseReady {
		c.mu.Lock()
		kresdDegraded := c.kresdDegraded
		c.mu.Unlock()
		if kresdDegraded {
			phase = netpath.TransportPhaseDegraded
			detail = "resolver degraded"
		}
	}
	c.publishState(ctx, phase, c.warpPolicyLabel(), detail)
}

// startNoneTransport loads the deny-all policy and nothing else. The
// process stays alive afterwards: safe-disabled is a deliberate, static
// state, not a failure, so there is no restart loop to provoke.
func (c *Controller) startNoneTransport(ctx context.Context) ([]contracts.Event, error) {
	c.publishState(ctx, netpath.TransportPhaseStarting, netpath.TransportPolicyDenyAll, "loading deny-all policy")
	if err := c.loadTransportPolicy(ctx, "deny-all"); err != nil {
		c.publishState(ctx, netpath.TransportPhaseDegraded, netpath.TransportPolicyDenyAll, "policy load failed")
		return []contracts.Event{{Type: contracts.EventEgressPolicyApplied, Detail: "deny-all", Err: err}}, err
	}
	c.mu.Lock()
	c.strictActive = true
	c.started = true
	c.mu.Unlock()
	c.setNetworkHealth(ctx, netpath.NetworkHealth{
		Underlay:  netpath.PathNotApplicable,
		Warp:      netpath.PathNotApplicable,
		WireGuard: netpath.PathNotApplicable,
	})
	c.publishState(ctx, netpath.TransportPhaseSafeDisabled, netpath.TransportPolicyDenyAll, "no transport enabled; all egress blocked")
	logging.Emit(ctx, c.config.Logger, slog.LevelInfo, logging.Record{
		Component: logging.ComponentController,
		Action:    logging.EventControllerSafeDisabled,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Controller running in safe-disabled deny-all mode",
		Attrs:     []slog.Attr{slog.Group("policy", slog.String("mode", "deny-all"))},
	})
	return []contracts.Event{{Type: contracts.EventEgressPolicyApplied, Detail: "deny-all"}}, nil
}

// loadTransportPolicy loads the non-WARP table and proves the loaded table
// is the one of the active mode before anything depends on it.
func (c *Controller) loadTransportPolicy(ctx context.Context, name string) error {
	if err := c.config.TransportPolicy.ApplyEgressPolicy(ctx); err != nil {
		return fmt.Errorf("apply %s egress policy: %w", name, err)
	}
	if err := c.config.PolicyVerifier.VerifyEgressPolicy(ctx); err != nil {
		return fmt.Errorf("verify %s egress policy: %w", name, err)
	}
	return nil
}

// startWireGuardTransport brings the one tunnel up. Order is load-bearing:
// transport conf validation (no side effect) -> egress-wgonly.nft + verify
// -> wg0 BringUp -> bounded handshake wait -> DNS stub -> data-plane probe
// through wg0 -> GOST -> kresd -> resolver handoff -> proxy probe -> Ready.
// Any failure aborts startup (children stopped, wg0 torn down last); the
// policy stays loaded, so an aborted process leaves no egress path behind,
// and nothing ever falls back to WARP or a more permissive table.
func (c *Controller) startWireGuardTransport(ctx context.Context) ([]contracts.Event, error) {
	if resetter, ok := c.config.WireGuard.(wgAppliedHashResetter); ok {
		resetter.ResetAppliedConfHash()
	}
	tun := c.config.WireGuardTransport.WithDefaults()
	if err := c.applyRoutes(ctx); err != nil {
		c.publishState(ctx, netpath.TransportPhaseDegraded, netpath.TransportPolicyWGOnly, "route setup failed")
		return nil, err
	}
	c.publishState(ctx, netpath.TransportPhaseStarting, netpath.TransportPolicyWGOnly, "validating conf")
	plan, err := c.wg.PrepareTransport(ctx)
	if err != nil {
		failure := fmt.Errorf("prepare WireGuard transport: %w", err)
		c.publishState(ctx, netpath.TransportPhaseDegraded, netpath.TransportPolicyWGOnly, "conf rejected")
		return []contracts.Event{{Type: contracts.EventWireGuard, Detail: "conf rejected", Err: failure}}, failure
	}
	c.publishState(ctx, netpath.TransportPhaseStarting, netpath.TransportPolicyWGOnly, "loading policy")
	if err := c.loadTransportPolicy(ctx, "WireGuard-only"); err != nil {
		c.publishState(ctx, netpath.TransportPhaseDegraded, netpath.TransportPolicyWGOnly, "policy load failed")
		return []contracts.Event{{Type: contracts.EventEgressPolicyApplied, Detail: "wgonly", Err: err}}, err
	}
	c.mu.Lock()
	c.wgPlan = plan
	c.strictActive = true
	c.started = true
	c.mu.Unlock()
	c.setNetworkHealth(ctx, netpath.NetworkHealth{
		Underlay:  netpath.PathNotObservable,
		Warp:      netpath.PathNotApplicable,
		WireGuard: netpath.PathUnknown,
	})
	events := []contracts.Event{{Type: contracts.EventEgressPolicyApplied, Detail: "wgonly"}}
	abort := func(stage string, failure error, extra ...contracts.Event) ([]contracts.Event, error) {
		switch stage {
		case "gost", "kresd", "stub", "gost-proxy":
			c.publishState(ctx, netpath.TransportPhaseDegraded, netpath.TransportPolicyWGOnly, "startup failed: "+stage)
			c.abortStartup(ctx)
			return append(events, extra...), failure
		default:
			c.setNetworkHealth(ctx, netpath.NetworkHealth{
				Underlay:  netpath.PathNotObservable,
				Warp:      netpath.PathNotApplicable,
				WireGuard: netpath.PathUnavailable,
			})
			c.publishState(ctx, netpath.TransportPhaseDegraded, netpath.TransportPolicyWGOnly, "startup failed: "+stage)
			c.abortStartup(ctx)
			return append(append(events, extra...), contracts.Event{Type: contracts.EventWireGuard, Detail: stage, Err: failure}), failure
		}
	}
	c.publishState(ctx, netpath.TransportPhaseStarting, netpath.TransportPolicyWGOnly, "bringing up wg0")
	if err := c.config.WireGuard.BringUp(ctx); err != nil {
		return abort("bring-up", fmt.Errorf("%w: %w", errBringUpWireGuard, err))
	}
	c.logWireGuardLifted(ctx)
	c.publishState(ctx, netpath.TransportPhaseStarting, netpath.TransportPolicyWGOnly, "waiting for handshake")
	if err := c.wg.WaitHandshake(ctx, tun.HandshakeTimeout); err != nil {
		return abort("handshake", fmt.Errorf("WireGuard handshake: %w", err))
	}
	events = append(events, contracts.Event{Type: contracts.EventWireGuard, Detail: "handshake verified"})
	if stubEvents, err := c.startStubPhase(ctx); err != nil {
		return abort("stub", err, stubEvents...)
	} else {
		events = append(events, stubEvents...)
	}
	c.publishState(ctx, netpath.TransportPhaseStarting, netpath.TransportPolicyWGOnly, "probing data plane")
	if err := c.waitWireGuardDataPlane(ctx, tun); err != nil {
		return abort("data-plane", fmt.Errorf("%w: %w", errWireGuardDataPlaneProbe, err))
	}
	events = append(events, contracts.Event{Type: contracts.EventWireGuard, Detail: "data plane verified"})
	gostEvents, gostErr := c.startGost(ctx)
	events = append(events, gostEvents...)
	if gostErr != nil {
		return abort("gost", fmt.Errorf("start GOST: %w", gostErr))
	}
	kresdEvents, kresdErr := c.startKresd(ctx)
	events = append(events, kresdEvents...)
	if kresdErr != nil {
		return abort("kresd", fmt.Errorf("start %s: %w", c.resolverTitle(), kresdErr))
	}
	transitionEvents, transitionErr := c.transitionResolver(ctx)
	events = append(events, transitionEvents...)
	if transitionErr != nil {
		return abort("resolver", transitionErr)
	}
	proxyEvents, proxyErr := c.probeGostProxyStep(ctx)
	events = append(events, proxyEvents...)
	if proxyErr != nil {
		return abort("gost-proxy", fmt.Errorf("start GOST: %w", proxyErr))
	}
	events = append(events, contracts.Event{Type: contracts.EventReady, Detail: string(appconfig.TransportWireGuard)})
	c.recordWireGuardStatusTime()
	c.setNetworkHealth(ctx, netpath.NetworkHealth{
		Underlay:  netpath.PathNotObservable,
		Warp:      netpath.PathNotApplicable,
		WireGuard: netpath.PathHealthy,
	})
	c.publishState(ctx, netpath.TransportPhaseReady, netpath.TransportPolicyWGOnly, "tunnel verified")
	return events, nil
}

// waitWireGuardDataPlane polls the data-plane probe (an HTTP request that
// can only succeed through wg0: the policy drops every other path) until it
// is healthy or ProbeTimeout elapses.
func (c *Controller) waitWireGuardDataPlane(ctx context.Context, tun netpath.WireGuardTransportConfig) error {
	waitCtx, cancel := context.WithTimeout(ctx, tun.ProbeTimeout)
	defer cancel()
	ticker := time.NewTicker(tun.ProbePoll)
	defer ticker.Stop()
	var last error
	for {
		result, err := c.config.DataPlane.Probe(waitCtx)
		if err == nil && result.Status == health.Healthy {
			return nil
		}
		last = err
		if last == nil {
			last = fmt.Errorf("%w: %s", errProbeStatusUnavailable, result.Status)
		}
		select {
		case <-waitCtx.Done():
			return errors.Join(fmt.Errorf("not healthy after %s", tun.ProbeTimeout), last)
		case <-ticker.C:
		}
	}
}

// recoverNonWarp is the recovery tick of the wireguard and none transports.
func (c *Controller) recoverNonWarp(opCtx context.Context) ([]contracts.Event, error) {
	var events []contracts.Event
	var err error
	if c.transport() == appconfig.TransportWireGuard {
		gostEvents, gostErr := c.restartGost(opCtx)
		routeErr := c.applyRoutes(opCtx)
		events, err = c.recoverWireGuardTick(opCtx)
		events = append(gostEvents, events...)
		err = errors.Join(gostErr, routeErr, err)
		resolveEvents, resolveErr := c.reconcileResolver(opCtx)
		events = append(events, resolveEvents...)
		if err == nil {
			err = resolveErr
		}
		events = append(c.reconcileSupervisorWorkers(opCtx), events...)
	}
	if c.transport() != appconfig.TransportNone {
		c.reconcileLogLevelWatch(opCtx)
	}
	stampEvents(events, c.now())
	return events, err
}

// wgAssessment is one health observation of the tunnel. reason is a fixed
// phrase safe for the state file; cause carries the (secret-free) detail.
type wgAssessment struct {
	reason         string
	cause          error
	probeOnly      bool
	handshakeStale bool
}

func (a wgAssessment) healthy() bool { return a.reason == "" }

type wgCounterSource uint8

const (
	wgCounterSourceNone wgCounterSource = iota
	wgCounterSourceSysfs
	wgCounterSourceStatus
)

type wgCounterReader interface {
	ReadTransferCounters(ctx context.Context) (rxBytes, txBytes int64, err error)
}

func (c *Controller) readWireGuardSysfsCounters(ctx context.Context) (rxBytes, txBytes int64, ok bool) {
	reader, implements := c.config.WireGuard.(wgCounterReader)
	if !implements {
		return 0, 0, false
	}
	rx, tx, err := reader.ReadTransferCounters(ctx)
	if err != nil {
		return 0, 0, false
	}
	return rx, tx, true
}

func (c *Controller) refreshWireGuardCountersFromSysfs(ctx context.Context) {
	if rx, tx, ok := c.readWireGuardSysfsCounters(ctx); ok {
		c.recordWireGuardCountersWithSource(rx, tx, wgCounterSourceSysfs)
	}
}

// recordWireGuardTransferCounters prefers sysfs interface counters on every
// tick so baseline and delta always share one source; if sysfs is unreadable,
// it falls back to Status() transfer counters and reseeds without comparing
// across the source switch.
func (c *Controller) recordWireGuardTransferCounters(ctx context.Context, status wireguard.WGStatus) bool {
	if rx, tx, ok := c.readWireGuardSysfsCounters(ctx); ok {
		return c.recordWireGuardCountersWithSource(rx, tx, wgCounterSourceSysfs)
	}
	return c.recordWireGuardCountersWithSource(status.TransferRxBytes, status.TransferTxBytes, wgCounterSourceStatus)
}

// assessWireGuard observes wg0 in the order that gives the staleness check
// fresh traffic: interface present, data-plane probe (generates traffic),
// then the handshake age. When the HTTP probe fails, it still inspects wg0
// status: if the handshake is fresh and transfer counters are advancing, the
// tunnel remains alive and the transient HTTP timeout is absorbed; otherwise
// probeOnly signals that the failure is eligible for consecutive-failure
// debouncing before tearing down and re-establishing wg0.
func (c *Controller) assessWireGuard(ctx context.Context, tun netpath.WireGuardTransportConfig) wgAssessment {
	alive, err := c.config.WireGuard.Alive(ctx)
	if err != nil {
		return wgAssessment{reason: "wg0 check failed", cause: err}
	}
	if !alive {
		return wgAssessment{reason: "wg0 missing", cause: errors.New("wg0 interface does not exist")}
	}
	result, probeErr := c.config.DataPlane.Probe(ctx)
	probeFailed := probeErr != nil || result.Status != health.Healthy
	var probeCause error
	if probeFailed {
		probeCause = probeErr
		if probeCause == nil {
			probeCause = fmt.Errorf("%w: %s", errProbeStatusUnavailable, result.Status)
		}
	} else if !c.wireGuardStatusDue(tun.StatusRefreshInterval) {
		c.refreshWireGuardCountersFromSysfs(ctx)
		return wgAssessment{}
	}
	status, err := c.wg.Status(ctx)
	if err != nil {
		if probeFailed {
			return wgAssessment{reason: "data-plane probe failed", cause: probeCause}
		}
		return wgAssessment{reason: "wg0 status unavailable", cause: err}
	}
	c.recordWireGuardStatusTime()
	countersAdvancing := c.recordWireGuardTransferCounters(ctx, status)
	if !status.HandshakeFresh(c.now(), tun.HandshakeMaxAge) {
		if probeFailed {
			return wgAssessment{reason: "data-plane probe failed", cause: probeCause, handshakeStale: true}
		}
		age := wireguard.FormatHandshakeAgo(status.LatestHandshakeEpoch, c.now())
		return wgAssessment{reason: "handshake stale", cause: fmt.Errorf("latest handshake %s (limit %s)", age, tun.HandshakeMaxAge), handshakeStale: true}
	}
	if probeFailed {
		if countersAdvancing {
			c.resetWireGuardProbeFailures()
			return wgAssessment{}
		}
		return wgAssessment{reason: "data-plane probe failed", cause: probeCause, probeOnly: true}
	}
	return wgAssessment{}
}

func (c *Controller) recordWireGuardStatusTime() {
	c.mu.Lock()
	c.wgLastStatus = c.now()
	c.mu.Unlock()
}

func (c *Controller) wireGuardStatusDue(interval time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wgLastStatus.IsZero() || c.now().Sub(c.wgLastStatus) >= interval
}

func (c *Controller) recordWireGuardCountersWithSource(rx, tx int64, src wgCounterSource) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	prevRx, prevTx, prevSrc := c.wgLastRxBytes, c.wgLastTxBytes, c.wgCounterSource
	c.wgLastRxBytes, c.wgLastTxBytes, c.wgCounterSource = rx, tx, src
	if prevSrc != src {
		return false
	}
	return (prevRx > 0 || prevTx > 0) && rx > prevRx && tx > prevTx
}

func (c *Controller) resetWireGuardProbeFailures() {
	c.mu.Lock()
	c.wgProbeFailures = 0
	c.mu.Unlock()
}

func (c *Controller) recordWireGuardProbeFailure(threshold int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wgProbeFailures++
	return c.wgProbeFailures >= threshold
}

// recoverWireGuardTick is the wireguard-mode recovery pass: observe, and
// when unhealthy mark degraded and retry BringUp under backoff; when healthy
// reconcile GOST/kresd exactly like the WARP ready branch. It never changes
// transport and never loads any policy other than the verified wgonly one.
func (c *Controller) recoverWireGuardTick(ctx context.Context) ([]contracts.Event, error) {
	tun := c.config.WireGuardTransport.WithDefaults()
	c.mu.Lock()
	c.tickCount++
	wasDegraded := c.wgDegraded
	c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("recover WireGuard: %w", err)
	}
	assessment := c.assessWireGuard(ctx, tun)
	if ctx.Err() != nil && (assessment.cause == nil || errors.Is(assessment.cause, context.Canceled)) {
		return nil, fmt.Errorf("recover WireGuard: %w", ctx.Err())
	}
	if !wasDegraded && assessment.probeOnly && !c.recordWireGuardProbeFailure(tun.ProbeFailureThreshold) {
		return c.finishWireGuardReadyTick(ctx, netpath.PathDegraded, nil)
	}
	var events []contracts.Event
	if !assessment.healthy() {
		repairedEvents, done, err := c.handleDegradedWireGuard(ctx, tun, wasDegraded, assessment)
		if done {
			return repairedEvents, err
		}
		events = repairedEvents
		wasDegraded = true
	}
	c.mu.Lock()
	c.wgDegraded = false
	c.wgProbeFailures = 0
	c.wgRepairAttempts = 0
	c.mu.Unlock()
	if wasDegraded {
		events = append(events, contracts.Event{Type: contracts.EventRecovered, Detail: "wireguard cause=tunnel-restored"})
	}
	return c.finishWireGuardReadyTick(ctx, netpath.PathHealthy, events)
}

func (c *Controller) handleDegradedWireGuard(ctx context.Context, tun netpath.WireGuardTransportConfig, wasDegraded bool, assessment wgAssessment) ([]contracts.Event, bool, error) {
	if c.isCanceledShutdown(ctx, assessment.cause) {
		return nil, true, fmt.Errorf("recover WireGuard: %w", assessment.cause)
	}
	events := []contracts.Event{c.wireGuardDegradedEvent(wasDegraded, assessment)}
	c.setWireGuardDegraded(true)
	c.setNetworkHealth(ctx, netpath.NetworkHealth{
		Underlay:  netpath.PathNotObservable,
		Warp:      netpath.PathNotApplicable,
		WireGuard: netpath.PathUnavailable,
	})
	c.publishState(ctx, netpath.TransportPhaseDegraded, netpath.TransportPolicyWGOnly, assessment.reason)
	forceSetconf := assessment.handshakeStale || assessment.reason == "wg0 missing" || assessment.reason == "handshake stale"
	repairEvents, repaired := c.repairWireGuard(ctx, tun, forceSetconf)
	if err := ctx.Err(); err != nil {
		if c.isCanceledShutdown(ctx, err) {
			return nil, true, fmt.Errorf("repair WireGuard: %w", err)
		}
		return append(events, repairEvents...), true, fmt.Errorf("repair WireGuard: %w", err)
	}
	events = append(events, repairEvents...)
	if !repaired {
		kresdEvents, err := c.reconcileKresd(ctx, false)
		return append(events, kresdEvents...), true, err
	}
	assessment = c.assessWireGuard(ctx, tun)
	if !assessment.healthy() {
		c.publishState(ctx, netpath.TransportPhaseDegraded, netpath.TransportPolicyWGOnly, assessment.reason)
		return events, true, nil
	}
	c.logWireGuardLifted(ctx)
	events = append(events, contracts.Event{Type: contracts.EventRecoveryObserved, Detail: "wireguard repaired"})
	return events, false, nil
}

func (c *Controller) finishWireGuardReadyTick(ctx context.Context, wgHealth netpath.PathHealth, events []contracts.Event) ([]contracts.Event, error) {
	readyEvents, err := c.recoverReady(ctx)
	if err != nil {
		c.setNetworkHealth(ctx, netpath.NetworkHealth{
			Underlay:  netpath.PathNotObservable,
			Warp:      netpath.PathNotApplicable,
			WireGuard: netpath.PathDegraded,
		})
		c.publishState(ctx, netpath.TransportPhaseDegraded, netpath.TransportPolicyWGOnly, "readiness checks failed")
	} else {
		c.setNetworkHealth(ctx, netpath.NetworkHealth{
			Underlay:  netpath.PathNotObservable,
			Warp:      netpath.PathNotApplicable,
			WireGuard: wgHealth,
		})
		c.publishState(ctx, netpath.TransportPhaseReady, netpath.TransportPolicyWGOnly, "tunnel verified")
	}
	return append(events, readyEvents...), err
}

func (c *Controller) setWireGuardDegraded(degraded bool) {
	c.mu.Lock()
	c.wgDegraded = degraded
	c.mu.Unlock()
}

// wireGuardDegradedEvent reports the first tick of a degradation at WARN
// (with the cause) and every later tick of the same episode at DEBUG.
func (c *Controller) wireGuardDegradedEvent(wasDegraded bool, assessment wgAssessment) contracts.Event {
	if wasDegraded {
		return contracts.Event{Type: contracts.EventRecoveryPoll, Action: recovery.ReportDegraded, Detail: "wireguard degraded: " + assessment.reason}
	}
	return contracts.Event{Type: contracts.EventWireGuard, Detail: "degraded: " + assessment.reason, Err: assessment.cause}
}

type wgForceBringer interface {
	ForceBringUp(ctx context.Context) error
}

type wgAppliedHashResetter interface {
	ResetAppliedConfHash()
}

// repairWireGuard retries the tunnel bring-up under backoff: re-validate the
// conf (peer/underlay changes reload the SAME wgonly policy), BringUp
// (skips wg setconf when wg0 is alive with unchanged config unless forceSetconf
// is set for stale handshake / missing interface), then wait for the handshake.
// Reports whether the tunnel was re-established this tick.
func (c *Controller) repairWireGuard(ctx context.Context, tun netpath.WireGuardTransportConfig, forceSetconf bool) ([]contracts.Event, bool) {
	c.mu.Lock()
	attempt, last := c.wgRepairAttempts, c.wgLastRepair
	if delay := tun.RepairDelay(attempt); !last.IsZero() && c.now().Sub(last) < delay {
		c.mu.Unlock()
		return []contracts.Event{{Type: contracts.EventRecoveryPoll, Action: recovery.ReportDegraded, Detail: "wireguard repair backoff"}}, false
	}
	c.wgRepairAttempts++
	c.wgLastRepair = c.now()
	previous := c.wgPlan
	c.mu.Unlock()
	failed := func(stage string, err error) ([]contracts.Event, bool) {
		return []contracts.Event{{Type: contracts.EventRecoveryObserved, Detail: "wireguard repair: " + stage, Err: err}}, false
	}
	plan, err := c.wg.PrepareTransport(ctx)
	if err != nil {
		return failed("prepare", fmt.Errorf("prepare WireGuard transport: %w", err))
	}
	if plan.PeerIP != previous.PeerIP || plan.PeerPort != previous.PeerPort || plan.UnderlayDev != previous.UnderlayDev {
		if err := c.loadTransportPolicy(ctx, "WireGuard-only"); err != nil {
			return failed("policy reload", err)
		}
	}
	c.mu.Lock()
	c.wgPlan = plan
	c.mu.Unlock()
	var bringErr error
	if fb, ok := c.config.WireGuard.(wgForceBringer); forceSetconf && ok {
		bringErr = fb.ForceBringUp(ctx)
	} else {
		bringErr = c.config.WireGuard.BringUp(ctx)
	}
	if bringErr != nil {
		return failed("bring-up", fmt.Errorf("bring up WireGuard interface: %w", bringErr))
	}
	if err := c.wg.WaitHandshake(ctx, tun.HandshakeTimeout); err != nil {
		return failed("handshake", fmt.Errorf("WireGuard handshake: %w", err))
	}
	return nil, true
}
