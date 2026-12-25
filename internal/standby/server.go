package standby

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	_ "time/tzdata"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/standby/hfp"
	"github.com/dannkenn/brktun/internal/standby/probe"
	"github.com/dannkenn/brktun/internal/standby/report"
)

const (
	defaultHedgeMin            = 10 * time.Millisecond
	defaultHedgeMax            = 80 * time.Millisecond
	defaultHedgeInitial        = 25 * time.Millisecond
	defaultHedgeAttemptReserve = 10 * time.Millisecond
	defaultHedgeSampleMaxAge   = 5 * time.Minute
	defaultSetupTimeout        = 3 * time.Second
	defaultMaxSessions         = 256
)

type Timing struct {
	Min        time.Duration
	Initial    time.Duration
	Max        time.Duration
	Reserve    time.Duration
	Configured bool
}

type ProbeConfig struct {
	Enabled          bool
	DecisionEnabled  bool
	Interval         time.Duration
	Timeout          time.Duration
	FailureThreshold int
	SuccessThreshold int
	Targets          []string
}

type Config struct {
	Probe                    ProbeConfig
	Listen                   netip.AddrPort
	HTTPListen               netip.AddrPort
	Primary                  netip.AddrPort
	Standby                  netip.AddrPort
	PrimaryEnabled           bool
	StandbyEnabled           bool
	PreemptPrimary           bool
	HedgeMin                 time.Duration
	HedgeMax                 time.Duration
	HedgeInitial             time.Duration
	HedgeAttemptReserve      time.Duration
	HedgeSampleMaxAge        time.Duration
	SetupTimeout             time.Duration
	MaxSessions              int
	TimeZone                 string
	PeakWindow               string
	QuietPrimaryTiming       Timing
	QuietStandbyTiming       Timing
	PeakPrimaryTiming        Timing
	PeakStandbyTiming        Timing
	HFPStateDir              string
	HFPFailoverAfter         uint32
	HFPFailbackAfter         uint32
	HFPPollInterval          time.Duration
	HFPMissedTolerance       uint32
	HFPObservationInterval   time.Duration
	DualPhaseStabilizeWindow time.Duration
	RecoveryThreshold        int
	RecoveryWindow           time.Duration
	EventDir                 string
	HFPPrimaryURL            string
	HFPStandbyURL            string
	// HFPAuth is sent as HTTP Basic when polling the HFP URLs.
	HFPAuth config.BasicCredentials
	// PrimaryEndpoint and StandbyEndpoint preserve configured host:port values
	// for periodic hostname re-resolution.
	PrimaryEndpoint string
	StandbyEndpoint string
}

func DefaultConfig() Config {
	return Config{
		Listen:                   netip.MustParseAddrPort("127.0.0.1:1080"),
		PrimaryEnabled:           true,
		StandbyEnabled:           true,
		HedgeMin:                 defaultHedgeMin,
		HedgeMax:                 defaultHedgeMax,
		HedgeInitial:             defaultHedgeInitial,
		HedgeAttemptReserve:      defaultHedgeAttemptReserve,
		HedgeSampleMaxAge:        defaultHedgeSampleMaxAge,
		SetupTimeout:             defaultSetupTimeout,
		MaxSessions:              defaultMaxSessions,
		TimeZone:                 "Europe/Istanbul",
		HFPFailoverAfter:         3,
		HFPFailbackAfter:         4,
		HFPPollInterval:          50 * time.Millisecond,
		HFPMissedTolerance:       3,
		HFPObservationInterval:   300 * time.Millisecond,
		DualPhaseStabilizeWindow: 5 * time.Second,
		RecoveryThreshold:        3,
		RecoveryWindow:           30 * time.Second,
		Probe: ProbeConfig{
			Interval:         15 * time.Second,
			Timeout:          2 * time.Second,
			FailureThreshold: 3,
			SuccessThreshold: 4,
		},
	}
}

func validListenEndpoint(a netip.AddrPort) bool {
	return a.IsValid() && a.Port() != 0
}

func validEndpoint(a netip.AddrPort) bool {
	return a.IsValid() && !a.Addr().IsUnspecified() && a.Port() != 0
}

func failureReplyBudget(timeout time.Duration) time.Duration {
	budget := timeout / 10
	if budget > 20*time.Millisecond {
		return 20 * time.Millisecond
	}
	return budget
}

func (c Config) Validate() error {
	if err := c.validateProbe(); err != nil {
		return err
	}
	if err := c.validateEndpoints(); err != nil {
		return err
	}
	if err := c.validateTimings(); err != nil {
		return err
	}
	if (c.HFPStateDir != "" || c.HFPPrimaryURL != "" || c.HFPStandbyURL != "") && (c.HFPPollInterval <= 0 || c.HFPObservationInterval <= 0 ||
		c.HFPObservationInterval > time.Hour || c.HFPMissedTolerance > 1000 || c.HFPFailoverAfter == 0 || c.HFPFailbackAfter <= c.HFPFailoverAfter) {
		return errors.New("HFP needs positive poll/observation intervals, observation interval at most one hour, missed tolerance at most 1000, and thresholds 0 < failover < failback")
	}
	if (c.HFPPrimaryURL != "") != (c.HFPStandbyURL != "") {
		return errors.New("both HFP primary and standby HTTP URLs are required together")
	}
	if c.HFPPrimaryURL != "" {
		if err := hfp.ValidateHTTPURL(c.HFPPrimaryURL); err != nil {
			return fmt.Errorf("invalid HFP primary URL: %w", err)
		}
		if err := hfp.ValidateHTTPURL(c.HFPStandbyURL); err != nil {
			return fmt.Errorf("invalid HFP standby URL: %w", err)
		}
	}
	if c.MaxSessions <= 0 {
		return errors.New("max sessions must be positive")
	}
	return nil
}

func (c Config) validateProbe() error {
	p := c.Probe
	if !p.Enabled {
		if p.DecisionEnabled {
			return errors.New("standby probe decision requires the probe to be enabled")
		}
		return nil
	}
	if p.Interval <= 0 || p.Timeout <= 0 || p.Timeout > p.Interval {
		return errors.New("standby probe interval and timeout must be positive, with timeout no greater than interval")
	}
	if p.FailureThreshold < 3 {
		return errors.New("standby probe failure threshold must be at least 3")
	}
	if p.SuccessThreshold <= p.FailureThreshold {
		return errors.New("standby probe success threshold must be greater than failure threshold")
	}
	if _, err := strconv.ParseUint(strconv.Itoa(p.SuccessThreshold), 10, 32); err != nil {
		return errors.New("standby probe success threshold must fit in 32 bits")
	}
	if len(p.Targets) != 2 {
		return errors.New("standby probe requires exactly two HTTPS targets")
	}
	if err := probe.ValidateTarget(p.Targets[0]); err != nil {
		return fmt.Errorf("invalid first standby probe target: %w", err)
	}
	if err := probe.ValidateTarget(p.Targets[1]); err != nil {
		return fmt.Errorf("invalid second standby probe target: %w", err)
	}
	first, firstErr := url.Parse(p.Targets[0])
	second, secondErr := url.Parse(p.Targets[1])
	if err := errors.Join(firstErr, secondErr); err != nil {
		return fmt.Errorf("parse standby probe targets: %w", err)
	}
	if strings.EqualFold(first.Hostname(), second.Hostname()) {
		return errors.New("standby probe targets must have distinct hostnames")
	}
	return nil
}

func (c Config) validateEndpoints() error {
	if !validListenEndpoint(c.Listen) {
		return errors.New("listen address must be a valid address-port pair")
	}
	if c.HTTPListen.IsValid() {
		if !validListenEndpoint(c.HTTPListen) {
			return errors.New("HTTP listen address must be a valid address-port pair")
		}
		if c.HTTPListen == c.Listen {
			return errors.New("HTTP listen address must differ from SOCKS listen address")
		}
	}
	if c.PrimaryEnabled && !validEndpoint(c.Primary) {
		return errors.New("enabled primary must be a specified numeric address-port pair")
	}
	if c.StandbyEnabled && !validEndpoint(c.Standby) {
		return errors.New("enabled standby must be a specified numeric address-port pair")
	}
	if c.PrimaryEnabled && c.StandbyEnabled && c.Primary == c.Standby {
		return errors.New("primary and standby endpoints must differ")
	}
	return nil
}

func (c Config) validateTimings() error {
	if c.HedgeMin < 0 || c.HedgeMax < c.HedgeMin || c.HedgeInitial < c.HedgeMin || c.HedgeInitial > c.HedgeMax {
		return errors.New("hedge initial and bounds must be nonnegative and ordered")
	}
	for _, timing := range []Timing{c.QuietPrimaryTiming, c.QuietStandbyTiming, c.PeakPrimaryTiming, c.PeakStandbyTiming} {
		if timing.Min < 0 || timing.Max < 0 || timing.Initial < 0 || timing.Reserve < 0 ||
			(timing.Configured && (timing.Max < timing.Min || timing.Initial < timing.Min || timing.Initial > timing.Max)) {
			return errors.New("profile timing values must be nonnegative and ordered")
		}
	}
	if c.HedgeAttemptReserve < 0 || c.HedgeSampleMaxAge <= 0 || c.SetupTimeout <= 0 {
		return errors.New("hedge reserve and sample age must be nonnegative and setup timeout positive")
	}
	if c.DualPhaseStabilizeWindow < 0 {
		return errors.New("dual-phase stabilize window must be nonnegative")
	}
	available := c.SetupTimeout - failureReplyBudget(c.SetupTimeout)
	if c.HedgeAttemptReserve >= available || c.HedgeMax >= available {
		return errors.New("hedge bounds and attempt reserve must leave time for setup and failure reply")
	}
	for _, timing := range []Timing{c.QuietPrimaryTiming, c.QuietStandbyTiming, c.PeakPrimaryTiming, c.PeakStandbyTiming} {
		if timing.Configured && (timing.Reserve >= available || timing.Max >= available) {
			return errors.New("profile hedge bounds and reserve must leave time for setup and failure reply")
		}
	}
	return nil
}

type laneLatency struct {
	quiet *latencyWindow
	peak  *latencyWindow
}

type Server struct {
	cfg            Config
	dial           func(context.Context, netip.AddrPort) (net.Conn, error)
	sem            chan struct{}
	primaryAddr    atomic.Pointer[netip.AddrPort]
	standbyAddr    atomic.Pointer[netip.AddrPort]
	primaryLatency laneLatency
	standbyLatency laneLatency
	preferred      atomic.Uint32
	dualPhase      atomic.Bool
	primarySag     chan struct{}
	peakStart      time.Duration
	peakEnd        time.Duration
	location       *time.Location
	metrics        telemetry
}

func New(c Config) (*Server, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	loc := time.UTC
	var err error
	if c.TimeZone != "" {
		loc, err = time.LoadLocation(c.TimeZone)
		if err != nil {
			return nil, fmt.Errorf("invalid time zone: %w", err)
		}
	}
	s := &Server{cfg: c, dial: dialBackend, sem: make(chan struct{}, c.MaxSessions), location: loc}
	s.SetEndpoints(c.Primary, c.Standby)
	if c.PrimaryEnabled && c.StandbyEnabled {
		s.primarySag = make(chan struct{}, 1)
		s.metrics.cluster, err = report.NewCluster(c.RecoveryThreshold, c.RecoveryWindow)
		if err != nil {
			return nil, fmt.Errorf("configure standby recovery cluster: %w", err)
		}
	}
	s.primaryLatency = laneLatency{
		quiet: newLatencyWindow(timingMin(c.QuietPrimaryTiming, c.HedgeMin), timingMax(c.QuietPrimaryTiming, c.HedgeMax), timingInitial(c.QuietPrimaryTiming, c.HedgeInitial), c.HedgeSampleMaxAge),
		peak:  newLatencyWindow(timingMin(c.PeakPrimaryTiming, c.HedgeMin), timingMax(c.PeakPrimaryTiming, c.HedgeMax), timingInitial(c.PeakPrimaryTiming, c.HedgeInitial), c.HedgeSampleMaxAge),
	}
	s.standbyLatency = laneLatency{
		quiet: newLatencyWindow(timingMin(c.QuietStandbyTiming, c.HedgeMin), timingMax(c.QuietStandbyTiming, c.HedgeMax), timingInitial(c.QuietStandbyTiming, c.HedgeInitial), c.HedgeSampleMaxAge),
		peak:  newLatencyWindow(timingMin(c.PeakStandbyTiming, c.HedgeMin), timingMax(c.PeakStandbyTiming, c.HedgeMax), timingInitial(c.PeakStandbyTiming, c.HedgeInitial), c.HedgeSampleMaxAge),
	}
	s.preferred.Store(uint32(hfp.Primary))
	if !c.PrimaryEnabled && c.StandbyEnabled {
		s.preferred.Store(uint32(hfp.Standby))
	}
	if c.PeakWindow != "" {
		s.peakStart, s.peakEnd, err = parseWindow(c.PeakWindow)
		if err != nil {
			return nil, err
		}
	}
	return s, nil
}

func timingMin(t Timing, fallback time.Duration) time.Duration {
	if t.Configured {
		return t.Min
	}
	return fallback
}

func timingMax(t Timing, fallback time.Duration) time.Duration {
	if t.Configured {
		return t.Max
	}
	return fallback
}

func timingInitial(t Timing, fallback time.Duration) time.Duration {
	if t.Configured {
		return t.Initial
	}
	return fallback
}

func timingReserve(t Timing, fallback time.Duration) time.Duration {
	if t.Configured {
		return t.Reserve
	}
	return fallback
}

func parseWindow(raw string) (time.Duration, time.Duration, error) {
	parts := strings.Split(raw, "-")
	if len(parts) != 2 {
		return 0, 0, errors.New("peak_window must be HH:MM-HH:MM")
	}
	parse := func(v string) (time.Duration, error) {
		t, err := time.Parse("15:04", v)
		if err != nil || t.Format("15:04") != v {
			return 0, errors.New("peak_window must use valid HH:MM times")
		}
		return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute, nil
	}
	start, err := parse(parts[0])
	if err != nil {
		return 0, 0, err
	}
	end, err := parse(parts[1])
	if err != nil {
		return 0, 0, err
	}
	if start == end {
		return 0, 0, errors.New("peak_window must have distinct endpoints")
	}
	return start, end, nil
}

// PreferredLane reports the first lane selected for subsequent requests.
func (s *Server) PreferredLane() hfp.Lane {
	if s.preferred.Load() == uint32(hfp.Standby) {
		return hfp.Standby
	}
	return hfp.Primary
}

// SetPreferredLane changes only the first lane selected for subsequent requests.
func (s *Server) SetPreferredLane(lane hfp.Lane) {
	if lane == hfp.Primary || lane == hfp.Standby {
		s.preferred.Store(uint32(lane))
	}
}

// DualPhase reports whether dual-phase parallel boost is engaged for primary requests.
func (s *Server) DualPhase() bool {
	return s.dualPhase.Load()
}

// SetDualPhase toggles dual-phase parallel boost (delay=0) when primary is preferred.
func (s *Server) SetDualPhase(active bool) {
	s.dualPhase.Store(active)
}

// PrimarySagSignals returns a channel signaled non-blockingly when live traffic
// observes a primary stall/rescue or primary backend transport failure.
func (s *Server) PrimarySagSignals() <-chan struct{} {
	return s.primarySag
}

func (s *Server) notifyPrimarySag() {
	if s.primarySag == nil {
		return
	}
	select {
	case s.primarySag <- struct{}{}:
	default:
	}
}

// Serve owns the supplied listener and waits for all admitted sessions on return.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	return s.serveListener(ctx, ln, s.serveConn)
}

func (s *Server) serveListener(ctx context.Context, ln net.Listener, handle func(context.Context, net.Conn, time.Time)) error {
	serveCtx, cancel := context.WithCancel(ctx)
	stopClose := context.AfterFunc(serveCtx, func() { closeBestEffort(ln) })
	var wg sync.WaitGroup
	defer func() {
		cancel()
		closeBestEffort(ln)
		stopClose()
		wg.Wait()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if serveCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			cancel()
			return fmt.Errorf("accept: %w", err)
		}
		acceptedAt := time.Now()
		select {
		case s.sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-s.sem; closeBestEffort(conn) }()
				handle(serveCtx, conn, acceptedAt)
			}()
		default:
			closeBestEffort(conn)
		}
	}
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	var lc net.ListenConfig
	socksLn, err := lc.Listen(ctx, "tcp", s.cfg.Listen.String())
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.Listen, err)
	}
	if !s.cfg.HTTPListen.IsValid() {
		return s.Serve(ctx, socksLn)
	}
	httpLn, err := lc.Listen(ctx, "tcp", s.cfg.HTTPListen.String())
	if err != nil {
		closeBestEffort(socksLn)
		return fmt.Errorf("listen HTTP proxy %s: %w", s.cfg.HTTPListen, err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 2)
	go func() { errCh <- s.Serve(runCtx, socksLn) }()
	go func() { errCh <- s.ServeHTTPProxy(runCtx, httpLn) }()
	firstErr := <-errCh
	cancel()
	secondErr := <-errCh
	return errors.Join(firstErr, secondErr)
}

type attemptPlan struct {
	firstEndpoint  netip.AddrPort
	secondEndpoint netip.AddrPort
	firstLatency   *latencyWindow
	secondLatency  *latencyWindow
	firstGroup     int
	secondGroup    int
	delay          time.Duration
	reserve        time.Duration
	hasSecond      bool
	firstPrimary   bool
	dualPhase      bool
}

func (s *Server) SetEndpoints(primary, standby netip.AddrPort) {
	if validEndpoint(primary) {
		p := primary
		s.primaryAddr.Store(&p)
	}
	if validEndpoint(standby) {
		sb := standby
		s.standbyAddr.Store(&sb)
	}
}

func (s *Server) currentEndpoints() (netip.AddrPort, netip.AddrPort) {
	primary := s.cfg.Primary
	if p := s.primaryAddr.Load(); p != nil {
		primary = *p
	}
	standby := s.cfg.Standby
	if sb := s.standbyAddr.Load(); sb != nil {
		standby = *sb
	}
	return primary, standby
}

func (s *Server) plan(now time.Time) attemptPlan {
	firstPrimary := s.preferred.Load() != uint32(hfp.Standby)
	if !s.cfg.PrimaryEnabled {
		firstPrimary = false
	}
	if !s.cfg.StandbyEnabled {
		firstPrimary = true
	}
	primaryEndpoint, standbyEndpoint := s.currentEndpoints()
	firstEndpoint, secondEndpoint := primaryEndpoint, standbyEndpoint
	firstWindows, secondWindows := s.primaryLatency, s.standbyLatency
	if !firstPrimary {
		firstEndpoint, secondEndpoint = standbyEndpoint, primaryEndpoint
		firstWindows, secondWindows = s.standbyLatency, s.primaryLatency
	}
	peak := false
	if s.cfg.PeakWindow != "" {
		local := now.In(s.location)
		minute := time.Duration(local.Hour())*time.Hour + time.Duration(local.Minute())*time.Minute
		peak = s.peakStart < s.peakEnd && minute >= s.peakStart && minute < s.peakEnd ||
			s.peakStart > s.peakEnd && (minute >= s.peakStart || minute < s.peakEnd)
	}

	firstWindow, secondWindow := firstWindows.quiet, secondWindows.quiet
	secondTiming := s.cfg.QuietStandbyTiming
	if !firstPrimary {
		secondTiming = s.cfg.QuietPrimaryTiming
	}
	if peak {
		firstWindow, secondWindow = firstWindows.peak, secondWindows.peak
		secondTiming = s.cfg.PeakStandbyTiming
		if !firstPrimary {
			secondTiming = s.cfg.PeakPrimaryTiming
		}
	}
	firstGroup, secondGroup := 0, 1
	if !firstPrimary {
		firstGroup, secondGroup = secondGroup, firstGroup
	}
	if peak {
		firstGroup, secondGroup = firstGroup+2, secondGroup+2
	}
	p := attemptPlan{
		firstEndpoint: firstEndpoint,
		firstLatency:  firstWindow,
		firstGroup:    firstGroup,
		firstPrimary:  firstPrimary,
	}
	if s.cfg.PrimaryEnabled && s.cfg.StandbyEnabled {
		p.secondGroup = secondGroup
		p.hasSecond = true
		p.secondEndpoint, p.secondLatency = secondEndpoint, secondWindow
		p.delay = firstWindow.current(now)
		if firstPrimary && s.dualPhase.Load() {
			p.delay = 0
			p.dualPhase = true
		}
		p.reserve = timingReserve(secondTiming, s.cfg.HedgeAttemptReserve)
	}
	return p
}

type attemptResult struct {
	conn             net.Conn
	reply            []byte
	denied           bool
	connectSucceeded bool
	canceled         bool
	latency          *latencyWindow
	group            int
	alternate        bool
	elapsed          time.Duration
	completed        time.Time
}

func (s *Server) serveConn(parent context.Context, client net.Conn, acceptedAt time.Time) {
	clientClose := context.AfterFunc(parent, func() { closeBestEffort(client) })
	defer clientClose()
	deadline := acceptedAt.Add(s.cfg.SetupTimeout)
	dialDeadline := deadline.Add(-failureReplyBudget(s.cfg.SetupTimeout))
	if client.SetReadDeadline(dialDeadline) != nil || client.SetWriteDeadline(deadline) != nil {
		return
	}
	setupCtx, cancelSetup := context.WithDeadline(parent, dialDeadline)
	defer cancelSetup()
	if err := negotiate(client); err != nil {
		return
	}
	request, replyCode, err := readRequest(client)
	if err != nil {
		discardBestEffortError(writeReply(client, replyCode))
		return
	}
	if setupCtx.Err() != nil || (!s.cfg.PrimaryEnabled && !s.cfg.StandbyEnabled) {
		discardBestEffortError(writeReply(client, 1))
		return
	}

	plan := s.plan(time.Now())
	result := s.race(setupCtx, cancelSetup, dialDeadline, request, plan)
	if result.conn == nil {
		if result.denied {
			discardBestEffortError(writeAll(client, result.reply))
		} else {
			discardBestEffortError(writeReply(client, 1))
		}
		return
	}

	winner := result.conn
	defer closeBestEffort(winner)
	if parent.Err() != nil || writeAll(client, result.reply) != nil {
		return
	}
	if result.alternate {
		s.metrics.recordRecovery(time.Now())
	}
	if client.SetDeadline(time.Time{}) != nil || winner.SetDeadline(time.Time{}) != nil {
		return
	}
	stop := context.AfterFunc(parent, func() { closeBestEffort(winner) })
	defer stop()
	relay(client, winner)
}

func (s *Server) race(ctx context.Context, cancel context.CancelFunc, dialDeadline time.Time, request []byte, plan attemptPlan) attemptResult {
	if ctx.Err() != nil || !time.Now().Before(dialDeadline) {
		return attemptResult{}
	}
	if !plan.hasSecond {
		return s.raceSingle(ctx, cancel, dialDeadline, request, plan)
	}

	results := make(chan attemptResult, 2)
	outstanding := 0
	defer func() { s.drainAttempts(cancel, results, outstanding, dialDeadline) }()
	launch := func(endpoint netip.AddrPort, latency *latencyWindow, group int, alternate bool) {
		outstanding++
		go func() {
			result := dialAndConnect(ctx, endpoint, request, s.dial)
			result.canceled = canceledAttempt(ctx, result)
			result.latency, result.group, result.alternate = latency, group, alternate
			results <- result
		}()
	}
	alternate := true
	launch(plan.firstEndpoint, plan.firstLatency, plan.firstGroup, false)

	var hedge <-chan time.Time
	launchAlternate := func() {
		alternate = false
		hedge = nil
		if ctx.Err() == nil && time.Now().Before(dialDeadline) {
			launch(plan.secondEndpoint, plan.secondLatency, plan.secondGroup, true)
		}
	}
	delay := max(0, min(plan.delay, time.Until(dialDeadline)-plan.reserve))
	if delay == 0 {
		launchAlternate()
	} else {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		hedge = timer.C
	}

	for outstanding > 0 {
		var result attemptResult
		select {
		case <-ctx.Done():
			return attemptResult{}
		case <-hedge:
			select {
			case result = <-results:
				// Prefer a result already completed before opening the alternate.
			default:
				launchAlternate()
				continue
			}
		case result = <-results:
		}
		s.recordAttemptOutcome(result)
		outstanding--
		if accepted, ok := s.acceptAttempt(ctx, dialDeadline, result); ok {
			s.observePrimarySag(plan, result, true)
			return accepted
		}
		s.observePrimarySag(plan, result, false)
		if result.denied {
			// An explicit backend authorization denial is not a transport
			// failure: do not use failover to circumvent policy.
			return result
		}
		if alternate {
			launchAlternate()
		}
	}
	return attemptResult{}
}

func (s *Server) raceSingle(ctx context.Context, cancel context.CancelFunc, dialDeadline time.Time, request []byte, plan attemptPlan) attemptResult {
	defer cancel()
	result := dialAndConnect(ctx, plan.firstEndpoint, request, s.dial)
	result.canceled = canceledAttempt(ctx, result)
	result.latency, result.group = plan.firstLatency, plan.firstGroup
	s.recordAttemptOutcome(result)
	if accepted, ok := s.acceptAttempt(ctx, dialDeadline, result); ok {
		return accepted
	}
	if result.denied {
		return result
	}
	return attemptResult{}
}

func (s *Server) observePrimarySag(plan attemptPlan, result attemptResult, accepted bool) {
	if !plan.firstPrimary {
		return
	}
	if accepted && result.alternate && !plan.dualPhase {
		s.notifyPrimarySag()
		return
	}
	if !accepted && !result.alternate && !result.canceled && !result.denied {
		s.notifyPrimarySag()
	}
}

func (s *Server) acceptAttempt(ctx context.Context, dialDeadline time.Time, result attemptResult) (attemptResult, bool) {
	if result.conn == nil {
		return attemptResult{}, false
	}
	if ctx.Err() != nil || !time.Now().Before(dialDeadline) {
		closeBestEffort(result.conn)
		return attemptResult{}, false
	}
	s.recordSuccessfulAttempt(result)
	return result, true
}

func (s *Server) drainAttempts(cancel context.CancelFunc, results <-chan attemptResult, outstanding int, dialDeadline time.Time) {
	cancel()
	// An attempt that transferred ownership just before cancellation may
	// still return a connection. Drain exactly the attempts we launched.
	for range outstanding {
		result := <-results
		s.recordAttemptOutcome(result)
		if result.conn != nil {
			if result.completed.Before(dialDeadline) {
				s.recordSuccessfulAttempt(result)
			}
			closeBestEffort(result.conn)
		}
	}
}

func canceledAttempt(ctx context.Context, result attemptResult) bool {
	return !result.connectSucceeded && errors.Is(ctx.Err(), context.Canceled)
}

func (s *Server) recordAttemptOutcome(result attemptResult) {
	if result.connectSucceeded || !result.canceled {
		s.metrics.recordConnectOutcome(result.group, result.connectSucceeded)
	}
}

func (s *Server) recordSuccessfulAttempt(result attemptResult) {
	if result.elapsed > 0 {
		result.latency.add(result.elapsed, result.completed)
		s.metrics.recordConnect(result.group, result.elapsed)
	}
}

func negotiate(c net.Conn) error {
	var header [2]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return fmt.Errorf("read SOCKS greeting header: %w", err)
	}
	if header[0] != 5 || header[1] == 0 {
		return errors.New("invalid SOCKS greeting")
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return fmt.Errorf("read SOCKS authentication methods: %w", err)
	}
	for _, method := range methods {
		if method == 0 {
			return writeAll(c, []byte{5, 0})
		}
	}
	discardBestEffortError(writeAll(c, []byte{5, 0xff}))
	return errors.New("no acceptable authentication method")
}

func readRequest(c net.Conn) ([]byte, byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return nil, 1, fmt.Errorf("read SOCKS request header: %w", err)
	}
	if header[0] != 5 || header[2] != 0 {
		return nil, 1, errors.New("invalid SOCKS request")
	}
	if header[1] != 1 {
		return nil, 7, errors.New("unsupported SOCKS command")
	}
	offset := 4
	domainLength := byte(0)
	switch header[3] {
	case 1:
		offset += 4
	case 4:
		offset += 16
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(c, length[:]); err != nil {
			return nil, 1, fmt.Errorf("read SOCKS request domain length: %w", err)
		}
		if length[0] == 0 {
			return nil, 8, errors.New("empty SOCKS domain")
		}
		domainLength = length[0]
		offset += 1 + int(domainLength)
	default:
		return nil, 8, errors.New("unsupported SOCKS address type")
	}
	frame := make([]byte, offset+2)
	copy(frame, header[:])
	readStart := 4
	if header[3] == 3 {
		frame[4] = domainLength
		readStart = 5
	}
	if _, err := io.ReadFull(c, frame[readStart:]); err != nil {
		return nil, 1, fmt.Errorf("read SOCKS request address: %w", err)
	}
	if binary.BigEndian.Uint16(frame[offset:offset+2]) == 0 {
		return nil, 1, errors.New("zero target port")
	}
	return frame[:offset+2], 0, nil
}

func dialBackend(ctx context.Context, endpoint netip.AddrPort) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return nil, fmt.Errorf("dial standby backend: %w", err)
	}
	return conn, nil
}

func dialAndConnect(ctx context.Context, endpoint netip.AddrPort, request []byte, dial func(context.Context, netip.AddrPort) (net.Conn, error)) attemptResult {
	started := time.Now()
	conn, err := dial(ctx, endpoint)
	if err != nil {
		return attemptResult{}
	}
	stopClose := context.AfterFunc(ctx, func() { closeBestEffort(conn) })
	transferred := false
	defer func() {
		if !transferred {
			stopClose()
			closeBestEffort(conn)
		}
	}()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil || writeAll(conn, []byte{5, 1, 0}) != nil {
		return attemptResult{}
	}
	var method [2]byte
	if _, err = io.ReadFull(conn, method[:]); err != nil || method != [2]byte{5, 0} {
		return attemptResult{}
	}
	if writeAll(conn, request) != nil {
		return attemptResult{}
	}
	reply, err := readBackendReply(conn)
	if err != nil {
		return attemptResult{}
	}
	completed := time.Now()
	if reply[1] != 0 {
		return attemptResult{reply: reply, denied: reply[1] == 2}
	}
	if !stopClose() || ctx.Err() != nil {
		return attemptResult{connectSucceeded: true}
	}
	transferred = true
	return attemptResult{conn: conn, reply: reply, connectSucceeded: true, elapsed: completed.Sub(started), completed: completed}
}

func readBackendReply(c net.Conn) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return nil, fmt.Errorf("read backend SOCKS reply header: %w", err)
	}
	if header[0] != 5 || header[2] != 0 || header[1] > 8 {
		return nil, errors.New("malformed backend SOCKS reply")
	}
	frameLength := 4
	domainLength := byte(0)
	switch header[3] {
	case 1:
		frameLength += 4
	case 4:
		frameLength += 16
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(c, length[:]); err != nil {
			return nil, fmt.Errorf("read backend SOCKS domain length: %w", err)
		}
		if length[0] == 0 {
			return nil, errors.New("empty backend SOCKS domain")
		}
		domainLength = length[0]
		frameLength += 1 + int(domainLength)
	default:
		return nil, errors.New("malformed backend SOCKS address type")
	}
	frame := make([]byte, frameLength+2)
	copy(frame, header[:])
	readStart := 4
	if header[3] == 3 {
		frame[4] = domainLength
		readStart = 5
	}
	if _, err := io.ReadFull(c, frame[readStart:]); err != nil {
		return nil, fmt.Errorf("read backend SOCKS address: %w", err)
	}
	return frame, nil
}

func writeReply(c net.Conn, replyCode byte) error {
	return writeAll(c, []byte{5, replyCode, 0, 1, 0, 0, 0, 0, 0, 0})
}

func writeAll(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := writer.Write(data)
		if err != nil {
			return fmt.Errorf("write SOCKS frame: %w", err)
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func relay(client, backend net.Conn) {
	var wait sync.WaitGroup
	wait.Add(2)
	copyHalf := func(destination, source net.Conn) {
		defer wait.Done()
		if _, err := io.Copy(destination, source); err != nil {
			closeBestEffort(client)
			closeBestEffort(backend)
			return
		}
		if tcp, ok := destination.(*net.TCPConn); ok {
			discardBestEffortError(tcp.CloseWrite())
		}
	}
	go copyHalf(backend, client)
	go copyHalf(client, backend)
	wait.Wait()
}

func closeBestEffort(c io.Closer) {
	discardBestEffortError(c.Close())
}

var discardedBestEffortErrors atomic.Uint64

func discardBestEffortError(err error) {
	if err != nil {
		discardedBestEffortErrors.Add(1)
	}
}
