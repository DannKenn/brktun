//go:build linux

package netpath

import (
	"time"

	"github.com/dannkenn/brktun/internal/runtime/contracts"
)

const unknownText = "unknown"

type (
	Timer     = contracts.Timer
	Clock     = contracts.Clock
	RealClock = contracts.RealClock
)

type WANPhase uint8

const (
	WANStable WANPhase = iota
	WANUnavailablePhase
	WANPassiveGrace
	WANStableWindow
	WANEscalating
)

func (p WANPhase) String() string {
	switch p {
	case WANStable:
		return "stable"
	case WANUnavailablePhase:
		return "wan-unavailable"
	case WANPassiveGrace:
		return "passive-grace"
	case WANStableWindow:
		return "stable-window"
	case WANEscalating:
		return "escalate"
	default:
		return unknownText
	}
}

type WANAction uint8

const (
	WANObserve WANAction = iota
	WANSuppressMutation
	WANNaturalRecovery
	WANEscalate
	// WANSoftRecovery is a data-plane-only failure: the tunnel still
	// reports connected, so local repair gets a grace window before an
	// expensive warp reconnect is allowed.
	WANSoftRecovery
)

func (a WANAction) String() string {
	switch a {
	case WANObserve:
		return "observe"
	case WANSuppressMutation:
		return "suppress-mutation"
	case WANNaturalRecovery:
		return "natural-recovery"
	case WANEscalate:
		return "escalate"
	case WANSoftRecovery:
		return "soft-recovery"
	default:
		return unknownText
	}
}

type WANRecoveryConfig struct {
	PassiveGrace time.Duration
	StableWindow time.Duration
	// DataPlaneGrace bounds local data-plane repair before a tunnel that
	// still reports connected is treated as stale and reconnected. Zero
	// selects three passive-grace windows.
	DataPlaneGrace time.Duration
	Clock          Clock
}

type WANRecovery struct {
	config      WANRecoveryConfig
	phase       WANPhase
	startedAt   time.Time
	deadline    time.Time
	timer       Timer
	lastAction  WANAction
	softStarted time.Time
}

func NewWANRecovery(config WANRecoveryConfig) *WANRecovery {
	if config.PassiveGrace <= 0 {
		config.PassiveGrace = 10 * time.Second
	}
	if config.StableWindow <= 0 {
		config.StableWindow = 15 * time.Second
	}
	if config.DataPlaneGrace <= 0 {
		config.DataPlaneGrace = 3 * config.PassiveGrace
	}
	if config.Clock == nil {
		config.Clock = RealClock{}
	}
	return &WANRecovery{config: config, phase: WANStable, lastAction: WANObserve}
}

func (r *WANRecovery) Phase() WANPhase       { return r.phase }
func (r *WANRecovery) LastAction() WANAction { return r.lastAction }

// Now exposes the configured clock so callers sharing the recovery FSM use
// one time source (fake clocks in tests, real clock in production).
func (r *WANRecovery) Now() time.Time { return r.config.Clock.Now() }

// MarkEscalationAttempt starts a fresh bounded passive window after an
// explicit recovery command. A second command is therefore impossible until
// natural recovery has had another grace/stability opportunity.
func (r *WANRecovery) MarkEscalationAttempt() {
	if r.timer != nil {
		r.timer.Stop()
	}
	now := r.config.Clock.Now()
	r.phase = WANPassiveGrace
	r.startedAt = now
	r.deadline = now.Add(r.config.PassiveGrace)
	r.timer = r.config.Clock.NewTimer(r.config.PassiveGrace)
	r.lastAction = WANObserve
	r.softStarted = time.Time{}
}

// StepUnderlay evaluates recovery state transitions using PathHealth from
// UnderlayTracker rather than a raw boolean: only verified PathUnavailable
// suppresses WARP mutations; PathNotObservable, PathDegraded, and PathUnknown
// allow WARP recovery to proceed.
func (r *WANRecovery) StepUnderlay(underlay PathHealth, tunnelReady, dataReady bool) WANAction {
	return r.Step(underlay != PathUnavailable, tunnelReady, dataReady)
}

// UnderlayTrackerConfig bounds consecutive round hysteresis for underlay health.
type UnderlayTrackerConfig struct {
	FailureThreshold  int
	RecoveryThreshold int
}

func (c UnderlayTrackerConfig) normalized() UnderlayTrackerConfig {
	if c.FailureThreshold <= 0 {
		c.FailureThreshold = 3
	}
	if c.RecoveryThreshold <= 0 {
		c.RecoveryThreshold = 2
	}
	return c
}

// UnderlayTransition reports the observable edge outcomes of one tracker update.
type UnderlayTransition struct {
	Health           PathHealth
	IncidentStarted  bool
	IncidentResolved bool
	IgnoredDuplicate bool
}

// UnderlayTracker enforces quorum hysteresis, duplicate-round deduplication, and
// incident-latch preservation across unobservable intervals.
type UnderlayTracker struct {
	Health               PathHealth
	ConsecutiveFailures  int
	ConsecutiveSuccesses int
	IncidentActive       bool
	lastRoundID          uint64
	hasLastRound         bool
	cfg                  UnderlayTrackerConfig
}

func NewUnderlayTracker(cfg UnderlayTrackerConfig) *UnderlayTracker {
	return &UnderlayTracker{
		Health: PathUnknown,
		cfg:    cfg.normalized(),
	}
}

// Observe advances the tracker using a completed UnderlayProbeOutcome.
// Duplicate or zero RoundIDs are ignored so multi-tick re-evaluation cannot
// synthesize extra failures or successes. PathNotObservable / PathUnknown reset
// consecutive failure/success streaks while preserving IncidentActive.
func (t *UnderlayTracker) Observe(outcome UnderlayProbeOutcome) UnderlayTransition {
	if outcome.RoundID == 0 || (t.hasLastRound && outcome.RoundID <= t.lastRoundID) {
		return UnderlayTransition{Health: t.Health, IgnoredDuplicate: true}
	}
	t.lastRoundID = outcome.RoundID
	t.hasLastRound = true

	switch outcome.Health {
	case PathNotObservable, PathNotApplicable, PathUnknown:
		t.ConsecutiveFailures = 0
		t.ConsecutiveSuccesses = 0
		t.Health = outcome.Health
		return UnderlayTransition{Health: t.Health}
	case PathHealthy:
		t.ConsecutiveFailures = 0
		t.ConsecutiveSuccesses++
		if !t.IncidentActive {
			t.Health = PathHealthy
			return UnderlayTransition{Health: t.Health}
		}
		if t.ConsecutiveSuccesses >= t.cfg.RecoveryThreshold {
			t.IncidentActive = false
			t.Health = PathHealthy
			return UnderlayTransition{Health: t.Health, IncidentResolved: true}
		}
		t.Health = PathUnavailable
		return UnderlayTransition{Health: t.Health}
	case PathDegraded, PathUnavailable:
		return t.observeFailure()
	default:
		return t.observeFailure()
	}
}

func (t *UnderlayTracker) observeFailure() UnderlayTransition {
	t.ConsecutiveSuccesses = 0
	t.ConsecutiveFailures++
	if t.ConsecutiveFailures >= t.cfg.FailureThreshold {
		wasIncident := t.IncidentActive
		t.IncidentActive = true
		t.Health = PathUnavailable
		return UnderlayTransition{Health: t.Health, IncidentStarted: !wasIncident}
	}
	if t.IncidentActive {
		t.Health = PathUnavailable
		return UnderlayTransition{Health: t.Health}
	}
	t.Health = PathDegraded
	return UnderlayTransition{Health: t.Health}
}

// Step consumes WAN availability plus either one combined readiness bit
// (backward-compatible two-argument form) or independent tunnel and data-plane
// bits (three-argument form). While WAN is unavailable it never mutates WARP
// state. A data-plane-only failure gets a soft-recovery grace before it is
// escalated as a stale tunnel, so a transient probe miss cannot trigger an
// immediate reconnect. Tunnel loss keeps the original passive-grace path.
func (r *WANRecovery) Step(wanAvailable bool, readiness ...bool) WANAction {
	tunnelReady, dataPlaneReady := false, false
	if len(readiness) > 0 {
		tunnelReady = readiness[0]
		dataPlaneReady = tunnelReady
	}
	if len(readiness) > 1 {
		dataPlaneReady = readiness[1]
	}
	if wanAvailable && tunnelReady && !dataPlaneReady {
		now := r.Now()
		if r.softStarted.IsZero() {
			r.softStarted = now
			if r.timer != nil {
				r.timer.Stop()
				r.timer = nil
			}
			r.phase = WANPassiveGrace
		}
		if now.Sub(r.softStarted) < r.config.DataPlaneGrace {
			r.lastAction = WANSoftRecovery
			return r.lastAction
		}
		r.phase = WANEscalating
		r.lastAction = WANEscalate
		return r.lastAction
	}
	if !r.softStarted.IsZero() {
		r.softStarted = time.Time{}
		if wanAvailable && !tunnelReady {
			// Tunnel loss is a new failure mode, not expiry of the
			// data-plane grace. Give it its own passive window.
			r.phase = WANStable
		}
	}
	return r.step(wanAvailable, tunnelReady && dataPlaneReady)
}

func (r *WANRecovery) step(wanAvailable, warpReady bool) WANAction {
	now := r.config.Clock.Now()
	if !wanAvailable {
		if r.timer != nil {
			r.timer.Stop()
			r.timer = nil
		}
		r.phase = WANUnavailablePhase
		r.lastAction = WANSuppressMutation
		return r.lastAction
	}
	switch r.phase {
	case WANStable:
		if warpReady {
			r.lastAction = WANObserve
		} else {
			r.phase = WANPassiveGrace
			r.startedAt = now
			r.deadline = now.Add(r.config.PassiveGrace)
			r.timer = r.config.Clock.NewTimer(r.config.PassiveGrace)
			r.lastAction = WANObserve
		}
	case WANUnavailablePhase:
		r.phase = WANPassiveGrace
		r.startedAt = now
		r.deadline = now.Add(r.config.PassiveGrace)
		r.timer = r.config.Clock.NewTimer(r.config.PassiveGrace)
		r.lastAction = WANObserve
	case WANPassiveGrace:
		switch {
		case warpReady:
			r.phase = WANStableWindow
			r.deadline = now.Add(r.config.StableWindow)
			if r.timer != nil {
				r.timer.Stop()
			}
			r.timer = r.config.Clock.NewTimer(r.config.StableWindow)
			r.lastAction = WANNaturalRecovery
		case now.Before(r.deadline) && !timerFired(r.timer):
			r.lastAction = WANObserve
		default:
			r.phase = WANEscalating
			r.lastAction = WANEscalate
		}
	case WANStableWindow:
		switch {
		case warpReady && now.Before(r.deadline) && !timerFired(r.timer):
			r.lastAction = WANNaturalRecovery
		case warpReady:
			r.phase = WANStable
			r.lastAction = WANNaturalRecovery
		default:
			r.phase = WANEscalating
			r.lastAction = WANEscalate
		}
	case WANEscalating:
		if warpReady {
			r.phase = WANStableWindow
			r.deadline = now.Add(r.config.StableWindow)
			if r.timer != nil {
				r.timer.Stop()
			}
			r.timer = r.config.Clock.NewTimer(r.config.StableWindow)
			r.lastAction = WANNaturalRecovery
		} else {
			r.lastAction = WANEscalate
		}
	default:
		r.phase = WANEscalating
		r.lastAction = WANEscalate
	}
	return r.lastAction
}

func timerFired(timer Timer) bool {
	if timer == nil {
		return false
	}
	select {
	case <-timer.C():
		return true
	default:
		return false
	}
}
