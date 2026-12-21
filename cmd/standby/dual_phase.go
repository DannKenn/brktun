package main

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/standby"
	"github.com/dannkenn/brktun/internal/standby/hfp"
)

const (
	fluctuationReasonHFPFailure     = "hfp_probe_failure"
	fluctuationReasonHFPStale       = "hfp_primary_stale"
	fluctuationReasonLiveRecovery   = "live_connect_recovery"
	fluctuationReasonFailbackWarmup = "primary_failback_stabilizing"
)

// dualPhaseState tracks primary path fluctuations (brownouts, stale HFP reads,
// live request rescues, and post-failback warm-up) and engages 0ms parallel
// dual-phase boosting with the standby until the primary stabilizes.
type dualPhaseState struct {
	active           bool
	fluctuationCount uint64
	lastFluctuation  time.Time
	stabilizeWindow  time.Duration
	failbackAfter    uint32
	standbyHealthy   bool
}

func newDualPhaseState(failbackAfter uint32, stabilizeWindow time.Duration) dualPhaseState {
	return dualPhaseState{
		failbackAfter:   failbackAfter,
		stabilizeWindow: stabilizeWindow,
	}
}

func (s *dualPhaseState) onLiveSag(now time.Time, preferred hfp.Lane) (changed, active bool, count uint64) {
	if preferred != hfp.Primary || !s.standbyHealthy {
		return false, s.active, s.fluctuationCount
	}
	s.lastFluctuation = now
	if s.active {
		return false, true, s.fluctuationCount
	}
	s.active = true
	s.fluctuationCount++
	return true, true, s.fluctuationCount
}

func (s *dualPhaseState) onHFP(
	now time.Time,
	preferred hfp.Lane,
	primary hfp.Observation,
	primaryFresh, standbyHealthy bool,
) (changed, active bool, reason string, count uint64) {
	s.standbyHealthy = standbyHealthy
	if preferred != hfp.Primary || !standbyHealthy {
		if !s.active {
			return false, false, "", s.fluctuationCount
		}
		s.active = false
		return true, false, "", s.fluctuationCount
	}
	if reason = primaryFluctuationReason(primary, primaryFresh, s.failbackAfter); reason != "" {
		s.lastFluctuation = now
		if s.active {
			return false, true, "", s.fluctuationCount
		}
		s.active = true
		s.fluctuationCount++
		return true, true, reason, s.fluctuationCount
	}
	if !s.active || now.Sub(s.lastFluctuation) < s.stabilizeWindow {
		return false, s.active, "", s.fluctuationCount
	}
	s.active = false
	return true, false, "", s.fluctuationCount
}

func primaryFluctuationReason(primary hfp.Observation, primaryFresh bool, failbackAfter uint32) string {
	if !primaryFresh {
		return fluctuationReasonHFPStale
	}
	if !primary.Healthy {
		return fluctuationReasonHFPFailure
	}
	if primary.ConsecutiveSuccesses < failbackAfter {
		return fluctuationReasonFailbackWarmup
	}
	return ""
}

type dualPhaseController struct {
	mu     sync.Mutex
	state  dualPhaseState
	server *standby.Server
	logger *slog.Logger
	now    func() time.Time
}

func newDualPhaseController(server *standby.Server, cfg standby.Config, logger *slog.Logger) *dualPhaseController {
	return &dualPhaseController{
		state:  newDualPhaseState(cfg.HFPFailbackAfter, cfg.DualPhaseStabilizeWindow),
		server: server,
		logger: logger,
		now:    time.Now,
	}
}

func (c *dualPhaseController) observeLiveSag(ctx context.Context) {
	c.mu.Lock()
	preferred := c.server.PreferredLane()
	changed, active, count := c.state.onLiveSag(c.now(), preferred)
	if changed {
		c.server.SetDualPhase(active)
	}
	c.mu.Unlock()
	if !changed {
		return
	}
	c.logFluctuation(ctx, preferred, fluctuationReasonLiveRecovery, count, 0)
}

func (c *dualPhaseController) observeHFP(
	ctx context.Context,
	preferred hfp.Lane,
	primary hfp.Observation,
	primaryFresh, standbyHealthy bool,
) {
	c.mu.Lock()
	changed, active, reason, count := c.state.onHFP(c.now(), preferred, primary, primaryFresh, standbyHealthy)
	if changed {
		c.server.SetDualPhase(active)
	}
	c.mu.Unlock()
	if !changed {
		return
	}
	if active {
		c.logFluctuation(ctx, preferred, reason, count, primary.ConsecutiveFailures)
		return
	}
	if preferred == hfp.Primary && primaryFresh && primary.Healthy {
		c.logStabilized(ctx, preferred, primary.ConsecutiveSuccesses)
	}
}

func (c *dualPhaseController) runLiveSagLoop(ctx context.Context) {
	signals := c.server.PrimarySagSignals()
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			c.observeLiveSag(ctx)
		}
	}
}

func (c *dualPhaseController) logFluctuation(ctx context.Context, preferred hfp.Lane, reason string, count uint64, failures uint32) {
	attrs := make([]slog.Attr, 0, 6)
	attrs = append(attrs, preferredPathAttrs(preferred)...)
	attrs = append(attrs,
		slog.String(logKeyReason, reason),
		slog.Bool(logKeyDualPhase, true),
		slog.Uint64(logKeyFluctuationCount, count),
		slog.Uint64(logKeyConsecutiveFailures, uint64(failures)),
	)
	level := logging.LevelWarn
	outcome := logging.OutcomeFailure
	if reason == fluctuationReasonHFPStale || reason == fluctuationReasonFailbackWarmup {
		level = logging.LevelInfo
		outcome = logging.OutcomeSuccess
	}
	logging.Emit(ctx, c.logger, level, logging.Record{
		Action:  logging.EventStandbyPrimaryFluctuation,
		Outcome: outcome,
		Attrs:   attrs,
	})
}

func (c *dualPhaseController) logStabilized(ctx context.Context, preferred hfp.Lane, successes uint32) {
	attrs := make([]slog.Attr, 0, 4)
	attrs = append(attrs, preferredPathAttrs(preferred)...)
	attrs = append(attrs,
		slog.Bool(logKeyDualPhase, false),
		slog.Uint64(logKeyConsecutiveSuccesses, uint64(successes)),
	)
	logging.Emit(ctx, c.logger, logging.LevelInfo, logging.Record{
		Action:  logging.EventStandbyPrimaryStabilized,
		Outcome: logging.OutcomeSuccess,
		Attrs:   attrs,
	})
}
