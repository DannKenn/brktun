package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/standby"
	"github.com/dannkenn/brktun/internal/standby/hfp"
	"github.com/dannkenn/brktun/internal/standby/probe"
)

type probeResult struct{ err error }

// Probe thresholds have already been validated by standby.Config; keep this
// conversion safe even when the monitor is called with an invalid config.
func probeThreshold(value int) uint32 {
	if value <= 0 {
		return 0
	}
	if value > 1<<32-1 {
		return ^uint32(0)
	}
	return uint32(value)
}

func probeRound(ctx context.Context, cfg standby.Config, primary, secondary netip.AddrPort, check func(context.Context, netip.AddrPort, string) error) [2][2]probeResult {
	var result [2][2]probeResult
	backends := [2]netip.AddrPort{primary, secondary}
	enabled := [2]bool{cfg.PrimaryEnabled, cfg.StandbyEnabled}
	var wg sync.WaitGroup
	for lane := range backends {
		if !enabled[lane] {
			continue
		}
		for target := range 2 {
			wg.Add(1)
			go func(lane, target int) {
				defer wg.Done()
				probeCtx, cancel := context.WithTimeout(ctx, cfg.Probe.Timeout)
				defer cancel()
				result[lane][target].err = check(probeCtx, backends[lane], cfg.Probe.Targets[target])
			}(lane, target)
		}
	}
	wg.Wait()
	return result
}

func monitorSOCKSProbe(ctx context.Context, server *standby.Server, cfg standby.Config, logger *slog.Logger) {
	monitorSOCKSProbeWithCheck(ctx, server, cfg, logger, probe.Check)
}

func monitorSOCKSProbeWithCheck(ctx context.Context, server *standby.Server, cfg standby.Config, logger *slog.Logger, check func(context.Context, netip.AddrPort, string) error) {
	var lanes [2]probeLane
	preference := probePreference{preferred: hfp.Primary, failures: probeThreshold(cfg.Probe.FailureThreshold), successes: probeThreshold(cfg.Probe.SuccessThreshold)}
	ticker := time.NewTicker(cfg.Probe.Interval)
	defer ticker.Stop()
	maxAge := cfg.HFPObservationInterval * time.Duration(cfg.HFPMissedTolerance+1)
	client := &http.Client{Timeout: max(cfg.HFPObservationInterval, 250*time.Millisecond)}
	started := time.Now()
	for ctx.Err() == nil {
		primary, secondary := server.ProbeEndpoints()
		result := probeRound(ctx, cfg, primary, secondary, check)
		if ctx.Err() != nil {
			return
		}
		observeProbeLanes(cfg, &lanes, result)
		if cfg.PrimaryEnabled && cfg.StandbyEnabled {
			updateProbePreference(ctx, logger, server, cfg, &preference, lanes)
			logProbeHFPDisagreements(ctx, logger, cfg, client, maxAge, started, lanes)
		}
		logProbeLanes(ctx, logger, server, cfg, lanes, result)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func observeProbeLanes(cfg standby.Config, lanes *[2]probeLane, result [2][2]probeResult) {
	for i, enabled := range [2]bool{cfg.PrimaryEnabled, cfg.StandbyEnabled} {
		if enabled {
			lanes[i].observe(result[i][0].err == nil, result[i][1].err == nil)
		}
	}
}

func logProbeLanes(ctx context.Context, logger *slog.Logger, server *standby.Server, cfg standby.Config, lanes [2]probeLane, result [2][2]probeResult) {
	preferred := server.PreferredLane()
	for i, enabled := range [2]bool{cfg.PrimaryEnabled, cfg.StandbyEnabled} {
		if !enabled {
			continue
		}
		lane := lanes[i]
		path := probePathName(hfp.Lane(i))
		record := logging.Record{
			Action:  logging.EventStandbyProbeRound,
			Outcome: logging.OutcomeSuccess,
			Attrs: []slog.Attr{
				slog.String(logKeyLane, probeLaneName(i)),
				slog.String(logKeyPreferredLane, probeLaneName(int(preferred))),
				slog.String("probed_path", path),
				slog.String(logKeyPreferredPath, probePathName(preferred)),
				slog.Bool(logKeyHealthy, lane.healthy),
				slog.Bool(path+"_target_1_healthy", result[i][0].err == nil),
				slog.Bool(path+"_target_2_healthy", result[i][1].err == nil),
				slog.Uint64(logKeyConsecutiveSuccesses, uint64(lane.successes)),
				slog.Uint64(logKeyConsecutiveFailures, uint64(lane.failures)),
			},
		}
		if !lane.healthy {
			record.Outcome = logging.OutcomeFailure
			record.Err = errors.Join(result[i][0].err, result[i][1].err)
			record.ErrorCode = "E_STANDBY_PROBE"
		}
		logging.Emit(ctx, logger, logging.LevelInfo, record)
	}
}

func updateProbePreference(ctx context.Context, logger *slog.Logger, server *standby.Server, cfg standby.Config, preference *probePreference, lanes [2]probeLane) {
	if !cfg.Probe.DecisionEnabled {
		return
	}
	previous := preference.preferred
	var current hfp.Lane
	switch {
	case cfg.PreemptPrimary && lanes[0].healthy:
		preference.preferred = hfp.Primary
		current = hfp.Primary
	case !cfg.PreemptPrimary && previous == hfp.Standby:
		// Without preemption the standby keeps serving new connections until it
		// becomes unhealthy while the primary is healthy.
		if !lanes[1].healthy && lanes[0].healthy {
			preference.preferred = hfp.Primary
		}
		current = preference.preferred
	default:
		current = preference.observe(lanes[0], lanes[1])
	}
	if current == previous {
		return
	}
	server.SetPreferredLane(current)
	attrs := make([]slog.Attr, 0, 3)
	attrs = append(attrs, slog.String(logKeyLane, probeLaneName(int(current))))
	attrs = append(attrs, preferredPathAttrs(current)...)
	logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
		Action:  logging.EventStandbyProbePreference,
		Outcome: logging.OutcomeSuccess,
		Attrs:   attrs,
	})
}

func probePathName(lane hfp.Lane) string {
	if lane == hfp.Standby {
		return "cold"
	}
	return "hot"
}

func probeLaneName(lane int) string {
	if lane == 1 {
		return "standby"
	}
	return "primary"
}

func preferredPathAttrs(lane hfp.Lane) []slog.Attr {
	return []slog.Attr{
		slog.String(logKeyPreferredLane, probeLaneName(int(lane))),
		slog.String(logKeyPreferredPath, probePathName(lane)),
	}
}

func logProbeHFPDisagreements(ctx context.Context, logger *slog.Logger, cfg standby.Config, client *http.Client, maxAge time.Duration, started time.Time, lanes [2]probeLane) {
	var p, s hfp.Observation
	var pf, sf bool
	var pErr, sErr error
	if cfg.HFPPrimaryURL != "" && cfg.HFPStandbyURL != "" {
		p, pf, pErr, s, sf, sErr = readHFPURLs(ctx, client, cfg.HFPPrimaryURL, cfg.HFPStandbyURL, maxAge)
	} else if cfg.HFPStateDir != "" {
		p, pf, pErr, s, sf, sErr = readHFPFiles(cfg.HFPStateDir, time.Now(), maxAge)
	}
	if ctx.Err() != nil {
		return
	}
	pf = pf && pErr == nil
	sf = sf && sErr == nil
	for i, item := range [2]struct {
		obs   hfp.Observation
		fresh bool
	}{{p, pf}, {s, sf}} {
		if !item.fresh || item.obs.ObservedAt.Before(started) || item.obs.Healthy == lanes[i].healthy {
			continue
		}
		name := "primary"
		if i == 1 {
			name = "standby"
		}
		logging.Emit(ctx, logger, logging.LevelWarn, logging.Record{Action: logging.EventStandbyProbeDisagreement, Outcome: logging.OutcomeUnknown, Attrs: []slog.Attr{slog.String(logKeyLane, name), slog.Bool(logKeyHFPHealthy, item.obs.Healthy), slog.Bool(logKeyProbeHealthy, lanes[i].healthy)}})
	}
}
