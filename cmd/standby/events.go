package main

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/standby"
	"github.com/dannkenn/brktun/internal/standby/hfp"
	"github.com/dannkenn/brktun/internal/standby/report"
)

const (
	logKeyBackends             = "backends"
	logKeyBuckets              = "buckets"
	logKeyCalibrationRevision  = "calibration_revision"
	logKeyConsecutiveFailures  = "consecutive_failures"
	logKeyConsecutiveSuccesses = "consecutive_successes"
	logKeyDetail               = "detail"
	logKeyDropped              = "dropped"
	logKeyDualPhase            = "dual_phase"
	logKeyFailed               = "failed"
	logKeyFluctuationCount     = "fluctuation_count"
	logKeyHealthy              = "healthy"
	logKeyHFPHealthy           = "hfp_healthy"
	logKeyHTTPListen           = "http_listen"
	logKeyKind                 = "kind"
	logKeyLane                 = "lane"
	logKeyListen               = "listen"
	logKeyObservedAt           = "observed_at"
	logKeyPreferredLane        = "preferred_lane"
	logKeyPreferredPath        = "preferred_path"
	logKeyProbeHealthy         = "probe_healthy"
	logKeyProfile              = "profile"
	logKeyReason               = "reason"
	logKeyRecovered            = "recovered"
	logKeyRecoveryClusters     = "recovery_clusters"
	logKeySucceeded            = "succeeded"
)

type events struct {
	pending chan report.Event
	dropped atomic.Uint64
	logger  *slog.Logger
}

func (e *events) emit(kind report.Kind, message string) {
	select {
	case e.pending <- report.Event{Kind: kind, Message: message, ObservedAt: time.Now()}:
	default:
		e.dropped.Add(1)
	}
}

func (e *events) publish(ctx context.Context, dir string) {
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-e.pending:
			logging.Emit(ctx, e.logger, logging.LevelInfo, logging.Record{
				Action: logging.EventStandbyAlert,
				Attrs:  []slog.Attr{slog.String(logKeyKind, string(event.Kind)), slog.String(logKeyDetail, event.Message), slog.Time(logKeyObservedAt, event.ObservedAt.UTC())},
			})
			if dir != "" {
				if err := report.Publish(dir, event); err != nil {
					logging.Emit(ctx, e.logger, logging.LevelWarn, logging.Record{
						Action: logging.EventStandbyAlertSpoolFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_STANDBY_ALERT_SPOOL",
						Attrs: []slog.Attr{slog.String(logKeyKind, string(event.Kind))},
					})
				}
			}
		}
	}
}

func monitorTelemetry(ctx context.Context, server *standby.Server, e *events) {
	monitorTelemetryEvery(ctx, server, e, time.Second, time.Minute)
}

func emitConnectCounters(ctx context.Context, logger *slog.Logger, preferred hfp.Lane, recovered, clusters uint64, connectTotals [4]standby.ConnectTotals) {
	backendAttrs := make([]slog.Attr, 0, len(connectTotals))
	for _, total := range connectTotals {
		backendAttrs = append(backendAttrs, slog.Group(total.Lane+"_"+total.Profile,
			slog.String(logKeyLane, total.Lane),
			slog.String(logKeyProfile, total.Profile),
			slog.Uint64(logKeySucceeded, total.Succeeded),
			slog.Uint64(logKeyFailed, total.Failed)))
	}
	attrs := append(preferredPathAttrs(preferred),
		slog.Uint64(logKeyRecovered, recovered),
		slog.Uint64(logKeyRecoveryClusters, clusters),
		slog.Attr{Key: logKeyBackends, Value: slog.GroupValue(backendAttrs...)})
	logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
		Action: logging.EventStandbyConnectCounters,
		Attrs:  attrs,
	})
}

func monitorTelemetryEvery(ctx context.Context, server *standby.Server, e *events, alertInterval, histogramInterval time.Duration) {
	alerts := time.NewTicker(alertInterval)
	defer alerts.Stop()
	histograms := time.NewTicker(histogramInterval)
	defer histograms.Stop()
	var lastRecovered, lastClusters uint64
	var lastConnectTotals [4]standby.ConnectTotals
	for {
		select {
		case <-ctx.Done():
			return
		case <-alerts.C:
			recovered, clusters := server.RecoveryTotals()
			connectTotals := server.ConnectAttemptTotals()
			connectChanged := connectTotals != lastConnectTotals
			if recovered != lastRecovered || clusters != lastClusters || connectChanged {
				emitConnectCounters(ctx, e.logger, server.PreferredLane(), recovered, clusters, connectTotals)
			}
			if clusters > lastClusters {
				e.emit(report.ConnectRecoveryCluster, "Several new SOCKS connections needed the alternate lane. This request-level signal did not change HFP preference.")
			}
			if dropped := e.dropped.Swap(0); dropped != 0 {
				logging.Emit(ctx, e.logger, logging.LevelWarn, logging.Record{
					Action: logging.EventStandbyAlertQueueOverflow, Outcome: logging.OutcomeFailure,
					Attrs: []slog.Attr{slog.Uint64(logKeyDropped, dropped)},
				})
			}
			lastRecovered, lastClusters = recovered, clusters
			lastConnectTotals = connectTotals
		case <-histograms.C:
			samples := server.ConnectHistograms()
			preferred := server.PreferredLane()
			for _, histogram := range samples {
				if len(histogram.Buckets) != 0 {
					attrs := append([]slog.Attr{slog.String(logKeyLane, histogram.Lane), slog.String(logKeyProfile, histogram.Profile)},
						preferredPathAttrs(preferred)...)
					attrs = append(attrs, slog.Any(logKeyBuckets, histogram.Buckets))
					logging.Emit(ctx, e.logger, logging.LevelInfo, logging.Record{
						Action: logging.EventStandbyConnectHistogram,
						Attrs:  attrs,
					})
				}
			}
		}
	}
}
