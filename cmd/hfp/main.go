package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/standby/hfp"
)

const (
	hfpProbeErrorCode          = "E_HFP_PROBE"
	logKeyLane                 = "lane"
	logKeyInterface            = "interface"
	logKeyIntervalMS           = "interval_ms"
	logKeyTimeoutMS            = "timeout_ms"
	logKeyConsecutiveSuccesses = "consecutive_successes"
	logKeyConsecutiveFailures  = "consecutive_failures"
)

func main() {
	if code := runMain(); code != 0 {
		os.Exit(code)
	}
}

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	level := parseLogLevel(os.Getenv("LOG_LEVEL"))
	source, sourceErr := logging.ParseSource(os.Getenv("LOG_SOURCE"))
	logger := logging.NewWithOptions(logging.Options{Level: level, Output: os.Stderr, DisableSource: sourceErr == nil && !source})
	if err := runWithLogger(ctx, os.Args[1:], logger); err != nil {
		logging.Emit(ctx, logger, logging.LevelError, logging.Record{
			Action: logging.EventHFPFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_HFP_WORKER",
		})
		return 2
	}
	return 0
}

func parseLogLevel(raw string) slog.Level {
	level, err := logging.ParseLevel(raw)
	if err != nil {
		return logging.LevelInfo
	}
	return level
}

func run(ctx context.Context, args []string) error {
	return runWithLogger(ctx, args, slog.New(slog.DiscardHandler))
}

func runWithLogger(ctx context.Context, args []string, logger *slog.Logger) error {
	return runWithProbe(ctx, args, logger, hfp.Probe)
}

func runWithProbe(ctx context.Context, args []string, logger *slog.Logger, probeFn func(context.Context, hfp.Config) (bool, error)) error {
	f := flag.NewFlagSet("hfp", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	configPath := f.String("config", config.DefaultConfigPath, "configuration YAML")
	path := f.String("path", "primary", "primary or standby lane")
	iface := f.String("interface", "CloudflareWARP", "WARP interface")
	state := f.String("state-file", "", "atomic observation output file")
	interval := f.Duration("interval", 15*time.Second, "observation interval")
	timeout := f.Duration("timeout", 5*time.Second, "per-cycle probe deadline")
	if e := f.Parse(args); e != nil {
		return fmt.Errorf("parse HFP flags: %w", e)
	}
	values, e := config.LoadConfigFile(*configPath, false)
	if e != nil {
		return fmt.Errorf("load HFP configuration: %w", e)
	}
	if values["FAILOVER_ENABLED"] != "true" {
		return nil
	}
	key := "FAILOVER_PRIMARY_ENABLED"
	if *path == "standby" {
		key = "FAILOVER_STANDBY_ENABLED"
	} else if *path != "primary" {
		return errors.New("-path must be primary or standby")
	}
	if v, ok := values[key]; ok && v != "true" {
		return nil
	}
	if strings.TrimSpace(*state) == "" || *interval <= 0 || *interval > time.Hour {
		return errors.New("state-file and interval in (0,1h] are required")
	}
	c := hfp.Config{
		Interface: *iface,
		Target:    hfp.Target{URL: "https://1.1.1.1/cdn-cgi/trace", Address: netip.MustParseAddrPort("1.1.1.1:443")},
		Timeout:   *timeout,
	}
	if e = c.Validate(); e != nil {
		return fmt.Errorf("validate HFP probe: %w", e)
	}
	logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
		Action: logging.EventHFPStarted, Outcome: logging.OutcomeSuccess,
		Attrs: []slog.Attr{
			slog.String(logKeyLane, *path), slog.String(logKeyInterface, *iface),
			slog.Int64(logKeyIntervalMS, interval.Milliseconds()), slog.Int64(logKeyTimeoutMS, timeout.Milliseconds()),
		},
	})
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	defer func() {
		if err := os.Remove(*state); err != nil && !errors.Is(err, os.ErrNotExist) {
			logging.Emit(ctx, logger, logging.LevelWarn, logging.Record{
				Action: logging.EventHFPObservationCleanupFailed, Outcome: logging.OutcomeFailure,
				Err: err, ErrorCode: "E_HFP_OBSERVATION_CLEANUP", Attrs: []slog.Attr{slog.String(logKeyLane, *path)},
			})
		}
	}()
	var successes, failures uint32
	haveLastHealthy := false
	lastHealthy := false
	for ctx.Err() == nil {
		ok, probeErr := probeFn(ctx, c)
		if ctx.Err() != nil {
			break
		}
		if ok {
			successes = inc(successes)
			failures = 0
		} else {
			failures = inc(failures)
			successes = 0
		}
		if e := hfp.WriteObservation(*state, hfp.Observation{ObservedAt: time.Now().UTC(), Healthy: ok, ConsecutiveSuccesses: successes, ConsecutiveFailures: failures}); e != nil {
			return fmt.Errorf("write HFP observation: %w", e)
		}
		haveLastHealthy, lastHealthy = logHFPObservation(ctx, logger, *path, ok, haveLastHealthy, lastHealthy, successes, failures, probeErr)
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
	return nil
}

func logHFPObservation(ctx context.Context, logger *slog.Logger, lane string, ok, haveLastHealthy, lastHealthy bool, successes, failures uint32, probeErr error) (bool, bool) {
	if !haveLastHealthy || ok != lastHealthy {
		if ok {
			logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
				Action: logging.EventHFPLaneHealthy, Outcome: logging.OutcomeSuccess,
				Attrs: []slog.Attr{slog.String(logKeyLane, lane), slog.Uint64(logKeyConsecutiveSuccesses, uint64(successes))},
			})
		} else {
			logging.Emit(ctx, logger, logging.LevelWarn, logging.Record{
				Action: logging.EventHFPLaneUnhealthy, Outcome: logging.OutcomeFailure, Err: probeErr, ErrorCode: hfpProbeErrorCode,
				Attrs: []slog.Attr{slog.String(logKeyLane, lane), slog.Uint64(logKeyConsecutiveFailures, uint64(failures))},
			})
		}
		return true, ok
	}
	if probeErr != nil && ctx.Err() == nil {
		logging.Emit(ctx, logger, logging.LevelDebug, logging.Record{
			Action: logging.EventHFPProbeFailed, Outcome: logging.OutcomeFailure, Err: probeErr, ErrorCode: hfpProbeErrorCode,
			Attrs: []slog.Attr{slog.String(logKeyLane, lane)},
		})
	}
	return haveLastHealthy, lastHealthy
}

func inc(v uint32) uint32 {
	if v < ^uint32(0) {
		return v + 1
	}
	return v
}
