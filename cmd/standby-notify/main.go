package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/standby/report"
)

const (
	logKeyEventDir   = "event_dir"
	logKeyIntervalMS = "interval_ms"
	logKeyTimeoutMS  = "timeout_ms"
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
	if err := run(ctx, os.Args[1:], os.Getenv("WDNS_STANDBY_WEBHOOK_URL"), logger); err != nil {
		logging.Emit(ctx, logger, logging.LevelError, logging.Record{
			Action: logging.EventStandbyNotifyFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_STANDBY_NOTIFY_WORKER",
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

func run(ctx context.Context, args []string, endpoint string, logger *slog.Logger) error {
	flags := flag.NewFlagSet("standby-notify", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", config.DefaultConfigPath, "standby YAML configuration")
	dir := flags.String("event-dir", "", "local standby event spool")
	interval := flags.Duration("interval", 2*time.Second, "delivery check interval")
	timeout := flags.Duration("timeout", 5*time.Second, "per-delivery deadline")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse notification flags: %w", err)
	}
	values, err := config.LoadConfigFile(*configPath, false)
	if err != nil {
		return fmt.Errorf("load notification configuration: %w", err)
	}
	if values["FAILOVER_ENABLED"] != "true" {
		return nil
	}
	if *dir == "" || *interval <= 0 {
		return errors.New("event directory and positive polling interval are required")
	}
	if st, err := os.Stat(*dir); err != nil {
		return fmt.Errorf("inspect event spool: %w", err)
	} else if !st.IsDir() {
		return errors.New("standby event spool must be a directory")
	}
	reporter, err := report.NewReporter(endpoint, *timeout)
	if err != nil {
		return fmt.Errorf("create notification reporter: %w", err)
	}
	logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
		Action: logging.EventStandbyNotifyStarted, Outcome: logging.OutcomeSuccess,
		Attrs: []slog.Attr{
			slog.String(logKeyEventDir, *dir), slog.Int64(logKeyIntervalMS, interval.Milliseconds()), slog.Int64(logKeyTimeoutMS, timeout.Milliseconds()),
		},
	})
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	var warnedAt time.Time
	for ctx.Err() == nil {
		err := reporter.DeliverPending(ctx, *dir)
		if err == nil {
			warnedAt = time.Time{}
		} else if ctx.Err() == nil && time.Since(warnedAt) >= time.Minute {
			rec := logging.Record{
				Action: logging.EventStandbyNotifyDeliveryFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_STANDBY_NOTIFY_DELIVERY",
			}
			if errors.Is(err, report.ErrDiscardedInvalidAlert) {
				rec.Message = "Standby alert record was invalid and discarded"
			}
			logging.Emit(ctx, logger, logging.LevelWarn, rec)
			warnedAt = time.Now()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
	return nil
}
