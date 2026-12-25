//go:build linux

// Package hev runs the Hev SOCKS5 server and verifies its UDP-in-TCP relay.
package hev

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

const (
	probeInterval     time.Duration = 2e9 // 2 seconds
	probeFailureLimit               = 3
	restartDelay      time.Duration = 2e9 // 2 seconds
	shutdownGrace     time.Duration = 3e9 // 3 seconds
	hevProcessName                  = "hev-socks5-server"
	logKeyRetry                     = "retry"
	logKeyDelayMS                   = "delay_ms"
	logKeyListen                    = "listen"
	logKeyProcess                   = "process"
	logKeyName                      = "name"
	logKeyPID                       = "pid"
)

// Service owns one Hev server's health and recovery loop.
type Service struct {
	ready atomic.Bool
}

// Ready reports the result of the most recent check of the running server.
func (s *Service) Ready() bool { return s.ready.Load() }

var (
	errWriteConfig    = errors.New("write Hev configuration")
	errStartHev       = errors.New("start Hev SOCKS5")
	errWaitHev        = errors.New("wait for Hev SOCKS5")
	errUnexpectedExit = errors.New("unexpected Hev SOCKS5 exit")
)

// Run starts and monitors Hev until ctx is canceled. A failed relay probe
// makes Hev unready; repeated failures or a child exit restart only Hev.
func (s *Service) Run(ctx context.Context, cfg config.HevConfig, logger *slog.Logger) {
	s.runWith(ctx, cfg, logger, nativeProcessOps())
}

func (s *Service) runWith(ctx context.Context, cfg config.HevConfig, logger *slog.Logger, ops processOps) {
	defer s.ready.Store(false)
	for ctx.Err() == nil {
		err := s.runAttemptWith(ctx, cfg, logger, ops)
		if ctx.Err() != nil {
			return
		}
		logging.Emit(ctx, logger, slog.LevelWarn, logging.Record{
			Action: logging.EventHevRestartScheduled, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_HEV_RESTART",
			Attrs: []slog.Attr{slog.Group(logKeyRetry, slog.Int64(logKeyDelayMS, restartDelay.Milliseconds()))},
		})
		timer := time.NewTimer(restartDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

type nativeConfigFile interface {
	io.WriteCloser
	Name() string
}

type childProcess interface {
	Done() <-chan struct{}
	Wait() supervisor.Exit
	PID() int
	Stop(ctx context.Context, grace time.Duration) error
}

type processOps struct {
	create func() (nativeConfigFile, error)
	remove func(string) error
	start  func(context.Context, *slog.Logger, string, string) (childProcess, error)
}

func nativeProcessOps() processOps {
	return processOps{
		create: func() (nativeConfigFile, error) { return os.CreateTemp("", "brktun-hev-*.yaml") },
		remove: os.Remove,
		start: func(ctx context.Context, logger *slog.Logger, binary, configPath string) (childProcess, error) {
			// The attempt stops and reaps the child after cancellation or a failed probe.
			return supervisor.Start(context.WithoutCancel(ctx), supervisor.CommandSpec{
				Path:      binary,
				Args:      []string{configPath},
				Env:       []string{}, // The native server needs no gateway credentials or overrides.
				Component: hevProcessName,
				Logger:    logger,
			}, shutdownGrace)
		},
	}
}

func (s *Service) runAttempt(ctx context.Context, cfg config.HevConfig, logger *slog.Logger) error {
	return s.runAttemptWith(ctx, cfg, logger, nativeProcessOps())
}

func (s *Service) runAttemptWith(ctx context.Context, cfg config.HevConfig, logger *slog.Logger, ops processOps) error {
	path, err := ops.writeConfig(cfg)
	if err != nil {
		return fmt.Errorf("%w: %w", errWriteConfig, err)
	}
	defer func() {
		if err := ops.remove(path); err != nil {
			logging.Emit(ctx, logger, slog.LevelWarn, logging.Record{
				Action: logging.EventHevConfigCleanupFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_HEV_CONFIG_CLEANUP",
			})
		}
	}()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start Hev attempt: %w", err)
	}
	proc, err := ops.start(ctx, logger, cfg.Binary, path)
	if err != nil {
		return fmt.Errorf("%w: %w", errStartHev, err)
	}
	defer func() {
		s.ready.Store(false)
		stopChild(ctx, logger, proc)
	}()
	logging.Emit(ctx, logger, slog.LevelInfo, logging.Record{
		Action: logging.EventHevStarted, Outcome: logging.OutcomeSuccess,
		Attrs: []slog.Attr{
			slog.String(logKeyListen, cfg.Listen.String()),
			slog.Group(logKeyProcess, slog.String(logKeyName, hevProcessName), slog.Int(logKeyPID, proc.PID())),
		},
	})
	if err := s.monitor(ctx, cfg, proc.Done(), logger); err != nil {
		return err
	}
	exit := proc.Wait()
	if exit.Err != nil {
		return fmt.Errorf("%w: %w", errWaitHev, exit.Err)
	}
	return fmt.Errorf("%w: process exit class %s code %d", errUnexpectedExit, exit.Class, exit.Code)
}

func stopChild(ctx context.Context, logger *slog.Logger, proc childProcess) {
	if err := proc.Stop(context.WithoutCancel(ctx), shutdownGrace); err != nil && !errors.Is(err, supervisor.ErrAlreadyStopped) {
		logging.Emit(ctx, logger, logging.LevelError, logging.Record{
			Component: logging.ComponentHev, Action: logging.EventProcessStopFailed,
			Outcome: logging.OutcomeFailure, Err: err, ErrorCode: contracts.CodeProcessStop,
			Attrs: []slog.Attr{slog.Group(logKeyProcess, slog.String(logKeyName, hevProcessName), slog.Int(logKeyPID, proc.PID()))},
		})
	}
	<-proc.Done()
}

func (ops processOps) writeConfig(cfg config.HevConfig) (string, error) {
	file, err := ops.create()
	if err != nil {
		return "", err
	}
	workers, ipv6Only, main, misc := cfg.NativeTuning()
	_, writeErr := fmt.Fprintf(file, "main:\n  workers: %d\n  listen-address: '%s'\n  port: %d\n  listen-ipv6-only: %t\n%smisc:\n%s",
		workers, cfg.Listen.Addr(), cfg.Listen.Port(), ipv6Only, main, misc)
	if writeErr == nil && cfg.Auth.Enabled() {
		_, writeErr = fmt.Fprintf(file, "auth:\n  username: %s\n  password: %s\n",
			yamlQuote(cfg.Auth.Username), yamlQuote(cfg.Auth.Password.Reveal()))
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return "", errors.Join(err, ops.remove(file.Name()))
	}
	return file.Name(), nil
}

// yamlQuote renders a validated single-line value as a single-quoted scalar.
func yamlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
