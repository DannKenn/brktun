package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/recovery"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

const (
	cacheFlushPath   = "/usr/local/sbin/wdns-flush-warp-cache"
	cacheFlushDetail = "cache flush"
	// guardedFlushInterval is the minimum gap between two CacheFlush flushes.
	guardedFlushInterval = time.Hour
)

// CacheFlusher removes WARP daemon state while warp-svc is stopped. Due
// reports whether the last flush is at least interval old.
type CacheFlusher interface {
	Due(ctx context.Context, interval time.Duration) bool
	Flush(ctx context.Context) error
}

// SudoCacheFlusher runs the privileged flush helper.
type SudoCacheFlusher struct {
	Runner supervisor.CommandRunner
	Env    []string
}

func (f SudoCacheFlusher) run(ctx context.Context, mode string) (string, error) {
	result, err := f.Runner.RunCommand(ctx, supervisor.CommandSpec{
		Path: supervisor.DefaultSudoPath,
		Args: []string{cacheFlushPath, mode},
		Env:  f.Env,
	}, supervisor.DefaultGrace)
	if err != nil {
		return "", fmt.Errorf("WARP cache %s: %w", mode, err)
	}
	if result.Exit.Class != supervisor.ExitCode || result.Exit.Code != 0 {
		return "", fmt.Errorf("WARP cache %s failed: %s", mode, result.Exit.Class)
	}
	return result.Exit.Stdout, nil
}

// Due reports whether the last flush is at least interval old. A state that
// was never flushed is due; an unreadable one is not.
func (f SudoCacheFlusher) Due(ctx context.Context, interval time.Duration) bool {
	out, err := f.run(ctx, "last")
	if err != nil {
		return false
	}
	out = strings.TrimSpace(out)
	if out == "" {
		return true
	}
	last, err := strconv.ParseInt(out, 10, 64)
	return err == nil && time.Since(time.Unix(last, 0)) >= interval
}

// Flush removes everything but the registration and its settings.
func (f SudoCacheFlusher) Flush(ctx context.Context) error {
	_, err := f.run(ctx, "flush")
	return err
}

// guardedFlushDue applies the hourly limit of CacheFlush.
func (c *Controller) guardedFlushDue(ctx context.Context) bool {
	return c.config.CacheFlush && c.config.CacheFlusher != nil && c.config.CacheFlusher.Due(ctx, guardedFlushInterval)
}

// alwaysFlushDue applies the operator's interval of CacheFlushAlways.
func (c *Controller) alwaysFlushDue(ctx context.Context) bool {
	return c.config.CacheFlushAlways && c.config.CacheFlusher != nil && c.config.CacheFlusher.Due(ctx, c.config.CacheFlushAlwaysTime)
}

func (c *Controller) flushCache(ctx context.Context) error {
	err := c.config.CacheFlusher.Flush(ctx)
	if err != nil {
		err = fmt.Errorf("flush WARP state: %w", err)
	}
	if c.config.Logger != nil {
		level, outcome := slog.LevelWarn, logging.OutcomeSuccess
		if err != nil {
			level, outcome = slog.LevelError, logging.OutcomeFailure
		}
		logging.Emit(ctx, c.config.Logger, level, logging.Record{
			Component: logging.ComponentWarp,
			Action:    logging.EventRecoveryEscalated,
			Outcome:   outcome,
			Message:   "Flushed WARP state, keeping the registration",
			Err:       err,
		})
	}
	return err
}

// flushRunningWarp stops warp-svc and flushes its state. The next recovery
// tick sees the exited service and starts a fresh one.
func (c *Controller) flushRunningWarp(ctx context.Context) (contracts.Event, error) {
	event := contracts.Event{Type: contracts.EventRecoveryEscalated, Action: recovery.ReconnectWarp, Detail: cacheFlushDetail}
	c.mu.Lock()
	service := c.warp
	c.mu.Unlock()
	err := c.stopAndSettleWarpService(ctx, service)
	if err == nil {
		err = c.flushCache(ctx)
	}
	c.resetMutationBudget()
	c.wan.MarkEscalationAttempt()
	event.Err = err
	return event, err
}

// flushAfterFailedStart clears state for the next container start. The
// caller has already stopped warp-svc.
func (c *Controller) flushAfterFailedStart(ctx context.Context, obs RegistrationObservation, cause error) {
	if c.config.CacheFlusher == nil || obs.State != RegistrationPersisted || errors.Is(cause, context.Canceled) {
		return
	}
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.mutationTimeout())
	defer cancel()
	if c.alwaysFlushDue(flushCtx) || c.guardedFlushDue(flushCtx) {
		// flushCache has logged a failure; the start error stays primary.
		if err := c.flushCache(flushCtx); err != nil {
			return
		}
	}
}
