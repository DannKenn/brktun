package logging

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"
)

// LevelWatch converges the process log level onto a control file so an
// operator can flip DEBUG on (and back off) without a restart: the file
// holds one bare level word ("debug", "info", "warn", "error") and
// removing it reverts to Baseline. Transitions are auditable, never
// silent: each one leaves exactly one log_level.changed line, a
// present-but-unusable file is reported once per distinct error, and the
// first good read after a failure leaves one recovery line.
type LevelWatch struct {
	// Path is the control file; absence means "converge onto Baseline".
	Path string
	// Baseline is the startup level the watch reverts to when Path is
	// removed (the parsed LOG_LEVEL).
	Baseline slog.Level
	// Level is the shared process level var every logger reads.
	Level *slog.LevelVar
	// Logger receives the watch's own lines; nil converges silently.
	Logger *slog.Logger

	applied  slog.Level
	started  bool
	errLatch string
}

// Poll runs one inspection: read the control file, converge Level, and
// leave at most one line per transition (change, new failure, recovery).
func (w *LevelWatch) Poll(ctx context.Context) {
	if w.Level == nil {
		return
	}
	if !w.started {
		w.applied = w.Level.Level()
		w.started = true
	}
	target, err := w.readTarget()
	if err != nil {
		w.reportFailure(ctx, err)
		return
	}
	w.reportRecovery(ctx)
	w.converge(ctx, target)
}

func (w *LevelWatch) readTarget() (slog.Level, error) {
	data, err := os.ReadFile(w.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return w.Baseline, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read log level control file: %w", err)
	}
	raw := strings.TrimSpace(string(data))
	if raw == "" {
		return 0, fmt.Errorf("log level control file %s is empty", w.Path)
	}
	level, err := ParseLevel(raw)
	if err != nil {
		return 0, fmt.Errorf("control file %s: %w", w.Path, err)
	}
	return level, nil
}

func (w *LevelWatch) reportFailure(ctx context.Context, err error) {
	if w.Logger == nil || !w.Logger.Enabled(ctx, LevelWarn) {
		return
	}
	message := Redact(StripANSI(err.Error()))
	if message == w.errLatch {
		return
	}
	w.errLatch = message
	Emit(ctx, w.Logger, LevelWarn, Record{
		Component: ComponentLogging,
		Action:    EventLogLevelWatchFailed,
		Outcome:   OutcomeFailure,
		Message:   "Failed to read log level control file",
		Err:       err,
		ErrorType: classifyLevelWatchError(err),
		Attrs: []slog.Attr{
			slog.String("path", w.Path),
		},
	})
}

func classifyLevelWatchError(err error) ErrorType {
	if t := ClassifyError(err); t != "" {
		return t
	}
	return ErrTypeInvalidConfig
}

func (w *LevelWatch) reportRecovery(ctx context.Context) {
	if w.errLatch == "" {
		return
	}
	w.errLatch = ""
	Emit(ctx, w.Logger, LevelInfo, Record{
		Component: ComponentLogging,
		Action:    EventLogLevelWatchRestored,
		Outcome:   OutcomeSuccess,
		Message:   "Log level control file watch recovered",
		Attrs: []slog.Attr{
			slog.String("path", w.Path),
		},
	})
}

func (w *LevelWatch) converge(ctx context.Context, target slog.Level) {
	if target == w.applied {
		return
	}
	previous := w.applied
	if target < previous {
		w.Level.Set(target)
		w.applied = target
		Emit(ctx, w.Logger, max(target, LevelInfo), Record{
			Component: ComponentLogging,
			Action:    EventLogLevelChanged,
			Outcome:   OutcomeSuccess,
			Message:   "Log level updated",
			Attrs: []slog.Attr{
				slog.Group("log_level",
					slog.String("previous", FormatLevel(previous)),
					slog.String("current", FormatLevel(target)),
				),
			},
		})
		return
	}
	Emit(ctx, w.Logger, max(previous, LevelInfo), Record{
		Component: ComponentLogging,
		Action:    EventLogLevelChanged,
		Outcome:   OutcomeSuccess,
		Message:   "Log level updated",
		Attrs: []slog.Attr{
			slog.Group("log_level",
				slog.String("previous", FormatLevel(previous)),
				slog.String("current", FormatLevel(target)),
			),
		},
	})
	w.Level.Set(target)
	w.applied = target
}
