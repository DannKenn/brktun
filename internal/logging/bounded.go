package logging

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"time"
)

// DefaultDrainTimeout bounds the flush of the async log ring on
// termination paths. A healthy sink drains in microseconds; a wedged sink
// costs at most this budget instead of hanging shutdown. Shared by the
// controller's drainLogs and by main's exit-path drain so both agree.
const DefaultDrainTimeout = time.Second

// DefaultAsyncLogCapacity bounds the async handler ring: at most this many
// records wait for a stalled sink. Memory is fixed at construction (no
// growth path); overflow drops the oldest records first so the newest
// evidence — typically the failure being shut down over — survives.
const DefaultAsyncLogCapacity = 256

// asyncLogShared is the single ring, worker and counters shared by a handler
// tree: WithAttrs/WithGroup derivatives enqueue into the same bounded
// buffer, so every record produced through the tree (child output included)
// honors one memory bound and one drain.
type asyncLogShared struct {
	mu      sync.Mutex
	buf     []queuedRecord
	start   int
	count   int
	dropped uint64

	wake   chan struct{}
	done   chan struct{}
	exited chan struct{}
	closed bool
}

type queuedRecord struct {
	dest   slog.Handler
	record slog.Record
}

// AsyncBoundedHandler decouples log producers from a potentially stalled
// sink. Handle never blocks: records are appended to a fixed-capacity ring
// drained by a single worker; overflow overwrites the oldest record and
// counts it as dropped. Shutdown paths call Drain to flush within a budget
// instead of hanging on the sink. Dropped records are counted (never
// silently lost); termination failures themselves still travel as returned
// errors, not logs, so drops never hide them.
type AsyncBoundedHandler struct {
	next   slog.Handler
	shared *asyncLogShared
}

// NewBounded wraps next so producers never block on it. Intake stops at
// Drain, not at owner cancellation, so shutdown records can still flush.
func NewBounded(ctx context.Context, next slog.Handler, capacity int) *AsyncBoundedHandler {
	if capacity <= 0 {
		capacity = DefaultAsyncLogCapacity
	}
	shared := &asyncLogShared{
		buf:    make([]queuedRecord, capacity),
		wake:   make(chan struct{}, 1),
		done:   make(chan struct{}),
		exited: make(chan struct{}),
	}
	go shared.loop(context.WithoutCancel(ctx))
	return &AsyncBoundedHandler{next: next, shared: shared}
}

// NewBoundedLogger builds a logger whose records flow through a bounded
// async handler into a JSON handler on output.
func NewBoundedLogger(ctx context.Context, leveler slog.Leveler, output io.Writer, capacity int) *slog.Logger {
	return NewBoundedLoggerWithOptions(ctx, Options{Level: leveler, Output: output}, capacity)
}

// NewBoundedLoggerWithOptions builds a schema-enforcing bounded async logger.
func NewBoundedLoggerWithOptions(ctx context.Context, opts Options, capacity int) *slog.Logger {
	return slog.New(NewBounded(ctx, NewWithOptions(opts).Handler(), capacity))
}

// NewControllerLogger builds the production controller logger: async and
// bounded at DefaultAsyncLogCapacity so a wedged sink (full pipe, stalled
// stderr) can neither block the child-output emitters nor hang Shutdown and
// abortStartup.
func NewControllerLogger(ctx context.Context, leveler slog.Leveler, output io.Writer) *slog.Logger {
	return NewControllerLoggerWithOptions(ctx, Options{Level: leveler, Output: output})
}

// NewControllerLoggerWithOptions builds the production controller logger from Options.
func NewControllerLoggerWithOptions(ctx context.Context, opts Options) *slog.Logger {
	return NewBoundedLoggerWithOptions(ctx, opts, DefaultAsyncLogCapacity)
}

func (h *AsyncBoundedHandler) SourceEnabled() bool {
	return sourceEnabled(h.next)
}

func (h *AsyncBoundedHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *AsyncBoundedHandler) Handle(_ context.Context, record slog.Record) error {
	s := h.shared
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		s.dropped++
		return nil
	}
	entry := queuedRecord{dest: h.next, record: record}
	if s.count == len(s.buf) {
		s.buf[s.start] = entry
		s.start = (s.start + 1) % len(s.buf)
		s.dropped++
	} else {
		s.buf[(s.start+s.count)%len(s.buf)] = entry
		s.count++
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

func (h *AsyncBoundedHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &AsyncBoundedHandler{next: h.next.WithAttrs(attrs), shared: h.shared}
}

func (h *AsyncBoundedHandler) WithGroup(name string) slog.Handler {
	return &AsyncBoundedHandler{next: h.next.WithGroup(name), shared: h.shared}
}

func (s *asyncLogShared) loop(ctx context.Context) {
	defer close(s.exited)
	for {
		s.mu.Lock()
		for s.count == 0 && !s.closed {
			s.mu.Unlock()
			select {
			case <-s.wake:
			case <-s.done:
			}
			s.mu.Lock()
		}
		if s.count == 0 {
			s.mu.Unlock()
			return
		}
		entry := s.buf[s.start]
		s.start = (s.start + 1) % len(s.buf)
		s.count--
		s.mu.Unlock()
		if err := entry.dest.Handle(ctx, entry.record); err != nil {
			s.mu.Lock()
			s.dropped++
			s.mu.Unlock()
		}
	}
}

// Drain stops intake and waits up to timeout for the worker to finish.
// Records still queued are delivered best-effort: the worker keeps flushing
// after Drain returns until the queue is empty, then exits. Post-drain
// records are dropped and counted. Idempotent.
func (h *AsyncBoundedHandler) Drain(timeout time.Duration) {
	s := h.shared
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.mu.Unlock()
	if already {
		return
	}
	close(s.done)
	select {
	case <-s.exited:
	case <-time.After(timeout):
	}
}

// Dropped reports how many records were discarded (overflow or post-drain).
func (h *AsyncBoundedHandler) Dropped() uint64 {
	s := h.shared
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

// DrainLogger flushes a bounded async logger before process exit. It is a
// no-op for any other handler (including nil). Idempotent.
func DrainLogger(logger *slog.Logger, timeout time.Duration) {
	if logger == nil {
		return
	}
	if drainer, ok := logger.Handler().(interface{ Drain(timeout time.Duration) }); ok {
		drainer.Drain(timeout)
	}
}

// Closed reports whether Drain has stopped intake.
func (h *AsyncBoundedHandler) Closed() bool {
	s := h.shared
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}
