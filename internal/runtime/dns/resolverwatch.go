//go:build linux

package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
)

// Resolver trigger (debounced inotify rewrite): watches the resolv.conf
// DIRECTORY (a file watch is lost on rename), trailing-edge debounces
// bursts, caps sustained writers at max-wait, and guards rewrite rate
// with flap protection + cooldown. Ticks Drain findings and act; the
// reader goroutine only forwards basenames (no shared state, race-clean
// by construction).
//
// Why a directory watch: /etc/resolv.conf is usually a bind mount where
// atomic rename fails EBUSY (verified live via mountinfo), so all writers
// (warp, Docker, our cp-based installer) update in place: CLOSE_WRITE
// carries every change. MOVED_TO/CREATE stay armed for real-file
// environments.
const (
	resolvWatchMask = syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_TO | syscall.IN_CREATE
	resolvWatchBase = "resolv.conf"
)

// resolverWarpWriter names the attributed writer for warp-owned
// overwrites (goconst: repeated literal).
const ResolverWarpWriter = "warp-svc"

// ResolvDebouncer coalesces bursts: first event arms, fire happens at the
// first Check past silence (debounce) or past max-wait (sustained writer
// must not starve). Fake-clock testable (all decisions take t).
type ResolvDebouncer struct {
	Debounce time.Duration
	MaxWait  time.Duration
	first    time.Time
	last     time.Time
	active   bool
}

func (d *ResolvDebouncer) NoteEvent(t time.Time) {
	if !d.active {
		d.first = t
		d.active = true
	}
	d.last = t
}

func (d *ResolvDebouncer) Due(t time.Time) bool {
	if !d.active {
		return false
	}
	return !t.Before(d.last.Add(d.Debounce)) || !t.Before(d.first.Add(d.MaxWait))
}

func (d *ResolvDebouncer) Reset() {
	d.first, d.last, d.active = time.Time{}, time.Time{}, false
}

// ResolvFlapGuard bounds rewrite rate: more than max rewrites inside the
// window trips a cooldown (no silent infinite war with warp). The trip
// itself alarms once; cooling ticks stay silent.
type ResolvFlapGuard struct {
	Max      int
	Window   time.Duration
	Cooldown time.Duration
	rewrites []time.Time
	cooling  time.Time
	alarmed  bool
}

// Check records nothing; it reports whether a rewrite may proceed now and
// whether this call trips a fresh alarm. Callers record actual rewrites
// via DidRewrite.
func (g *ResolvFlapGuard) Check(t time.Time) (allow, alarmed bool) {
	if !g.cooling.IsZero() && t.Before(g.cooling) {
		return false, false
	}
	if !g.cooling.IsZero() {
		g.cooling = time.Time{}
		g.alarmed = false
		if g.Cooldown > 0 {
			// A configured hold starts a fresh cycle. With no hold,
			// preserve the unexpired rolling-window entries.
			g.rewrites = nil
		}
	}
	cutoff := t.Add(-g.Window)
	kept := g.rewrites[:0]
	for _, rewrite := range g.rewrites {
		if rewrite.After(cutoff) {
			kept = append(kept, rewrite)
		}
	}
	g.rewrites = kept
	if len(g.rewrites) >= g.Max {
		// A zero cooldown is valid configuration, but it must not turn
		// the guard into an immediate Reset-and-rewrite loop. Hold until
		// the oldest rewrite leaves the rolling window instead.
		until := t.Add(g.Cooldown)
		if g.Cooldown <= 0 && len(g.rewrites) > 0 {
			until = g.rewrites[0].Add(g.Window)
		}
		g.cooling = until
		if !g.alarmed {
			g.alarmed = true
			return false, true
		}
		return false, false
	}
	return true, false
}

func (g *ResolvFlapGuard) DidRewrite(t time.Time) {
	g.rewrites = append(g.rewrites, t)
}

// ClassifyResolvOverwrite attributes a post-transition overwrite from its
// content: exactly the accepted warp proxy set with the warp process
// alive = ownership fight (writer warp-svc, no security); anything else
// (stale warp addrs with warp dead, foreign addresses, empty) = unknown
// writer (security ERROR, as before). Liveness (not CLI-connected):
// warp manages resolv.conf from process start, and connecting-phase
// writes are legitimate.
func ClassifyResolvOverwrite(found, accepted []string, warpUp bool) (writer string, secure bool) {
	if warpUp && len(found) > 0 {
		onlyAccepted := true
		for _, addr := range found {
			known := false
			for _, acceptedAddr := range accepted {
				if addr == acceptedAddr {
					known = true
					break
				}
			}
			if !known {
				onlyAccepted = false
				break
			}
		}
		if onlyAccepted {
			return ResolverWarpWriter, false
		}
	}
	return "unknown", true
}

// parseResolvNameservers extracts nameserver addresses from resolv.conf
// content (comments and options ignored). Pure for tests.
func parseResolvNameservers(content string) []string {
	var found []string
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			found = append(found, fields[1])
		}
	}
	return found
}

// ReadResolvSnapshot reads the file once, returning raw content plus
// parsed nameservers (single read: content and classification can never
// skew across two reads).
func ReadResolvSnapshot(path string) (raw string, names []string, err error) {
	data, readErr := os.ReadFile(filepath.Clean(path))
	if readErr != nil {
		return "", nil, fmt.Errorf("read resolver snapshot: %w", readErr)
	}
	return string(data), parseResolvNameservers(string(data)), nil
}

// readResolvNameservers parses nameserver addresses from a resolv.conf
// file (comments and options ignored). Missing file errors (fail-open
// toward checking, never silent).
func readResolvNameservers(path string) ([]string, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read resolver nameservers: %w", err)
	}
	return parseResolvNameservers(string(data)), nil
}

// ResolverWatcher owns the inotify watch on the resolv.conf directory.
// The reader goroutine forwards matching basenames; ticks Drain and act.
// Lifecycle: lazy-started on first reconcile, stopped via cleanupStep on
// every exit path (abort + shutdown share the lists).
type ResolverWatcher struct {
	fd        *os.File
	events    chan string
	done      chan struct{}
	once      sync.Once
	closeOnce sync.Once
	closeErr  error
	Dead      chan struct{}
	logger    *slog.Logger
}

// NewTestResolverWatcher returns a watcher fed by the given channel with no
// inotify fd, so controller tests can inject events.
func NewTestResolverWatcher(events chan string) *ResolverWatcher {
	return &ResolverWatcher{events: events}
}

func StartResolverWatcher(dir string, logger *slog.Logger) (*ResolverWatcher, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify init: %w", err)
	}
	if _, err := syscall.InotifyAddWatch(fd, dir, resolvWatchMask); err != nil {
		return nil, errors.Join(fmt.Errorf("inotify watch %q: %w", dir, err), syscall.Close(fd))
	}
	watcher := &ResolverWatcher{
		fd:     os.NewFile(uintptr(fd), "resolver inotify"),
		events: make(chan string, 64),
		done:   make(chan struct{}),
		Dead:   make(chan struct{}),
		logger: logger,
	}
	go watcher.loop()
	return watcher, nil
}

func (w *ResolverWatcher) loop() {
	defer close(w.Dead)
	defer func() {
		if err := w.closeFile(); err != nil && w.logger != nil {
			logging.Emit(context.Background(), w.logger, slog.LevelError, logging.Record{
				Component:       logging.ComponentController,
				TargetComponent: logging.ComponentStub,
				Action:          logging.EventResolverWatchCloseFailed,
				Outcome:         logging.OutcomeFailure,
				Message:         "Failed to close resolver inotify watcher",
				Err:             err,
			})
		}
	}()
	buffer := make([]byte, 4096)
	const eventSize = 16
	for {
		select {
		case <-w.done:
			return
		default:
		}
		n, err := w.fd.Read(buffer)
		if err != nil {
			// A failed read leaves the watcher unable to observe future
			// resolver updates. Exit so the controller can restart it.
			return
		}
		records := bytes.NewBuffer(buffer[:n])
		for {
			header := records.Next(eventSize)
			if len(header) < eventSize {
				break
			}
			nameLen := int(binary.LittleEndian.Uint32(header[12:16]))
			if nameLen > records.Len() {
				break
			}
			name := strings.SplitN(string(records.Next(nameLen)), "\x00", 2)[0]
			if name == resolvWatchBase {
				select {
				case w.events <- name:
				default:
				}
			}
		}
	}
}

func (w *ResolverWatcher) closeFile() error {
	w.closeOnce.Do(func() {
		w.closeErr = w.fd.Close()
	})
	return w.closeErr
}

// Stop is idempotent and fits cleanupStep (context ignored). Closing the
// pollable file interrupts the reader and waits for its goroutine to exit.
func (w *ResolverWatcher) Stop(context.Context) error {
	w.once.Do(func() {
		close(w.done)
	})
	closeErr := w.closeFile()
	<-w.Dead
	return closeErr
}

// Drain empties pending basenames without blocking.
func (w *ResolverWatcher) Drain() int {
	count := 0
	for {
		select {
		case <-w.events:
			count++
		default:
			return count
		}
	}
}
