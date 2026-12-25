//go:build linux

// Package runtime contains the narrow process and WARP runtime boundaries. It
// deliberately does not expose os/exec.Cmd or provide a general process
// framework.
//
// Child-output memory invariant: child stdout/stderr is drained incrementally
// and structured-logged while the child is alive. The supervisor never
// retains complete lifetime child output. Per stream only a bounded,
// newest-bytes diagnostic tail is kept; oversized lines are truncated to a
// bounded prefix, marked, and their remainder discarded. Memory use is
// therefore independent of total child lifetime output. Slow logging applies
// OS pipe backpressure to the child instead of queueing output in the heap:
// there is deliberately no unbounded Go queue between a child and the logger.
package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
)

var managedChildren = struct {
	sync.Mutex
	pids map[int]struct{}
}{pids: make(map[int]struct{})}

var managedWaitChanged = make(chan struct{}, 1)

func notifyManagedWait() {
	select {
	case managedWaitChanged <- struct{}{}:
	default:
	}
}

func unregisterManagedPID(pid int) {
	delete(managedChildren.pids, pid)
}

type CommandSpec struct {
	Path                string
	Args                []string
	Env                 []string
	Dir                 string
	Component           string
	Logger              *slog.Logger
	WarpStatsLogDisable bool
	testHooks           *processTestHooks
}

type processTestHooks struct {
	sendSignal func(syscall.Signal) error
}

type ExitClass uint8

const unknownText = "unknown"

const (
	ExitUnknown ExitClass = iota
	ExitCode
	ExitSignal
	ExitCanceled
	ExitTimedOut
)

func (c ExitClass) String() string {
	switch c {
	case ExitUnknown:
		return unknownText
	case ExitCode:
		return "exit-code"
	case ExitSignal:
		return "signal"
	case ExitCanceled:
		return "canceled"
	case ExitTimedOut:
		return "timed-out"
	default:
		return unknownText
	}
}

type Exit struct {
	Class  ExitClass
	Code   int
	Signal syscall.Signal
	Err    error
	// Stdout and Stderr are bounded diagnostic tails: the newest retained
	// bytes of redacted child output, not complete transcripts. See
	// maxChildOutputTailBytes. Small command outputs fit entirely.
	Stdout string
	Stderr string
}

// Child-output memory bounds. See the package invariant above.
const (
	// maxChildOutputLineBytes caps one child-output log record. A longer
	// line is emitted once as a truncated prefix with truncated=true; the
	// remainder is discarded without ever being allocated in full.
	maxChildOutputLineBytes = 65536 // 64 KiB
	// maxChildOutputTailBytes caps the retained diagnostic tail per stream.
	// Only the newest bytes are kept.
	maxChildOutputTailBytes = 65536 // 64 KiB
	// childPipeReadBytes sizes the incremental pipe read buffer.
	childPipeReadBytes = 32768 // 32 KiB
)

const (
	streamStdout = "stdout"
	streamStderr = "stderr"

	logKeyName            = "name"
	logKeyStream          = "stream"
	logKeyPID             = "pid"
	logKeyProcess         = "process"
	logKeyTruncated       = "truncated"
	logKeyLimitBytes      = "limit_bytes"
	logKeyNote            = "note"
	logKeyRepeatCount     = "repeat_count"
	logKeyDurationNS      = "duration_ns"
	logKeyInputBytes      = "input_bytes"
	logKeyOutputBytes     = "output_bytes"
	logKeyGost            = "gost"
	logKeySuppressedCount = "suppressed_count"
)

var (
	// ErrAlreadyStopped is returned when Stop is called on a process that has already stopped.
	ErrAlreadyStopped = errors.New("process already stopped")
	// ErrStdoutPipe is returned when creating the child stdout pipe fails.
	ErrStdoutPipe = errors.New("create stdout pipe")
	// ErrStderrPipe is returned when creating the child stderr pipe fails.
	ErrStderrPipe = errors.New("create stderr pipe")
)

// Process owns one process group and performs exactly one underlying Wait.
type Process struct {
	proc        *os.Process
	done        chan struct{}
	stop        chan stopRequest
	grace       time.Duration
	component   string
	logger      *slog.Logger
	sendSignal  func(syscall.Signal) error
	mu          sync.RWMutex
	result      Exit
	stopClass   ExitClass
	stopStarted bool
	reaped      bool
}
type stopRequest struct {
	grace time.Duration
	class ExitClass
	ack   chan error
}

const DefaultGrace time.Duration = 5e9 // 5s

func Start(ctx context.Context, spec CommandSpec, grace time.Duration) (*Process, error) {
	return startWithOutputPipeClose(ctx, spec, grace, closeOutputPipes)
}

func closeOutputPipes(stdout, stderr *os.File) error {
	return errors.Join(stdout.Close(), stderr.Close())
}

func startWithOutputPipeClose(ctx context.Context, spec CommandSpec, grace time.Duration, closeWriters func(*os.File, *os.File) error) (*Process, error) {
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	if spec.Path == "" {
		return nil, errors.New("empty command path")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start process: %w", err)
	}
	if grace <= 0 {
		grace = DefaultGrace
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStdoutPipe, err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("%w: %w", ErrStderrPipe, err), stdoutR.Close(), stdoutW.Close())
	}
	proc, err := startOwnedProcess(spec, stdoutW, stderrW)
	closeErr := closeWriters(stdoutW, stderrW)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("start %s: %w", spec.Path, err), stdoutR.Close(), stderrR.Close(), closeErr)
	}
	if closeErr != nil {
		killErr := proc.Kill()
		_, waitErr := proc.Wait()
		managedChildren.Lock()
		unregisterManagedPID(proc.Pid)
		managedChildren.Unlock()
		notifyManagedWait()
		return nil, errors.Join(fmt.Errorf("close child output pipes for %s: %w", spec.Path, closeErr), killErr, waitErr, stdoutR.Close(), stderrR.Close())
	}
	component := spec.Component
	if component == "" {
		component = defaultProcessComponent
	}
	// logCtx detaches logging from ctx cancellation: pipe draining and its
	// records must complete even when the starter context is canceled during
	// shutdown, while still carrying request values.
	logCtx := context.WithoutCancel(ctx)
	stdoutDone := make(chan pipeResult, 1)
	stderrDone := make(chan pipeResult, 1)
	stdoutStream := &childOutputStream{component: component, stream: streamStdout, pid: proc.Pid, startedAt: time.Now(), logger: spec.Logger, tail: newTailBuffer(maxChildOutputTailBytes), warpStatsLogDisable: spec.WarpStatsLogDisable}
	stderrStream := &childOutputStream{component: component, stream: streamStderr, pid: proc.Pid, startedAt: time.Now(), logger: spec.Logger, tail: newTailBuffer(maxChildOutputTailBytes), warpStatsLogDisable: spec.WarpStatsLogDisable}
	go readPipe(stdoutR, logCtx, stdoutStream, stdoutDone)
	go readPipe(stderrR, logCtx, stderrStream, stderrDone)
	var sendSignal func(syscall.Signal) error
	if spec.testHooks != nil {
		sendSignal = spec.testHooks.sendSignal
	}
	p := &Process{proc: proc, done: make(chan struct{}), stop: make(chan stopRequest), grace: grace, component: component, logger: spec.Logger, sendSignal: sendSignal}
	go p.wait(logCtx, stdoutDone, stderrDone)
	go p.runStop()
	go p.control(ctx)
	return p, nil
}

// tailBuffer retains only the newest bytes up to limit. Memory stays
// bounded: at most limit bytes plus one in-flight record, independent of
// total bytes written over time.
type tailBuffer struct {
	buf   []byte
	start int
	limit int
}

func newTailBuffer(limit int) tailBuffer { return tailBuffer{limit: limit} }

// write appends redacted record bytes (including the record's original line
// terminator, if any). Oldest bytes beyond the limit are discarded.
func (t *tailBuffer) write(p []byte) {
	if t == nil || t.limit < 1 || len(p) == 0 {
		return
	}
	if len(p) >= t.limit {
		t.buf = append(t.buf[:0], p[len(p)-t.limit:]...)
		t.start = 0
		return
	}
	t.buf = append(t.buf, p...)
	t.start = max(t.start, len(t.buf)-t.limit)
	if t.start >= t.limit {
		n := copy(t.buf, t.buf[t.start:])
		t.buf = t.buf[:n]
		t.start = 0
	}
}

// bytes transfers ownership of the retained newest bytes to the caller.
// The buffer must not be used afterwards.
func (t *tailBuffer) bytes() []byte {
	if t == nil || len(t.buf) == t.start {
		return nil
	}
	return t.buf[t.start:]
}

type pipeResult struct {
	// tail carries the redacted, newest-bounded stream bytes. Ownership
	// transfers from the finished reader goroutine to wait(); the reader
	// never touches it after sending.
	tail []byte
	err  error
}

// childOutputStream frames one child pipe into bounded records. Logging is
// synchronous and bounded: records go straight to the logger with no queue,
// so a slow sink applies OS pipe backpressure instead of growing the heap.
type childOutputStream struct {
	component           string
	stream              string
	pid                 int
	logger              *slog.Logger // nil disables logging; draining and tail continue
	tail                tailBuffer
	seenExpectedWarn    map[string]int
	warpStatsLogDisable bool
	// startedAt bounds the boot window (rule boot levels). Zero means
	// ancient: steady levels apply (keeps old tests deterministic).
	startedAt time.Time
	// Collapse state: last emitted signature, when, at which level, how
	// many repeats suppressed since, and cumulative per-rule hits (hang
	// escalation). All lazy-initialized (old tests build bare streams).
	lastSig                   string
	lastAt                    time.Time
	lastLevel                 slog.Level
	repeats                   int
	ruleCounts                map[string]int
	now                       func() time.Time
	demotedResetSIDs          map[string]string
	servfailSuppressed        int
	servfailLastReport        time.Time
	resolverRefusedSuppressed int
	resolverRefusedLastReport time.Time
}

func readPipe(pipe *os.File, ctx context.Context, stream *childOutputStream, output chan<- pipeResult) {
	drainErr := drainChildPipe(ctx, pipe, stream)
	closeErr := pipe.Close()
	result := pipeResult{tail: stream.tail.bytes(), err: errors.Join(drainErr, closeErr)}
	if drainErr != nil && stream.logger != nil {
		normComp, procName := logging.NormalizeProcessComponent(stream.component)
		procAttrs := []slog.Attr{
			slog.String(logKeyName, procName),
			slog.String(logKeyStream, stream.stream),
		}
		if stream.pid > 0 {
			procAttrs = append(procAttrs, slog.Int(logKeyPID, stream.pid))
		}
		logging.Emit(ctx, stream.logger, slog.LevelWarn, logging.Record{
			Component: normComp,
			Action:    logging.EventProcessPipeError,
			Outcome:   logging.OutcomeFailure,
			Message:   "Child output pipe read failed",
			Err:       drainErr,
			ErrorCode: contracts.CodeChildPipe,
			Attrs:     []slog.Attr{{Key: logKeyProcess, Value: slog.GroupValue(procAttrs...)}},
		})
	}
	output <- result
}

// drainChildPipe incrementally frames pipe output into bounded records and
// returns only after reaching EOF, so wait() can never settle before the
// tail is complete. It returns nil on EOF (normal child exit); any other
// read error is returned for the process owner. A bufio.Reader (not Scanner)
// is used deliberately: lines longer than any buffer are handled explicitly
// below instead of surfacing as a token-limit failure mode.
func drainChildPipe(ctx context.Context, pipe io.Reader, stream *childOutputStream) error {
	reader := bufio.NewReaderSize(pipe, childPipeReadBytes)
	var line []byte // reused frame buffer, never exceeds maxChildOutputLineBytes
	discarding := false
	for {
		fragment, rerr := reader.ReadSlice('\n')
		newline := len(fragment) > 0 && fragment[len(fragment)-1] == '\n'
		body := fragment
		if newline {
			body = fragment[:len(fragment)-1]
		}
		// Evaluated as a statement so the comparison lies inside a coverage block.
		overflows := len(line)+len(body) > maxChildOutputLineBytes
		switch {
		case discarding:
			// Remainder of an oversized line: drop until its newline.
			if newline {
				discarding = false
			}
		case overflows:
			room := maxChildOutputLineBytes - len(line)
			line = append(line, body[:room]...)
			stream.emit(ctx, line, true, true)
			line = line[:0]
			discarding = !newline
		default:
			line = append(line, body...)
			if newline {
				stream.emit(ctx, line, true, false)
				line = line[:0]
			}
		}
		if rerr == nil || errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(rerr, io.EOF) {
			// A discarded oversize remainder leaves line empty, and emit drops
			// empty frames, so an unterminated final fragment needs no guard.
			stream.emit(ctx, line, false, false)
			now := time.Now()
			if stream.now != nil {
				now = stream.now()
			}
			stream.flushRepeats(ctx)
			stream.flushServfailSummary(ctx, now)
			stream.flushResolverRefusedSummary(ctx)
			return nil
		}
		return fmt.Errorf("read child output: %w", rerr)
	}
}

// emit redacts one bounded frame and records it: appended (with its original
// terminator) to the diagnostic tail, then structured-logged. Blank frames
// are dropped from both, matching the previous logging contract.
func (s *childOutputStream) emit(ctx context.Context, frame []byte, terminated, truncated bool) {
	if len(bytes.TrimSpace(frame)) == 0 {
		return
	}
	message := redactChildOutput(string(frame))
	sig := message
	if terminated {
		s.tail.write(append([]byte(message), '\n'))
	} else {
		s.tail.write([]byte(message))
	}
	if s.logger == nil {
		return
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	level := s.classifyLevel(ctx, message, now)
	if level < slog.LevelDebug {
		return
	}
	cleanMessage := logging.StripANSI(message)
	emitMessage := cleanMessage
	var gostGroup slog.Attr
	hasGostGroup := false
	if s.component == string(logging.ComponentGost) && s.stream == streamStderr {
		if parsed, ok := parseGostV3Line(cleanMessage); ok && parsed.msg != "" {
			emitMessage = parsed.msg
			if grp, ok := parsed.groupAttr(); ok {
				gostGroup = grp
				hasGostGroup = true
			}
		}
	}
	normComp, procName := logging.NormalizeProcessComponent(s.component)
	procAttrs := []slog.Attr{
		slog.String(logKeyName, procName),
		slog.String(logKeyStream, s.stream),
	}
	if s.pid > 0 {
		procAttrs = append(procAttrs, slog.Int(logKeyPID, s.pid))
	}
	if truncated {
		procAttrs = append(procAttrs, slog.Bool(logKeyTruncated, true), slog.Int(logKeyLimitBytes, maxChildOutputLineBytes))
	}
	attrs := []slog.Attr{
		{Key: logKeyProcess, Value: slog.GroupValue(procAttrs...)},
	}
	if hasGostGroup {
		attrs = append(attrs, gostGroup)
	}
	lowerMessage := strings.ToLower(cleanMessage)
	if (level == slog.LevelWarn && s.seenExpectedWarn[ntpTimeoutKey] == 1 && isNTPTimeoutFailure(lowerMessage)) ||
		(s.seenExpectedWarn[ntpClockKey] == 1 && isNTPClockPermissionFailure(lowerMessage)) {
		attrs = append(attrs, slog.String(logKeyNote, ntpTimeoutNote))
	}
	if rule, idx := matchChildRule(s.component, cleanMessage); rule != nil {
		level = s.ruleLevel(rule, idx)
		attrs = append(attrs, slog.String(logKeyNote, rule.note))
		if rule.collapse > 0 && sig == s.lastSig && now.Sub(s.lastAt) < rule.collapse {
			s.repeats++
			return
		}
	}
	s.flushRepeats(ctx)
	s.lastSig, s.lastAt, s.lastLevel = sig, now, level
	logging.Emit(ctx, s.logger, level, logging.Record{
		Component:  normComp,
		Action:     logging.EventProcessOutput,
		Message:    emitMessage,
		OmitSource: true,
		Attrs:      attrs,
	})
}

func (s *childOutputStream) flushRepeats(ctx context.Context) {
	if s.repeats <= 0 || s.logger == nil {
		return
	}
	normComp, procName := logging.NormalizeProcessComponent(s.component)
	procAttrs := []slog.Attr{
		slog.String(logKeyName, procName),
		slog.String(logKeyStream, s.stream),
		slog.Int(logKeyRepeatCount, s.repeats),
	}
	if s.pid > 0 {
		procAttrs = append(procAttrs, slog.Int(logKeyPID, s.pid))
	}
	logging.Emit(ctx, s.logger, s.lastLevel, logging.Record{
		Component:  normComp,
		Action:     logging.EventProcessOutput,
		Message:    fmt.Sprintf("previous message repeated %d times", s.repeats),
		OmitSource: true,
		Attrs:      []slog.Attr{{Key: logKeyProcess, Value: slog.GroupValue(procAttrs...)}},
	})
	s.repeats = 0
}

func (s *childOutputStream) classifyLevel(ctx context.Context, message string, now time.Time) slog.Level {
	if s.component == "hev-socks5-server" || s.component == "hev" {
		if level, ok := hevNativeLevel(message); ok {
			return level
		}
	}
	if isExpectedStartupNotice(message) {
		return slog.LevelDebug
	}
	// NTP clock-discipline failures (missing CAP_SYS_TIME) are structural,
	// never actionable: not even the first occurrence warns. Repeats were
	// already debug; the first one joins them (operator order: no WARN
	// for a clock we are forbidden to steer).
	if isNTPClockPermissionFailure(strings.ToLower(message)) {
		if s.seenExpectedWarn == nil {
			s.seenExpectedWarn = make(map[string]int)
		}
		s.seenExpectedWarn[ntpClockKey]++
		return slog.LevelDebug
	}

	if isExpectedPermissionWarning(message) {
		if s.seenExpectedWarn == nil {
			s.seenExpectedWarn = make(map[string]int)
		}
		key := expectedPermissionKey(message)
		s.seenExpectedWarn[key]++
		if s.seenExpectedWarn[key] == 1 {
			return slog.LevelWarn
		}
		return slog.LevelDebug
	}

	if s.component == string(logging.ComponentDnsproxy) && s.stream == streamStderr {
		if level, ok := dnsproxyNativeLevel(message); ok {
			return level
		}
	}

	if s.component == string(logging.ComponentGost) && s.stream == streamStderr {
		return s.classifyGostStderrLevel(ctx, message, now)
	}

	if s.component == warpSvcComponent {
		if s.warpStatsLogDisable && isRoutineStatsUpload(message) {
			return slog.LevelDebug
		}
		if isWarpError(message) || isWarpWarning(message) {
			return slog.LevelWarn
		}
		if s.stream == streamStderr && isWarpInfoOrDebug(message) {
			return slog.LevelDebug
		}
	}

	if s.stream == streamStderr {
		return slog.LevelWarn
	}
	return slog.LevelDebug
}

var dnsproxyNativeLogLevelRE = regexp.MustCompile(`\[(trace|debug|info|warn|warning|error|fatal)\]`)

func dnsproxyNativeLevel(message string) (slog.Level, bool) {
	match := dnsproxyNativeLogLevelRE.FindStringSubmatch(strings.ToLower(logging.StripANSI(message)))
	if match == nil {
		return 0, false
	}
	switch match[1] {
	case "trace", "debug", "info":
		return slog.LevelDebug, true
	default:
		return slog.LevelWarn, true
	}
}

func isWarpInfoOrDebug(message string) bool {
	return strings.Contains(message, " INFO ") ||
		strings.Contains(message, " DEBUG ") ||
		strings.Contains(message, "\x1b[32mINFO\x1b[0m") ||
		strings.Contains(message, "\x1b[32mINFO\x1b[39m") ||
		strings.Contains(message, "\x1b[34mDEBUG\x1b[0m") ||
		strings.Contains(message, "\x1b[34mDEBUG\x1b[39m")
}

var hevNativeLogPrefix = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] \[([A-Z?])\](?: |$)`)

func hevNativeLevel(message string) (slog.Level, bool) {
	match := hevNativeLogPrefix.FindStringSubmatch(message)
	if match == nil {
		return 0, false
	}
	if _, err := time.Parse("2006-01-02 15:04:05", match[1]); err != nil {
		return 0, false
	}
	switch match[2] {
	case "E":
		return slog.LevelError, true
	case "W":
		return slog.LevelWarn, true
	case "I":
		return slog.LevelInfo, true
	case "D", "T":
		return slog.LevelDebug, true
	default:
		return 0, false
	}
}

// childBootWindow bounds rule boot levels: children spawned at boot get
// quiet levels while converging; restarts afterwards start quiet too
// (converging again) and graduate to steady levels. Approximation by
// design (no controller-state plumbing): all noisy children spawn at
// boot, so it is exact where it matters.
const childBootWindow time.Duration = 150e9 // 150s

// childRule maps one known-benign child-output class to levels, collapse
// behavior and an explanatory note. Unmatched lines keep stream defaults
// (stderr WARN, stdout DEBUG) so genuinely new problems stay visible.
const warpSvcComponent = "warp-svc"

type childRule struct {
	component    string
	match        *regexp.Regexp
	boot         slog.Level
	steady       slog.Level
	collapse     time.Duration
	note         string
	hangEscalate bool
}

var childRules = newChildRules()

// newChildRules builds the table inside a function so the collapse windows are
// ordinary statements that tests (TestChildRuleCollapseWindows) exercise.
func newChildRules() []childRule {
	noisyCollapse := 30 * time.Second
	return []childRule{
		{component: "warp-cli", match: regexp.MustCompile(`Unable to connect to the CloudflareWARP daemon|Maybe the daemon is not running`), boot: slog.LevelDebug, steady: slog.LevelWarn, note: "daemon not ready yet"},
		{component: "dbus-daemon", match: regexp.MustCompile(`org\.freedesktop\.systemd1`), boot: slog.LevelDebug, steady: slog.LevelDebug, collapse: noisyCollapse, note: "no systemd in image"},
		{component: warpSvcComponent, match: regexp.MustCompile(`Failed to restart systemd-resolved`), boot: slog.LevelDebug, steady: slog.LevelDebug, collapse: noisyCollapse, note: "no systemd in image"},
		{component: "stub-iface-show", match: regexp.MustCompile(`does not exist`), boot: slog.LevelDebug, steady: slog.LevelDebug, note: "existence probe"},
		{component: "stub-iface-del", match: regexp.MustCompile(`Cannot find device`), boot: slog.LevelDebug, steady: slog.LevelDebug, note: "idempotent cleanup"},
		{component: warpSvcComponent, match: regexp.MustCompile(`Failed to read /proc/\d+/exe`), boot: slog.LevelDebug, steady: slog.LevelDebug, note: "container pid visibility"},
		{component: warpSvcComponent, match: regexp.MustCompile(`Failed to get cached registration ids`), boot: slog.LevelDebug, steady: slog.LevelDebug, note: "registration id cache not present"},
		{component: warpSvcComponent, match: regexp.MustCompile(`Failed to load SMBiosData`), boot: slog.LevelDebug, steady: slog.LevelDebug, note: "no SMBIOS DMI in container"},
		{component: warpSvcComponent, match: regexp.MustCompile(`Discarding structured log emitted without ZT registration`), boot: slog.LevelDebug, steady: slog.LevelDebug, note: "consumer mode without Zero Trust registration"},
		{component: warpSvcComponent, match: regexp.MustCompile(`Disconnecting, but reason is unknown`), boot: slog.LevelDebug, steady: slog.LevelDebug, note: "pre-connect transitions"},
		{component: warpSvcComponent, match: regexp.MustCompile(`IPC writer failed.*Broken pipe`), boot: slog.LevelDebug, steady: slog.LevelDebug, collapse: noisyCollapse, note: "probe closed early, harmless"},
		{component: warpSvcComponent, match: regexp.MustCompile(`Shutting down watchdog actor|watch dog tick`), boot: slog.LevelDebug, steady: slog.LevelDebug, note: "routine watchdog lifecycle"},
		{component: warpSvcComponent, match: regexp.MustCompile(`Watchdog reports`), boot: slog.LevelDebug, steady: slog.LevelWarn, hangEscalate: true, note: "transient at boot; persistent hangs escalate"},
	}
}

func matchChildRule(component, message string) (*childRule, int) {
	for i := range childRules {
		if childRules[i].component == component && childRules[i].match.MatchString(message) {
			return &childRules[i], i
		}
	}
	return nil, -1
}

// ruleLevel resolves the level for a matched line (boot/steady window
// plus hang escalation). Tracking lives in emit; this stays side-effect
// free apart from the cumulative hang counter.
func (s *childOutputStream) ruleLevel(rule *childRule, idx int) slog.Level {
	if s.ruleCounts == nil {
		s.ruleCounts = make(map[string]int)
	}
	key := fmt.Sprintf("rule-%d", idx)
	s.ruleCounts[key]++
	if rule.hangEscalate && s.ruleCounts[key] >= 3 {
		return slog.LevelWarn
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	if !s.startedAt.IsZero() && now.Sub(s.startedAt) < childBootWindow {
		return rule.boot
	}
	return rule.steady
}

func isNormalGostEOF(message string) bool {
	return strings.Contains(message, "handler.go:") &&
		strings.Contains(message, "[auto]") &&
		strings.HasSuffix(strings.TrimSpace(message), "EOF")
}

// gostV3ConnectionMessage matches the connection lifecycle messages GOST v3
// handlers emit at info level ("<> " accept, "<->" connected, ">-<" relay
// done, "><" closed): exactly two address tokens around the marker.
var gostV3ConnectionMessage = regexp.MustCompile(`^[^\s<>]+ (?:<>|<->|>-<|><) [^\s<>]+$`)

// gostV3ListeningMessage matches the service start line
// ("listening on 127.0.0.1:1080/tcp").
var gostV3ListeningMessage = regexp.MustCompile(`^listening on \S+$`)

// gostV3ResolverNXDOMAINMessage matches per-request client DNS NXDOMAIN lines
// ("resolver: domain example.com does not exist") so blocked or non-existent
// client domains do not flood WARN logs while resolver faults (SERVFAIL,
// timeouts, unreachable resolver) remain at WARN.
var gostV3ResolverNXDOMAINMessage = regexp.MustCompile(`^resolver: domain \S+ does not exist$`)

// gostV3ResolverSERVFAILMessage matches GOST v3 resolver SERVFAIL lines
// ("DNS SERVFAIL for example.com.") when GOST_NOISE_LOG_DISABLE is enabled.
var gostV3ResolverSERVFAILMessage = regexp.MustCompile(`^DNS SERVFAIL for \S+$`)

// gostV3SinkholeRefusedMessage matches connection refused errors targeting
// the 0.0.0.0 sinkhole (e.g., WARP_L4_STATS_BLOCK=1) when GOST_NOISE_LOG_DISABLE
// is enabled. Real upstream IPs remain WARN.
var gostV3SinkholeRefusedMessage = regexp.MustCompile(`^(?:route\(retry=\d+\) )?dial (?:tcp|udp)[46]? 0\.0\.0\.0:\d+: connect: connection refused$`)

// gostV3LocalResolverRefusedMessage matches repeated loopback DNS :53
// connection refused lines when the local resolver is still down so the
// first failure stays WARN while rapid retries are summarized once per minute.
var gostV3LocalResolverRefusedMessage = regexp.MustCompile(`^(?:route\(retry=\d+\) )?(?:read|dial) (?:udp|tcp)[46]? 127\.0\.0\.1:\d+->127\.0\.0\.1:53: (?:read|connect): connection refused$`)

const servfailSummaryInterval = time.Minute

// gostStructuredAccess classifies a GOST v3 JSON log line. structured is
// true for every line that begins with '{' (v2 never emits such lines), so a
// truncated or malformed JSON line is never rescued by the text heuristics.
// access is true only for a complete JSON object with unique classification
// fields. Info/debug/trace connection and listening messages are access.
// The exact auto/TCP handler EOF and per-request client DNS NXDOMAIN lines are
// also access: the TCP readiness dial closes before sending a protocol byte,
// and non-existent or ad-blocked client domains are not daemon faults.
type gostV3Line struct {
	level       string
	msg         string
	kind        string
	service     string
	handler     string
	listener    string
	network     string
	remote      string
	local       string
	dst         string
	host        string
	sid         string
	durationNS  int64
	inputBytes  int64
	outputBytes int64
	hasLevel    bool
	hasMsg      bool
	hasDuration bool
	hasInBytes  bool
	hasOutBytes bool
}

func (g gostV3Line) groupAttr() (slog.Attr, bool) {
	attrs := make([]slog.Attr, 0, 12)
	addStr := func(k, v string) {
		if v != "" {
			attrs = append(attrs, slog.String(k, v))
		}
	}
	addStr("level", g.level)
	addStr("kind", g.kind)
	addStr("service", g.service)
	addStr("handler", g.handler)
	addStr("listener", g.listener)
	addStr("network", g.network)
	addStr("remote", g.remote)
	addStr("local", g.local)
	addStr("dst", g.dst)
	addStr("host", g.host)
	addStr("sid", g.sid)
	if g.hasDuration {
		attrs = append(attrs, slog.Int64(logKeyDurationNS, g.durationNS))
	}
	if g.hasInBytes {
		attrs = append(attrs, slog.Int64(logKeyInputBytes, g.inputBytes))
	}
	if g.hasOutBytes {
		attrs = append(attrs, slog.Int64(logKeyOutputBytes, g.outputBytes))
	}
	if len(attrs) == 0 {
		return slog.Attr{}, false
	}
	return slog.Attr{Key: logKeyGost, Value: slog.GroupValue(attrs...)}, true
}

func parseGostV3Line(message string) (gostV3Line, bool) {
	trimmed := strings.TrimSpace(message)
	if !strings.HasPrefix(trimmed, "{") {
		return gostV3Line{}, false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return gostV3Line{}, false
	}
	var out gostV3Line
	var haveKind, haveService, haveHandler, haveListener, haveNetwork bool
	var haveRemote, haveLocal, haveDst, haveHost, haveSID bool
	var raw json.RawMessage
	for dec.More() {
		keyToken, err := dec.Token()
		key, isString := keyToken.(string)
		if err != nil || !isString {
			return gostV3Line{}, false
		}
		if err := dec.Decode(&raw); err != nil {
			return gostV3Line{}, false
		}
		if !decodeGostV3Field(key, raw, &out, &haveKind, &haveService, &haveHandler, &haveListener, &haveNetwork, &haveRemote, &haveLocal, &haveDst, &haveHost, &haveSID) {
			return gostV3Line{}, false
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return gostV3Line{}, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return gostV3Line{}, false
	}
	if !out.hasLevel || !out.hasMsg {
		return gostV3Line{}, false
	}
	return out, true
}

func decodeGostV3Field(
	key string,
	raw json.RawMessage,
	out *gostV3Line,
	haveKind, haveService, haveHandler, haveListener, haveNetwork *bool,
	haveRemote, haveLocal, haveDst, haveHost, haveSID *bool,
) bool {
	var strTarget *string
	var strSeen *bool
	switch key {
	case "level":
		strTarget, strSeen = &out.level, &out.hasLevel
	case "msg":
		strTarget, strSeen = &out.msg, &out.hasMsg
	case "kind":
		strTarget, strSeen = &out.kind, haveKind
	case "service":
		strTarget, strSeen = &out.service, haveService
	case "handler":
		strTarget, strSeen = &out.handler, haveHandler
	case "listener":
		strTarget, strSeen = &out.listener, haveListener
	case "network":
		strTarget, strSeen = &out.network, haveNetwork
	case "remote":
		strTarget, strSeen = &out.remote, haveRemote
	case "local":
		strTarget, strSeen = &out.local, haveLocal
	case "dst":
		strTarget, strSeen = &out.dst, haveDst
	case "host":
		strTarget, strSeen = &out.host, haveHost
	case "sid":
		strTarget, strSeen = &out.sid, haveSID
	case "duration":
		if out.hasDuration || json.Unmarshal(raw, &out.durationNS) != nil {
			return false
		}
		out.hasDuration = true
		return true
	case "inputBytes":
		if out.hasInBytes || json.Unmarshal(raw, &out.inputBytes) != nil {
			return false
		}
		out.hasInBytes = true
		return true
	case "outputBytes":
		if out.hasOutBytes || json.Unmarshal(raw, &out.outputBytes) != nil {
			return false
		}
		out.hasOutBytes = true
		return true
	default:
		return true
	}
	if *strSeen || json.Unmarshal(raw, strTarget) != nil {
		return false
	}
	*strSeen = true
	return true
}

const (
	defaultProcessComponent = "process"
	gostLevelError          = "error"
)

func (s *childOutputStream) classifyGostStderrLevel(ctx context.Context, message string, now time.Time) slog.Level {
	// GOST v3 logs one JSON object per line. Such a line is classified
	// only from its own validated level and message, never by substring
	// matching of the legacy v2 text markers over attacker-influenced
	// field values.
	if !s.servfailLastReport.IsZero() && now.Sub(s.servfailLastReport) >= servfailSummaryInterval {
		s.flushServfailSummary(ctx, now)
	}
	if !s.resolverRefusedLastReport.IsZero() && now.Sub(s.resolverRefusedLastReport) >= servfailSummaryInterval {
		s.flushResolverRefusedSummary(ctx)
	}
	if structured, access, noise, isServfail := s.classifyGostStructured(message); structured {
		if isServfail {
			s.recordServfailSuppression(ctx, now)
		}
		if access {
			return gostAccessLogLevel()
		}
		if noise || isServfail {
			return slog.LevelDebug
		}
		if parsed, ok := parseGostV3Line(strings.TrimSpace(message)); ok && isGostLocalResolverRefused(parsed.level, parsed.msg) {
			return s.recordLocalResolverRefused(now)
		}
		return slog.LevelWarn
	}
	if isGostAccessLog(message) || isNormalGostEOF(message) {
		return gostAccessLogLevel()
	}
	return slog.LevelWarn
}

func (s *childOutputStream) recordServfailSuppression(ctx context.Context, now time.Time) {
	s.servfailSuppressed++
	if s.servfailLastReport.IsZero() {
		s.servfailLastReport = now
		return
	}
	if now.Sub(s.servfailLastReport) >= servfailSummaryInterval {
		s.flushServfailSummary(ctx, now)
	}
}

const maxDemotedResetSIDs = 64

func (s *childOutputStream) rememberDemotedReset(sid, msg string) {
	if sid == "" {
		return
	}
	if s.demotedResetSIDs == nil {
		s.demotedResetSIDs = make(map[string]string)
	}
	if len(s.demotedResetSIDs) >= maxDemotedResetSIDs {
		clear(s.demotedResetSIDs)
	}
	s.demotedResetSIDs[sid] = msg
}

func (s *childOutputStream) consumeDemotedReset(sid, msg string) bool {
	if sid == "" || s.demotedResetSIDs == nil {
		return false
	}
	want, ok := s.demotedResetSIDs[sid]
	if !ok || want != msg {
		return false
	}
	delete(s.demotedResetSIDs, sid)
	return true
}

func (s *childOutputStream) classifyGostStructured(message string) (structured, access, noise, isServfail bool) {
	trimmed := strings.TrimSpace(message)
	if !strings.HasPrefix(trimmed, "{") {
		return false, false, false, false
	}
	parsed, ok := parseGostV3Line(trimmed)
	if !ok {
		return true, false, false, false
	}
	if isGostBenignError(parsed.level, parsed.msg, parsed.kind, parsed.handler, parsed.listener) {
		return true, true, false, false
	}
	if gostNoiseLogDisable() {
		if isGostSinkholeRefused(parsed.level, parsed.msg) {
			return true, false, true, false
		}
		if isGostClientReset(parsed.level, parsed.msg, parsed.kind) {
			s.rememberDemotedReset(parsed.sid, parsed.msg)
			return true, false, true, false
		}
		if parsed.level == gostLevelError && parsed.kind == "service" && s.consumeDemotedReset(parsed.sid, parsed.msg) {
			return true, false, true, false
		}
		if isGostResolverSERVFAIL(parsed.level, parsed.msg) {
			return true, false, true, true
		}
	}
	switch parsed.level {
	case "debug", "trace":
		return true, false, true, false
	case "info":
		return true, gostV3ConnectionMessage.MatchString(parsed.msg) || gostV3ListeningMessage.MatchString(parsed.msg), false, false
	default:
		return true, false, false, false
	}
}

func isGostBenignError(level, msg, kind, handler, listener string) bool {
	return isGostReadinessEOF(level, msg, kind, handler, listener) ||
		isGostResolverNXDOMAIN(level, msg)
}

func isGostSinkholeRefused(level, msg string) bool {
	return level == gostLevelError && gostV3SinkholeRefusedMessage.MatchString(msg)
}

func isGostClientReset(level, msg, kind string) bool {
	if level != gostLevelError || kind != "handler" {
		return false
	}
	return strings.Contains(msg, "connection reset by peer") || strings.Contains(msg, "broken pipe")
}

func isGostResolverSERVFAIL(level, msg string) bool {
	return level == gostLevelError && gostV3ResolverSERVFAILMessage.MatchString(msg)
}

func isGostLocalResolverRefused(level, msg string) bool {
	return level == gostLevelError && gostV3LocalResolverRefusedMessage.MatchString(msg)
}

func (s *childOutputStream) recordLocalResolverRefused(now time.Time) slog.Level {
	if s.resolverRefusedLastReport.IsZero() {
		s.resolverRefusedLastReport = now
		return slog.LevelWarn
	}
	s.resolverRefusedSuppressed++
	return slog.LevelDebug
}

func (s *childOutputStream) flushResolverRefusedSummary(ctx context.Context) {
	if s.resolverRefusedSuppressed <= 0 || s.logger == nil {
		s.resolverRefusedSuppressed = 0
		s.resolverRefusedLastReport = time.Time{}
		return
	}
	normComp, procName := logging.NormalizeProcessComponent(s.component)
	procAttrs := []slog.Attr{
		slog.String(logKeyName, procName),
		slog.String(logKeyStream, s.stream),
		slog.Int(logKeySuppressedCount, s.resolverRefusedSuppressed),
	}
	if s.pid > 0 {
		procAttrs = append(procAttrs, slog.Int(logKeyPID, s.pid))
	}
	logging.Emit(ctx, s.logger, slog.LevelInfo, logging.Record{
		Component:  normComp,
		Action:     logging.EventProcessOutput,
		Message:    fmt.Sprintf("%d GOST local resolver connection refused log lines suppressed", s.resolverRefusedSuppressed),
		OmitSource: true,
		Attrs:      []slog.Attr{{Key: logKeyProcess, Value: slog.GroupValue(procAttrs...)}},
	})
	s.resolverRefusedSuppressed = 0
	s.resolverRefusedLastReport = time.Time{}
}

func (s *childOutputStream) flushServfailSummary(ctx context.Context, now time.Time) {
	if s.servfailSuppressed <= 0 || s.logger == nil {
		return
	}
	normComp, procName := logging.NormalizeProcessComponent(s.component)
	procAttrs := []slog.Attr{
		slog.String(logKeyName, procName),
		slog.String(logKeyStream, s.stream),
		slog.Int(logKeySuppressedCount, s.servfailSuppressed),
	}
	if s.pid > 0 {
		procAttrs = append(procAttrs, slog.Int(logKeyPID, s.pid))
	}
	logging.Emit(ctx, s.logger, slog.LevelInfo, logging.Record{
		Component:  normComp,
		Action:     logging.EventProcessOutput,
		Message:    fmt.Sprintf("%d DNS SERVFAIL log lines suppressed", s.servfailSuppressed),
		OmitSource: true,
		Attrs:      []slog.Attr{{Key: logKeyProcess, Value: slog.GroupValue(procAttrs...)}},
	})
	s.servfailSuppressed = 0
	s.servfailLastReport = now
}

func isGostReadinessEOF(level, msg, kind, handler, listener string) bool {
	return level == "error" && msg == "EOF" && kind == "handler" && handler == "auto" && listener == "tcp"
}

func isGostResolverNXDOMAIN(level, msg string) bool {
	return level == "error" && gostV3ResolverNXDOMAINMessage.MatchString(msg)
}

func isWarpError(message string) bool {
	return strings.Contains(message, "\x1b[31mERROR\x1b[0m") ||
		strings.Contains(message, "\x1b[31mERROR\x1b[39m") ||
		strings.Contains(message, " ERROR ")
}

func isWarpWarning(message string) bool {
	return strings.Contains(message, "\x1b[33m WARN\x1b[0m") ||
		strings.Contains(message, "\x1b[33mWARN\x1b[0m") ||
		strings.Contains(message, " WARN ")
}

// isRoutineStatsUpload matches the periodic warp-svc aggregate-stats
// skip notice emitted when the device has no registration. It carries
// no failure signal; WARP_STATS_LOG_DISABLE demotes it to Debug.
func isRoutineStatsUpload(message string) bool {
	return strings.Contains(message, "upload_stats") &&
		strings.Contains(message, "registration was none")
}

func expectedPermissionKey(msg string) string {
	lower := strings.ToLower(msg)
	if isNTPTimeoutFailure(lower) {
		return ntpTimeoutKey
	}
	if strings.Contains(msg, "/proc/") && strings.Contains(lower, "permission denied") {
		return "proc-exe"
	}
	if mentionsNTP(lower) {
		return ntpClockKey
	}
	return "permission"
}

func isExpectedPermissionWarning(msg string) bool {
	lower := strings.ToLower(msg)
	if strings.Contains(msg, "/proc/") && strings.Contains(lower, "permission denied") {
		return true
	}
	if isNTPClockPermissionFailure(lower) {
		return true
	}
	return isNTPTimeoutFailure(lower)
}

// ntpTimeoutKey counts NTP sync timeouts separately from other expected
// permission warnings so each class gets its own first-WARN.
const ntpTimeoutKey = "ntp-sync-timeout"

// ntpClockKey counts NTP clock-discipline permission failures (missing
// CAP_SYS_TIME) under the same first-WARN discipline.
const ntpClockKey = "ntp-time"

// ntpTimeoutNote explains the first occurrence; repeats go to Debug.
const ntpTimeoutNote = "expected in this image (no CAP_SYS_TIME, udp/123 dropped); further occurrences at debug"

// ntpWordRE matches "ntp" only as a whole word, so substrings inside
// base64 keys or type names (e.g. QUIC connection-parameter dumps) never
// classify a line as an NTP failure.
// Underscore counts as a separator so `cf_ntp_client` still matches.
var ntpWordRE = regexp.MustCompile(`(^|[^a-z0-9])ntp([^a-z0-9]|$)`)

func mentionsNTP(lower string) bool {
	return ntpWordRE.MatchString(lower)
}

// isNTPTimeoutFailure matches ONLY the expected timeout class: NTP sync
// attempts that structurally cannot succeed here. Other NTP failures
// (DNS, parse, config) stay loud.
func isNTPTimeoutFailure(lower string) bool {
	return mentionsNTP(lower) &&
		(strings.Contains(lower, "timed out") || strings.Contains(lower, "timeout"))
}

// isNTPClockPermissionFailure matches the clock-discipline class: NTP
// sync attempts failing on missing CAP_SYS_TIME (same structural causes
// as the timeout class — no time namespace in Docker, udp/123 dropped —
// surfacing as a different syscall errno).
func isNTPClockPermissionFailure(lower string) bool {
	return mentionsNTP(lower) &&
		(strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "permission denied"))
}

func isExpectedStartupNotice(msg string) bool {
	if strings.Contains(msg, "dns_owner") && strings.Contains(msg, "owner slug") {
		return true
	}
	if strings.Contains(msg, "Cannot launch DEX tasks for non-teams registration") {
		return true
	}
	if strings.Contains(msg, "A non-teams registration was used to attempt uploading stats!") {
		return true
	}
	if strings.Contains(msg, "Failed to get $NOTIFY_SOCKET environment variable") {
		return true
	}
	if strings.Contains(msg, "Failed to load Registration") && strings.Contains(msg, "NotFound") {
		return true
	}
	return false
}

func isGostAccessLog(message string) bool {
	lower := strings.ToLower(message)
	if strings.Contains(message, " : ") ||
		strings.Contains(lower, "error") ||
		strings.Contains(lower, "fail") ||
		strings.Contains(lower, "refused") ||
		strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "panic") ||
		strings.Contains(lower, "fatal") ||
		strings.Contains(lower, "malformed") ||
		strings.Contains(lower, "cannot") ||
		strings.Contains(lower, "unreachable") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "reset by peer") {
		return false
	}
	if strings.Contains(message, " on [::]:") ||
		strings.Contains(message, " on 0.0.0.0:") ||
		strings.Contains(message, " on 127.0.0.1:") ||
		strings.Contains(message, " on :") {
		return true
	}
	if strings.Contains(message, "->") ||
		strings.Contains(message, "<->") ||
		strings.Contains(message, ">-<") {
		return true
	}
	return false
}

var (
	defaultGostAccessLogLevel  atomic.Value
	defaultGostNoiseLogDisable atomic.Bool
)

// SetDefaultGostAccessLogLevel configures the fallback GOST access-log level
// loaded from config.yaml when GOST_ACCESS_LOG_LEVEL is not set in the process
// environment.
func SetDefaultGostAccessLogLevel(level string) {
	defaultGostAccessLogLevel.Store(strings.ToLower(strings.TrimSpace(level)))
}

// SetDefaultGostNoiseLogDisable configures the fallback GOST noise-log
// suppression flag loaded from config.yaml when GOST_NOISE_LOG_DISABLE is not
// set in the process environment.
func SetDefaultGostNoiseLogDisable(disable bool) {
	defaultGostNoiseLogDisable.Store(disable)
}

func gostNoiseLogDisable() bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("GOST_NOISE_LOG_DISABLE")))
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return defaultGostNoiseLogDisable.Load()
	}
}

func gostAccessLogLevel() slog.Level {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("GOST_ACCESS_LOG_LEVEL")))
	if raw == "" {
		if v, ok := defaultGostAccessLogLevel.Load().(string); ok {
			raw = v
		}
	}
	switch raw {
	case "info":
		return slog.LevelInfo
	case "warn":
		return slog.LevelWarn
	case "off":
		return slog.Level(-8)
	default:
		return slog.LevelDebug
	}
}

func (p *Process) wait(ctx context.Context, stdoutDone, stderrDone <-chan pipeResult) {
	state, err := p.proc.Wait() // the sole Wait call
	managedChildren.Lock()
	unregisterManagedPID(p.proc.Pid)
	managedChildren.Unlock()
	notifyManagedWait()
	p.mu.Lock()
	stopStarted := p.stopStarted
	p.reaped = true
	var cleanupErr error
	if !stopStarted {
		cleanupErr = p.send(syscall.SIGKILL)
	}
	p.mu.Unlock()
	if cleanupErr != nil && !errors.Is(cleanupErr, syscall.ESRCH) && p.logger != nil {
		normComp, procName := logging.NormalizeProcessComponent(p.component)
		logging.Emit(ctx, p.logger, slog.LevelError, logging.Record{
			Component: normComp,
			Action:    logging.EventProcessOrphanCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to terminate orphaned child process",
			Err:       cleanupErr,
			ErrorCode: contracts.CodeProcessOrphan,
			Attrs: []slog.Attr{
				slog.Group(logKeyProcess, slog.String(logKeyName, procName), slog.Int(logKeyPID, p.proc.Pid)),
			},
		})
	}
	stdout := <-stdoutDone
	stderr := <-stderrDone
	result := classify(state, errors.Join(err, stdout.err, stderr.err), string(stdout.tail), string(stderr.tail))
	p.mu.Lock()
	if p.stopClass != ExitUnknown {
		result.Class = p.stopClass
		switch result.Class {
		case ExitCanceled:
			result.Err = context.Canceled
		case ExitTimedOut:
			result.Err = context.DeadlineExceeded
		case ExitUnknown, ExitCode, ExitSignal:
			// classify's own error stands.
		}
	}
	p.result = result
	p.mu.Unlock()
	close(p.done)
}

// warpLicenseKey is the WARP+ key shape. warp-svc echoes a rejected key in its
// own output without any marker logging.Redact could anchor on; UUIDs (8-4-4-4-12)
// do not match.
var warpLicenseKey = regexp.MustCompile(`\b[A-Za-z0-9]{8}-[A-Za-z0-9]{8}-[A-Za-z0-9]{8}\b`)

func redactChildOutput(line string) string {
	line = logging.Redact(line)
	if warpLicenseKey.MatchString(line) {
		return warpLicenseKey.ReplaceAllString(line, "[redacted]")
	}
	return line
}

func (p *Process) control(ctx context.Context) {
	select {
	case <-ctx.Done():
		logCtx := context.WithoutCancel(ctx)
		if err := p.StopWithClass(logCtx, p.grace, exitClassForContext(ctx)); err != nil && !errors.Is(err, ErrAlreadyStopped) && p.logger != nil {
			normComp, procName := logging.NormalizeProcessComponent(p.component)
			logging.Emit(logCtx, p.logger, slog.LevelError, logging.Record{
				Component: normComp,
				Action:    logging.EventProcessStopFailed,
				Outcome:   logging.OutcomeFailure,
				Message:   "Failed to stop child process",
				Err:       err,
				ErrorCode: contracts.CodeProcessStop,
				Attrs: []slog.Attr{
					slog.Group(logKeyProcess, slog.String(logKeyName, procName), slog.Int(logKeyPID, p.proc.Pid)),
				},
			})
		}
	case <-p.done:
	}
}

func classify(state *os.ProcessState, err error, stdout, stderr string) Exit {
	result := Exit{Class: ExitUnknown, Code: -1, Err: err, Stdout: stdout, Stderr: stderr}
	if state != nil {
		result.Code = state.ExitCode()
		if result.Code >= 0 {
			result.Class = ExitCode
		} else if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			result.Class = ExitSignal
			result.Signal = status.Signal()
		}
	}
	return result
}

func exitClassForContext(ctx context.Context) ExitClass {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ExitTimedOut
	}
	return ExitCanceled
}

func NewTestProcess() *Process {
	return &Process{done: make(chan struct{})}
}

func NewClosedTestProcess() *Process {
	ch := make(chan struct{})
	close(ch)
	return &Process{done: ch}
}

func (p *Process) Done() <-chan struct{} { return p.done }

// BoundaryDone reports whether a done channel is non-nil and closed.
func BoundaryDone(done <-chan struct{}) bool {
	if done == nil {
		return false
	}
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func (p *Process) Wait() Exit {
	<-p.done
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.result
}

// Output returns the bounded diagnostic tails (newest retained bytes per
// stream), not complete transcripts. See Exit.
func (p *Process) Output() (string, string) {
	result := p.Wait()
	return result.Stdout, result.Stderr
}

func (p *Process) PID() int { return p.proc.Pid }

func (p *Process) Stop(ctx context.Context, grace time.Duration) error {
	return p.StopWithClass(ctx, grace, ExitCanceled)
}

func (p *Process) StopWithClass(ctx context.Context, grace time.Duration, class ExitClass) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	if grace <= 0 {
		grace = p.grace
	}
	select {
	case <-p.done:
		return ErrAlreadyStopped
	default:
	}
	req := stopRequest{grace: grace, class: class, ack: make(chan error, 1)}
	select {
	case p.stop <- req:
		return <-req.ack
	case <-p.done:
		return ErrAlreadyStopped
	case <-ctx.Done():
		return fmt.Errorf("stop process: %w", ctx.Err())
	}
}

func (p *Process) send(sig syscall.Signal) error {
	// Setpgid makes the negative PID an owned process-group target. Do not
	// signal an unrelated process if the group has already disappeared.
	if p.sendSignal != nil {
		return p.sendSignal(sig)
	}
	if err := syscall.Kill(-p.proc.Pid, sig); err != nil {
		return fmt.Errorf("signal process group: %w", err)
	}
	return nil
}

func (p *Process) stopOwned(req stopRequest) error {
	p.mu.Lock()
	if p.stopStarted || p.reaped {
		p.mu.Unlock()
		return ErrAlreadyStopped
	}
	p.stopStarted = true
	p.stopClass = req.class
	p.mu.Unlock()
	select {
	case <-p.done:
		return ErrAlreadyStopped
	default:
	}
	termErr := p.send(syscall.SIGTERM)
	timer := time.NewTimer(req.grace)
	defer timer.Stop()
	select {
	case <-p.done:
		if termErr != nil && !errors.Is(termErr, syscall.ESRCH) {
			return termErr
		}
		return nil
	case <-timer.C:
		if err := p.send(syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
		<-p.done
		return nil
	}
}

// runStop serializes signal escalation so concurrent cancellation and caller
// shutdown cannot race into duplicate process ownership. It also exits when
// the process settles, so one Process never leaves a lingering goroutine
// behind: after done closes, no sender can be waiting on p.stop (Stop always
// observes done first), and the unreceived channel is garbage.
func (p *Process) runStop() {
	for {
		select {
		case req := <-p.stop:
			err := p.stopOwned(req)
			req.ack <- err
		case <-p.done:
			return
		}
	}
}
