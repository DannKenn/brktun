//go:build linux

package supervisor

import (
	"bufio"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/runtime/contracts"
)

// Supervisor worker watch (Item 4): a supervisor-restarted worker is
// otherwise invisible — the gateway boundary is the supervisord pid,
// steady through worker churn. The watch polls the supervisor RPC on a
// slow cadence and emits a VISIBLE event on any restart, with
// best-effort cause. pollInterval bounds the cost: getAllProcessInfo
// returns ~100KB (stopped-generation artifacts included), so every tick
// would be wasteful; 10s still detects restarts promptly.
const SupervisorSocketPath = "/run/knot-resolver/supervisord.sock"

const SupervisorPollInterval = 10 * time.Second

const supervisorDialTimeout = 2 * time.Second

const supervisorMaxResponseBytes = 4 << 20

// memoryEventsPath is the cgroup v2 oom_kill counter source for
// death-evidence: a rise across a restart implicates the kernel OOM
// killer (cache size is a classic candidate). Best-effort: unreadable
// means unknown, never an error. A variable for hermetic tests.
var MemoryEventsPath = "/sys/fs/cgroup/memory.events"

// WorkerState is one supervisor-tracked process.
type WorkerState struct {
	Name  string
	State string
	Pid   int
	Exit  int
	// Start is the supervisor-reported start epoch (0 when absent).
	Start int
}

// SupervisorClient queries worker states. The production client talks
// XML-RPC over the supervisor unix socket; tests inject fakes.
type SupervisorClient interface {
	Workers(ctx context.Context) ([]WorkerState, error)
}

type rpcMethodResponse struct {
	Params struct {
		Param struct {
			Value struct {
				Array struct {
					Data []rpcStructValue `xml:"data>value"`
				} `xml:"array"`
			} `xml:"value"`
		} `xml:"param"`
	} `xml:"params"`
}

type rpcStructValue struct {
	Members []rpcMember `xml:"struct>member"`
}

type rpcMember struct {
	Name  string `xml:"name"`
	Value struct {
		Text string `xml:",chardata"`
		Str  string `xml:"string"`
		Num  int    `xml:"int"`
	} `xml:"value"`
}

func (m rpcMember) text() string {
	if m.Value.Str != "" {
		return m.Value.Str
	}
	return strings.TrimSpace(m.Value.Text)
}

// SupervisorRPCClient is the production SupervisorClient.
type SupervisorRPCClient struct {
	Socket string
}

func (c SupervisorRPCClient) Workers(ctx context.Context) ([]WorkerState, error) {
	dialer := net.Dialer{Timeout: supervisorDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, fmt.Errorf("dial supervisor socket: %w", err)
	}
	return supervisorWorkersOnConn(ctx, conn)
}

var (
	errSupervisorMalformedResponse = errors.New("supervisor RPC: malformed response")
	errSupervisorReadResponse      = errors.New("supervisor RPC: read response")
	errSupervisorResponseSizeLimit = errors.New("supervisor RPC: response exceeds size limit")
	errSupervisorDecodeResponse    = errors.New("supervisor RPC: decode response")
)

func supervisorWorkersOnConn(ctx context.Context, conn net.Conn) (states []WorkerState, err error) {
	defer func() {
		if closeErr := conn.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set supervisor RPC deadline: %w", err)
	}
	body := `<?xml version="1.0"?><methodCall><methodName>supervisor.getAllProcessInfo</methodName><params></params></methodCall>`
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/RPC2", strings.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create supervisor RPC request: %w", err)
	}
	request.Close = true
	request.Header.Set("Content-Type", "text/xml")
	if err := request.Write(conn); err != nil {
		return nil, fmt.Errorf("write supervisor RPC request: %w", err)
	}
	httpResp, readRespErr := http.ReadResponse(bufio.NewReader(conn), request)
	if readRespErr != nil {
		return nil, fmt.Errorf("%w: %w", errSupervisorMalformedResponse, readRespErr)
	}
	if httpResp.StatusCode != http.StatusOK {
		closeErr := httpResp.Body.Close()
		return nil, errors.Join(fmt.Errorf("%w: HTTP status %d", errSupervisorMalformedResponse, httpResp.StatusCode), closeErr)
	}
	payload, readErr := io.ReadAll(io.LimitReader(httpResp.Body, supervisorMaxResponseBytes+1))
	closeErr := httpResp.Body.Close()
	if readErr != nil || closeErr != nil {
		return nil, fmt.Errorf("%w: %w", errSupervisorReadResponse, errors.Join(readErr, closeErr))
	}
	if int64(len(payload)) > supervisorMaxResponseBytes {
		return nil, errSupervisorResponseSizeLimit
	}
	var response rpcMethodResponse
	if err := xml.Unmarshal(payload, &response); err != nil {
		return nil, fmt.Errorf("%w: %w", errSupervisorDecodeResponse, err)
	}
	for _, item := range response.Params.Param.Value.Array.Data {
		state := WorkerState{}
		for _, member := range item.Members {
			switch member.Name {
			case "name":
				state.Name = member.text()
			case "statename":
				state.State = member.text()
			case "pid":
				state.Pid = member.Value.Num
			case "exitstatus":
				state.Exit = member.Value.Num
			case "start":
				state.Start = member.Value.Num
			}
		}
		if state.Name == "" {
			continue
		}
		states = append(states, state)
	}
	return states, nil
}

// unexpectedWorkerExit reports whether a non-running state needs an alarm.
// Supervisord's default expected set is [0] (no exitcodes line on any
// program here), so any nonzero exit is unexpected. STOPPED-never-ran
// artifacts (exit 0) stay silent by construction.
func unexpectedWorkerExit(state WorkerState) bool {
	switch state.State {
	case "EXITED", "BACKOFF", "FATAL":
		return state.Exit != 0
	default:
		return false
	}
}

// supervisorOOMKills reads the cgroup oom_kill counter for
// death-evidence. Best-effort: unreadable means unknown.
func supervisorOOMKills() (int64, bool) {
	data, err := os.ReadFile(MemoryEventsPath)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		var n int64
		if _, err := fmt.Sscanf(line, "oom_kill %d", &n); err == nil {
			return n, true
		}
	}
	return 0, false
}

// workerID identifies a process generation: PID plus supervisor-reported
// start epoch, so PID reuse can never read as stability.
type workerID struct {
	pid   int
	start int
}

// SupervisorWatch tracks the RUNNING set across polls and reports churn
// as ONE event per poll: a manager PID change means the whole tree turned
// over, so its workers are affected members of that single tree event,
// never independent events. First poll baselines silently; unreachable
// supervisor reports nothing (the gateway Wait-cause covers a dead
// supervisor). Poll interval backs off while a crash loop is suspected.
type SupervisorWatch struct {
	Client   SupervisorClient
	lastPoll time.Time
	running  map[string]workerID
	reported map[string]bool
	// generation counts emitted tree restarts (metrics-ish cumulative).
	generation int
	// treeTimes holds recent tree-restart times for the rate guard.
	treeTimes []time.Time
	// oomLast is the last observed oom_kill counter (oomKnown once read).
	oomLast  int64
	oomKnown bool
	Now      func() time.Time
}

// crashLoopWindow bounds the rate guard; crashLoopThreshold restarts
// inside it switch the watch to digest cadence with an explicit alarm.
const crashLoopWindow = 5 * time.Minute

const crashLoopThreshold = 3

// CrashLoopBackoff is the poll interval while a crash loop is suspected
// (backing off the observer, not the restarts, which are not ours).
const CrashLoopBackoff = 60 * time.Second

func (w *SupervisorWatch) clock() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *SupervisorWatch) Interval() time.Duration {
	if w.recentTreeRate(w.clock()) >= crashLoopThreshold {
		return CrashLoopBackoff
	}
	return SupervisorPollInterval
}

func (w *SupervisorWatch) Poll(ctx context.Context) []contracts.Event {
	now := w.clock()
	if !w.lastPoll.IsZero() && now.Sub(w.lastPoll) < w.Interval() {
		return nil
	}
	prevPoll := w.lastPoll
	w.lastPoll = now
	states, err := w.Client.Workers(ctx)
	if err != nil {
		return nil
	}
	if w.running == nil {
		w.running = make(map[string]workerID)
		w.reported = make(map[string]bool)
		for _, state := range states {
			if state.State == "RUNNING" {
				w.running[state.Name] = workerID{pid: state.Pid, start: state.Start}
			}
		}
		// Establish the OOM floor at baseline so the first observed
		// restart can already implicate a counter rise.
		if oom, ok := supervisorOOMKills(); ok {
			w.oomLast, w.oomKnown = oom, true
		}
		return nil
	}
	changed, oldestStart := w.collectChanges(states)
	if len(changed) == 0 {
		return nil
	}
	return w.emitTree(now, prevPoll, changed, oldestStart)
}

// collectChanges diffs one poll against the baseline, returning new
// restart/exit items and the oldest replaced start epoch. Deduped per
// item so persistent entries never re-alarm.
func (w *SupervisorWatch) collectChanges(states []WorkerState) (changed []string, oldestStart int64) {
	for _, state := range states {
		if state.State != "RUNNING" {
			if unexpectedWorkerExit(state) {
				key := fmt.Sprintf("x:%s:%d:%d", state.Name, state.Pid, state.Exit)
				if !w.reported[key] {
					w.reported[key] = true
					changed = append(changed, fmt.Sprintf("%s:%d(exit=%d)", state.Name, state.Pid, state.Exit))
				}
			}
			continue
		}
		old, known := w.running[state.Name]
		w.running[state.Name] = workerID{pid: state.Pid, start: state.Start}
		if !known || (old.pid == state.Pid && old.start == state.Start) {
			continue
		}
		key := fmt.Sprintf("r:%s:%d:%d->%d:%d", state.Name, old.pid, old.start, state.Pid, state.Start)
		if w.reported[key] {
			continue
		}
		w.reported[key] = true
		changed = append(changed, fmt.Sprintf("%s:%d->%d", state.Name, old.pid, state.Pid))
		if old.start > 0 {
			// The smallest start seen so far; zero means none yet.
			oldestStart = min(cmp.Or(oldestStart, int64(old.start)), int64(old.start))
		}
	}
	return changed, oldestStart
}

// emitTree folds one poll's new items into the single tree event: the
// generation counter (metrics-ish cumulative), OOM evidence, previous
// uptime, detect latency and the crash-loop rate guard.
func (w *SupervisorWatch) emitTree(now, prevPoll time.Time, changed []string, oldestStart int64) []contracts.Event {
	w.generation++
	w.treeTimes = append(w.treeTimes, now)
	cause := "unobserved"
	code := contracts.CodeTreeRestartUnobserved
	if oom, ok := supervisorOOMKills(); ok {
		if w.oomKnown && oom > w.oomLast {
			cause = fmt.Sprintf("oom-kill(+%d)", oom-w.oomLast)
			code = contracts.CodeKresdTreeRestarted
		}
		w.oomLast, w.oomKnown = oom, true
	}
	detail := fmt.Sprintf("kresd.tree_restarted generation=%d workers=[%s] cause=%s", w.generation, strings.Join(changed, ","), cause)
	if oldestStart > 0 {
		detail += fmt.Sprintf(" prev_uptime=%ds", now.Unix()-oldestStart)
	}
	detail += fmt.Sprintf(" detect_latency_s=%d poll_interval=%ds", int64(now.Sub(prevPoll).Seconds()), int64(w.Interval().Seconds()))
	if rate := w.recentTreeRate(now); rate >= crashLoopThreshold {
		detail += fmt.Sprintf(" crash_loop_suspected rate=%d/%vm", rate, int64(crashLoopWindow.Minutes()))
	}
	return []contracts.Event{{Type: contracts.EventKresdTreeRestarted, Detail: detail, Code: code}}
}

// recentTreeRate counts tree restarts inside the guard window.
func (w *SupervisorWatch) recentTreeRate(now time.Time) int {
	cutoff := now.Add(-crashLoopWindow)
	rate := 0
	for _, t := range w.treeTimes {
		if !t.Before(cutoff) {
			rate++
		}
	}
	return rate
}
