//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/logging"
	runtime "github.com/dannkenn/brktun/internal/runtime/controller"
	"github.com/dannkenn/brktun/internal/runtime/dns"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
	"github.com/dannkenn/brktun/internal/standby/hfp"
)

const (
	readinessAddress  = "0.0.0.0:8081"
	readinessInterval = 5 * time.Second
	// The direct WARP and GOST trace probes each allow up to five seconds.
	readinessTimeout        = 12 * time.Second
	readinessRequestTimeout = 4 * time.Second
	// Allow a polling interval plus a full probe and scheduling headroom.
	readinessFreshness          = 20 * time.Second
	readinessFailureThreshold   = 3
	defaultHFPInterval          = 300 * time.Millisecond
	hfpUnhealthyReportThreshold = 3
	defaultHFPTimeout           = 200 * time.Millisecond
	healthStatusHealthy         = "healthy"
	healthStatusDegraded        = "degraded"
	healthStatusUnhealthy       = "unhealthy"
)

const hfpProbeErrorCode = "E_HFP_PROBE"

var errReadinessCheckFailed = errors.New("readiness check failed")

type hfpMonitorSpec struct {
	Enabled  bool
	Interval time.Duration
	Probe    hfp.Config
}

func envLookup(environ []string, key string) (string, bool) {
	var val string
	found := false
	for _, entry := range environ {
		k, v, ok := strings.Cut(entry, "=")
		if ok && k == key {
			val = v
			found = true
		}
	}
	return val, found
}

func parseHFPMonitorEnv(environ []string) (hfpMonitorSpec, error) {
	spec := hfpMonitorSpec{
		Interval: defaultHFPInterval,
		Probe: hfp.Config{
			Interface: "CloudflareWARP",
			Target: hfp.Target{
				URL:     "https://1.1.1.1/cdn-cgi/trace",
				Address: netip.MustParseAddrPort("1.1.1.1:443"),
			},
			Timeout: defaultHFPTimeout,
		},
	}
	rawEnabled, _ := envLookup(environ, "HFP_ENABLED")
	switch strings.ToLower(strings.TrimSpace(rawEnabled)) {
	case "", "false", "0":
		return spec, nil
	case "true", "1":
		spec.Enabled = true
	default:
		return hfpMonitorSpec{}, fmt.Errorf("invalid HFP_ENABLED %q: use true, false, 1 or 0", rawEnabled)
	}
	if rawInterval, ok := envLookup(environ, "HFP_INTERVAL"); ok && strings.TrimSpace(rawInterval) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(rawInterval))
		if err != nil || d <= 0 || d > time.Hour {
			return hfpMonitorSpec{}, fmt.Errorf("invalid HFP_INTERVAL %q: must be duration in (0,1h]", rawInterval)
		}
		spec.Interval = d
	}
	if rawTimeout, ok := envLookup(environ, "HFP_TIMEOUT"); ok && strings.TrimSpace(rawTimeout) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(rawTimeout))
		if err != nil {
			return hfpMonitorSpec{}, fmt.Errorf("invalid HFP_TIMEOUT %q: %w", rawTimeout, err)
		}
		spec.Probe.Timeout = d
	}
	if err := spec.Probe.Validate(); err != nil {
		return hfpMonitorSpec{}, fmt.Errorf("validate HFP probe: %w", err)
	}
	return spec, nil
}

func readinessEnabled(environ []string) (bool, error) {
	var value string
	for _, entry := range environ {
		key, v, ok := strings.Cut(entry, "=")
		if ok && key == "READINESS_ENABLED" {
			value = v
		}
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "false", "0":
		return false, nil
	case "true", "1":
		return true, nil
	default:
		return false, fmt.Errorf("invalid READINESS_ENABLED %q: use true, false, 1 or 0", value)
	}
}

type readinessCheck func(context.Context) error

// HealthStatus is the structured component-level health payload exposed on
// /status so operators and probes can inspect tunnel, proxy, and dnsproxy DoH
// (443) state independently of port 53.
type HealthStatus struct {
	Status    string                    `json:"status"`
	Transport string                    `json:"transport,omitempty"`
	Ready     bool                      `json:"ready"`
	CheckedAt string                    `json:"checked_at"`
	Dnsproxy  *dns.DnsproxyHealthReport `json:"dnsproxy,omitempty"`
	// DNSSECCanary is always present for a running canary and never gates
	// by itself: BlocksReadiness is true only under the explicit enforce
	// opt-in while the canary is latched unhealthy.
	DNSSECCanary *DNSSECCanaryStatus `json:"dnssec_canary,omitempty"`
	// Runtime is the gateway process's Go runtime state (goroutine count and
	// Go memory); always present and informational, it never gates readiness.
	Runtime RuntimeStatus `json:"runtime"`
}

// DNSSECCanaryStatus is the validation canary detail on /status.
type DNSSECCanaryStatus struct {
	runtime.DNSSECCanaryReport
	Readiness       config.DNSSECCanaryReadiness `json:"readiness"`
	BlocksReadiness bool                         `json:"blocks_readiness"`
}

type statusProvider func(ctx context.Context, deep bool) HealthStatus

type readinessServer struct {
	mu              sync.RWMutex
	token           string
	lastObservation time.Time
	ready           bool
	failures        int
	everReady       bool
	closed          bool
	stopping        <-chan struct{}
	cancel          context.CancelFunc
	server          *http.Server
	listener        net.Listener
	errors          chan error
	serveDone       chan struct{}
	done            chan struct{}
	check           readinessCheck
	statusProvider  statusProvider
	// canaryGate reports a latched-unhealthy DNSSEC canary under the
	// enforce opt-in; nil (default) never gates readiness.
	canaryGate         func() bool
	hevReady           func() bool
	hfpRequiresHev     bool
	probeMu            sync.Mutex
	logger             *slog.Logger
	now                func() time.Time
	hfpMu              sync.RWMutex
	hfpOnly            bool
	hfpSpec            hfpMonitorSpec
	hfpAuth            config.BasicCredentials
	hfpObs             hfp.Observation
	hasHFP             bool
	hfpReported        bool
	hfpReportedHealthy bool
	hfpCancel          context.CancelFunc
	hfpDone            chan struct{}
}

func newReadinessServer(ctx context.Context, listener net.Listener, check readinessCheck, logger *slog.Logger) *readinessServer {
	var token [16]byte
	rand.Read(token[:])
	r := &readinessServer{
		token: hex.EncodeToString(token[:]), stopping: ctx.Done(), listener: listener,
		check: check, logger: logger, now: time.Now, errors: make(chan error, 1),
		serveDone: make(chan struct{}),
	}
	r.server = &http.Server{Handler: r, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second}
	go func() {
		defer close(r.serveDone)
		if err := r.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			r.mu.Lock()
			r.closed = true
			r.ready = false
			r.mu.Unlock()
			r.errors <- fmt.Errorf("readiness HTTP server: %w", err)
		}
	}()
	return r
}

func (r *readinessServer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		http.NotFound(w, req)
		return
	}
	switch req.URL.Path {
	case "/livez", "/healthz":
		r.serveLiveness(w, req)
	case "/readyz":
		r.serveReadiness(w, req)
	case "/hev/readyz":
		r.serveHevReadiness(w, req)
	case "/deepz":
		r.serveDeep(w, req)
	case "/status":
		r.serveStatus(w, req)
	case "/hfpz":
		r.serveHFP(w, req)
	default:
		http.NotFound(w, req)
	}
}

func (r *readinessServer) setHFPConfig(spec hfpMonitorSpec, hfpOnly bool) {
	r.hfpMu.Lock()
	r.hfpSpec = spec
	r.hfpOnly = hfpOnly
	r.hfpMu.Unlock()
}

func (r *readinessServer) setHFPAuth(auth config.BasicCredentials) {
	r.hfpMu.Lock()
	r.hfpAuth = auth
	r.hfpMu.Unlock()
}

// authorized compares digests so that neither content nor length of the
// configured pair is observable through timing.
func authorized(req *http.Request, auth config.BasicCredentials) bool {
	user, password, ok := req.BasicAuth()
	gotUser, wantUser := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(auth.Username))
	gotPassword, wantPassword := sha256.Sum256([]byte(password)), sha256.Sum256([]byte(auth.Password.Reveal()))
	match := subtle.ConstantTimeCompare(gotUser[:], wantUser[:]) & subtle.ConstantTimeCompare(gotPassword[:], wantPassword[:])
	return ok && match == 1
}

func (r *readinessServer) isHFPOnly() bool {
	r.hfpMu.RLock()
	only := r.hfpOnly
	r.hfpMu.RUnlock()
	return only
}

func (r *readinessServer) serveHFP(w http.ResponseWriter, req *http.Request) {
	r.hfpMu.RLock()
	auth := r.hfpAuth
	r.hfpMu.RUnlock()
	if auth.Enabled() && !authorized(req, auth) {
		w.Header().Set("WWW-Authenticate", `Basic realm="hfpz"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	r.mu.RLock()
	closed := r.closed
	r.mu.RUnlock()
	select {
	case <-r.stopping:
		closed = true
	default:
	}
	r.hfpMu.RLock()
	hasHFP := r.hasHFP
	obs := r.hfpObs
	r.hfpMu.RUnlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if closed || !hasHFP {
		w.WriteHeader(http.StatusServiceUnavailable)
		if req.Method != http.MethodHead {
			if _, err := io.WriteString(w, "{\"status\":\"unavailable\"}\n"); err != nil {
				r.logHFPResponseError(req.Context(), req.URL.Path, "Failed to write unavailable HFP response", err)
			}
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	if req.Method == http.MethodHead {
		return
	}
	if err := json.NewEncoder(w).Encode(obs); err != nil {
		r.logHFPResponseError(req.Context(), req.URL.Path, "Failed to write HFP JSON response", err)
	}
}

func (r *readinessServer) responseWriteLevel(ctx context.Context, err error) slog.Level {
	if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) {
		return slog.LevelDebug
	}
	return slog.LevelWarn
}

func (r *readinessServer) logHFPResponseError(ctx context.Context, path, message string, err error) {
	logging.Emit(ctx, r.logger, r.responseWriteLevel(ctx, err), logging.Record{
		Component: logging.ComponentGateway,
		Action:    logging.EventReadinessResponseFailed,
		Outcome:   logging.OutcomeFailure,
		Message:   message,
		Err:       err,
		Attrs:     []slog.Attr{slog.Group(logKeyHTTP, slog.String(logKeyPath, path))},
	})
}

var errHFPHevNotReady = errors.New("hev, the only enabled proxy, is not ready")

func (r *readinessServer) observeHFPStep(
	ctx context.Context,
	spec hfpMonitorSpec,
	probeFn func(context.Context, hfp.Config) (bool, error),
	successes, failures *uint32,
) {
	ok, probeErr := probeFn(ctx, spec.Probe)
	if ctx.Err() != nil {
		return
	}
	r.mu.RLock()
	requiresHev, hevReady := r.hfpRequiresHev, r.hevReady
	r.mu.RUnlock()
	if ok && requiresHev && !hevReady() {
		ok, probeErr = false, errHFPHevNotReady
	}
	if ok {
		if *successes < math.MaxUint32 {
			*successes++
		}
		*failures = 0
	} else {
		if *failures < math.MaxUint32 {
			*failures++
		}
		*successes = 0
	}
	r.hfpMu.Lock()
	hadReport := r.hfpReported
	lastReportedHealthy := r.hfpReportedHealthy
	if ok || *failures >= hfpUnhealthyReportThreshold {
		r.hfpReported = true
		r.hfpReportedHealthy = ok
	}
	r.hfpObs = hfp.Observation{
		ObservedAt:           r.now().UTC(),
		Healthy:              ok,
		ConsecutiveSuccesses: *successes,
		ConsecutiveFailures:  *failures,
	}
	r.hasHFP = true
	r.hfpMu.Unlock()
	logReadinessHFPObservation(ctx, r.logger, spec.Probe.Interface, ok, hadReport, lastReportedHealthy, *successes, *failures, probeErr)
}

func logReadinessHFPObservation(
	ctx context.Context,
	logger *slog.Logger,
	iface string,
	ok, hadReport, lastReportedHealthy bool,
	successes, failures uint32,
	probeErr error,
) {
	attrs := make([]slog.Attr, 0, 2)
	if strings.TrimSpace(iface) != "" {
		attrs = append(attrs, slog.String(logKeyInterface, iface))
	}
	if (ok || failures >= hfpUnhealthyReportThreshold) && (!hadReport || ok != lastReportedHealthy) {
		if ok {
			attrs = append(attrs, slog.Uint64(logKeyConsecutiveSuccesses, uint64(successes)))
			logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
				Component: logging.ComponentHFP,
				Action:    logging.EventHFPLaneHealthy,
				Outcome:   logging.OutcomeSuccess,
				Attrs:     attrs,
			})
		} else {
			attrs = append(attrs, slog.Uint64(logKeyConsecutiveFailures, uint64(failures)))
			logging.Emit(ctx, logger, logging.LevelWarn, logging.Record{
				Component: logging.ComponentHFP,
				Action:    logging.EventHFPLaneUnhealthy,
				Outcome:   logging.OutcomeFailure,
				Err:       probeErr,
				ErrorCode: hfpProbeErrorCode,
				Attrs:     attrs,
			})
		}
		return
	}
	if !ok {
		attrs = append(attrs, slog.Uint64(logKeyConsecutiveFailures, uint64(failures)))
		logging.Emit(ctx, logger, logging.LevelDebug, logging.Record{
			Component: logging.ComponentHFP,
			Action:    logging.EventHFPProbeFailed,
			Outcome:   logging.OutcomeFailure,
			Err:       probeErr,
			ErrorCode: hfpProbeErrorCode,
			Attrs:     attrs,
		})
	}
}

func (r *readinessServer) startHFP(ctx context.Context) {
	r.hfpMu.Lock()
	spec := r.hfpSpec
	if !spec.Enabled || r.hfpCancel != nil {
		r.hfpMu.Unlock()
		return
	}
	hfpCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	r.hfpCancel = cancel
	r.hfpDone = done
	r.hfpMu.Unlock()
	go func() {
		defer close(done)
		ticker := time.NewTicker(spec.Interval)
		defer ticker.Stop()
		var successes, failures uint32
		for hfpCtx.Err() == nil {
			r.observeHFPStep(hfpCtx, spec, hfp.Probe, &successes, &failures)
			select {
			case <-hfpCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (r *readinessServer) setStatusProvider(p statusProvider) {
	r.mu.Lock()
	r.statusProvider = p
	r.mu.Unlock()
}

// setCanaryGate installs the opt-in readiness gate: while blocks reports
// true, /readyz, /deepz and /status's ready flag fail.
func (r *readinessServer) setCanaryGate(blocks func() bool) {
	r.mu.Lock()
	r.canaryGate = blocks
	r.mu.Unlock()
}

// canaryBlocksLocked reports whether the opt-in gate currently fails
// readiness. The gate reads the controller (its own lock), never r.mu state.
func (r *readinessServer) canaryBlocksLocked() bool {
	return r.canaryGate != nil && r.canaryGate()
}

func (r *readinessServer) serveStatus(w http.ResponseWriter, req *http.Request) {
	r.mu.RLock()
	age := r.now().Sub(r.lastObservation)
	ready := !r.closed && r.ready && age >= 0 && age <= readinessFreshness && !r.canaryBlocksLocked()
	provider := r.statusProvider
	now := r.now().UTC()
	r.mu.RUnlock()

	deep := req.URL.Query().Get("deep") == "1"
	payload := HealthStatus{
		Status:    healthStatusUnhealthy,
		Ready:     ready,
		CheckedAt: now.Format(time.RFC3339Nano),
	}
	if ready {
		payload.Status = healthStatusHealthy
	}
	if provider != nil {
		ctx, cancel := context.WithTimeout(req.Context(), readinessRequestTimeout)
		payload = provider(ctx, deep)
		cancel()
		payload.Ready = ready
		if payload.CheckedAt == "" {
			payload.CheckedAt = now.Format(time.RFC3339Nano)
		}
		if !ready && payload.Status == healthStatusHealthy {
			payload.Status = healthStatusDegraded
		}
	}
	payload.Runtime = sampleRuntimeStatus()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	httpStatus := http.StatusOK
	if payload.Status != healthStatusHealthy {
		httpStatus = http.StatusServiceUnavailable
	}
	w.WriteHeader(httpStatus)
	if req.Method == http.MethodHead {
		return
	}
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		logging.Emit(req.Context(), r.logger, r.responseWriteLevel(req.Context(), err), logging.Record{
			Component: logging.ComponentGateway,
			Action:    logging.EventReadinessResponseFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to write readiness JSON status response",
			Err:       err,
			Attrs:     []slog.Attr{slog.Group(logKeyHTTP, slog.String(logKeyPath, req.URL.Path))},
		})
	}
}

func (r *readinessServer) serveLiveness(w http.ResponseWriter, req *http.Request) {
	r.mu.RLock()
	alive := !r.closed
	r.mu.RUnlock()
	select {
	case <-r.stopping:
		alive = false
	default:
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if !alive {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if req.Method == http.MethodHead {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "not alive", http.StatusServiceUnavailable)
		return
	}
	if req.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if _, err := io.WriteString(w, "alive\n"); err != nil {
		logging.Emit(req.Context(), r.logger, r.responseWriteLevel(req.Context(), err), logging.Record{
			Component: logging.ComponentGateway,
			Action:    logging.EventReadinessResponseFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to write liveness HTTP response",
			Err:       err,
			Attrs:     []slog.Attr{slog.Group(logKeyHTTP, slog.String(logKeyPath, req.URL.Path))},
		})
	}
}

func (r *readinessServer) serveReadiness(w http.ResponseWriter, req *http.Request) {
	r.mu.RLock()
	age := r.now().Sub(r.lastObservation)
	ready := !r.closed && r.ready && age >= 0 && age <= readinessFreshness && !r.canaryBlocksLocked()
	select {
	case <-r.stopping:
		ready = false
	default:
	}
	token := r.token
	r.mu.RUnlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if req.Method == http.MethodHead {
		status := http.StatusOK
		if !ready {
			status = http.StatusServiceUnavailable
			w.Header().Set("X-Content-Type-Options", "nosniff")
		}
		w.WriteHeader(status)
		return
	}
	if !ready {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	if _, err := fmt.Fprintf(w, "ready %s\n", token); err != nil {
		logging.Emit(req.Context(), r.logger, r.responseWriteLevel(req.Context(), err), logging.Record{
			Component: logging.ComponentGateway,
			Action:    logging.EventReadinessResponseFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to write readiness HTTP response",
			Err:       err,
			Attrs:     []slog.Attr{slog.Group(logKeyHTTP, slog.String(logKeyPath, req.URL.Path))},
		})
	}
}

// serveDeep runs the full data-plane check synchronously. Readiness polling
// and dnsproxy supervision keep using the cached /readyz endpoint; /deepz is
// an explicit operator/diagnostic probe and never lets an IPv6 blackhole leak
// into liveness.
func (r *readinessServer) serveDeep(w http.ResponseWriter, req *http.Request) {
	if !r.probeMu.TryLock() {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if req.Method == http.MethodHead {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "probe in progress", http.StatusServiceUnavailable)
		return
	}
	defer r.probeMu.Unlock()
	ctx, cancel := context.WithTimeout(req.Context(), readinessRequestTimeout)
	err := r.check(ctx)
	valid := ctx.Err() == nil && err == nil
	cancel()
	r.mu.RLock()
	token := r.token
	closed := r.closed
	blocked := r.canaryBlocksLocked()
	r.mu.RUnlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	status := http.StatusOK
	if closed || !valid || blocked {
		status = http.StatusServiceUnavailable
		w.Header().Set("X-Content-Type-Options", "nosniff")
	}
	if req.Method == http.MethodHead {
		w.WriteHeader(status)
		return
	}
	if status != http.StatusOK {
		http.Error(w, "not ready", status)
		return
	}
	if _, writeErr := fmt.Fprintf(w, "ready %s\n", token); writeErr != nil {
		logging.Emit(req.Context(), r.logger, r.responseWriteLevel(req.Context(), writeErr), logging.Record{
			Component: logging.ComponentGateway,
			Action:    logging.EventReadinessResponseFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to write readiness HTTP response",
			Err:       writeErr,
			Attrs:     []slog.Attr{slog.Group(logKeyHTTP, slog.String(logKeyPath, req.URL.Path))},
		})
	}
}

// start is called only after the controller has successfully started.
func (r *readinessServer) start(ctx context.Context) {
	ctx, r.cancel = context.WithCancel(ctx)
	r.done = make(chan struct{})
	go func() {
		defer close(r.done)
		ticker := time.NewTicker(readinessInterval)
		defer ticker.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			r.observe(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (r *readinessServer) observe(ctx context.Context) {
	if !r.probeMu.TryLock() {
		return
	}
	defer r.probeMu.Unlock()
	probeCtx, cancel := context.WithTimeout(ctx, readinessTimeout)
	err := r.check(probeCtx)
	probeErr := err
	if probeErr == nil {
		probeErr = probeCtx.Err()
	}
	valid := probeCtx.Err() == nil && err == nil
	cancel()
	r.mu.Lock()
	previousFailures := r.failures
	wasReady := r.ready
	wasEverReady := r.everReady
	r.lastObservation = r.now()
	if valid {
		r.ready = true
		r.everReady = true
		r.failures = 0
	} else {
		r.failures++
		if r.failures >= readinessFailureThreshold {
			r.ready = false
		}
	}
	ready := r.ready
	failures := r.failures
	r.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	switch {
	case valid:
		if previousFailures > 0 && wasEverReady {
			logging.Emit(ctx, r.logger, slog.LevelInfo, logging.Record{
				Component: logging.ComponentGateway,
				Action:    logging.EventReadinessRecovered,
				Outcome:   logging.OutcomeSuccess,
				Message:   "Readiness recovered",
				Attrs: []slog.Attr{slog.Group(logKeyReadiness, slog.Bool(logKeyReady, true),
					slog.Int(logKeyConsecutiveFailures, 0),
					slog.Int(logKeyPreviousFailures, previousFailures))},
			})
		}
	case errors.Is(probeErr, errTransportDisabled):
		return
	case wasReady && !ready:
		logging.Emit(ctx, r.logger, slog.LevelWarn, logging.Record{
			Component: logging.ComponentGateway,
			Action:    logging.EventReadinessUnhealthy,
			Outcome:   logging.OutcomeFailure,
			Message:   "Readiness became unavailable",
			Err:       probeErr,
			Attrs: []slog.Attr{slog.Group(logKeyReadiness, slog.Bool(logKeyReady, false),
				slog.Int(logKeyConsecutiveFailures, failures))},
		})
	default:
		level := slog.LevelDebug
		if previousFailures == 0 {
			level = slog.LevelWarn
		}
		logging.Emit(ctx, r.logger, level, logging.Record{
			Component: logging.ComponentGateway,
			Action:    logging.EventReadinessCheckFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Readiness probe failed",
			Err:       probeErr,
			Attrs: []slog.Attr{slog.Group(logKeyReadiness, slog.Bool(logKeyReady, ready),
				slog.Int(logKeyConsecutiveFailures, failures))},
		})
	}
}

func (r *readinessServer) close(ctx context.Context) {
	r.mu.Lock()
	r.closed = true
	r.ready = false
	r.mu.Unlock()
	if r.cancel != nil {
		r.cancel()
	}
	r.hfpMu.RLock()
	hfpCancel := r.hfpCancel
	hfpDone := r.hfpDone
	r.hfpMu.RUnlock()
	if hfpCancel != nil {
		hfpCancel()
	}
	if err := r.server.Close(); err != nil {
		logging.Emit(ctx, r.logger, slog.LevelWarn, logging.Record{
			Component: logging.ComponentGateway,
			Action:    logging.EventReadinessServerCloseFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to close readiness HTTP server",
			Err:       err,
		})
	}
	// Close can return before Serve has registered the listener. Serve
	// always closes it on return, including when shutdown won that race.
	<-r.serveDone
	if r.done != nil {
		<-r.done
	}
	if hfpDone != nil {
		<-hfpDone
	}
}

func healthReadinessCheck(environ []string, runner supervisor.CommandRunner) readinessCheck {
	spec := supervisor.CommandSpec{
		Path: "/bin/sh", Args: []string{"/healthcheck/index.sh"}, Env: environ, Component: "readiness",
	}
	return func(ctx context.Context) error {
		result, err := runner.RunCommand(ctx, spec, time.Millisecond)
		if err != nil {
			return fmt.Errorf("%w: %w", errReadinessCheckFailed, err)
		}
		if result.Exit.Class != supervisor.ExitCode || result.Exit.Code != 0 {
			detail := strings.TrimSpace(result.Exit.Stderr)
			if detail == "" {
				detail = fmt.Sprintf("exit class %s code %d", result.Exit.Class, result.Exit.Code)
			}
			return fmt.Errorf("%w: %s", errReadinessCheckFailed, detail)
		}
		return nil
	}
}
