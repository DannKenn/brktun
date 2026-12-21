//go:build linux

// Command brktun is the V1 PID1 runtime. It owns the control-plane
// processes and the proxy lifecycles; NAT, policy routing, and host repair
// are intentionally outside this runtime.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/gost"
	"github.com/dannkenn/brktun/internal/logging"
	recovery "github.com/dannkenn/brktun/internal/recovery"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	runtime "github.com/dannkenn/brktun/internal/runtime/controller"
	"github.com/dannkenn/brktun/internal/runtime/dns"
	"github.com/dannkenn/brktun/internal/runtime/netpath"
	"github.com/dannkenn/brktun/internal/runtime/proxy"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
	runtimewarp "github.com/dannkenn/brktun/internal/runtime/warp"
	"github.com/dannkenn/brktun/internal/runtime/wireguard"
)

const (
	warpStateDir       = runtime.DefaultWARPStateDir
	traceURL           = "https://cloudflare.com/cdn-cgi/trace"
	productionGostPath = "/usr/local/bin/gost"

	defaultEgressPolicyPath   = "/etc/wdns/egress.nft"
	defaultEgressPolicyPathWG = "/etc/wdns/egress-wg.nft"

	// logLevelControlFile is the hot-reload log-level control file inside
	// the always-mounted state dir (host path: ./data/log-level). One bare
	// level word; deleting it reverts to the startup LOG_LEVEL. See
	// logging.LevelWatch for the visibility contract.
	logLevelControlFile = warpStateDir + "/log-level"
	serviceName         = "brktun"

	logKeyAddresses            = "addresses"
	logKeyAlive                = "alive"
	logKeyBoot                 = "boot"
	logKeyComponent            = "component"
	logKeyConsecutiveFailures  = "consecutive_failures"
	logKeyConsecutiveSuccesses = "consecutive_successes"
	logKeyDisabled             = "disabled"
	logKeyDNS                  = "dns"
	logKeyDNSProxy             = "dnsproxy"
	logKeyDurationMS           = "duration_ms"
	logKeyEgress               = "egress"
	logKeyEgressColo           = "egress_colo"
	logKeyEgressIPv4           = "egress_ipv4"
	logKeyEgressIPv6           = "egress_ipv6"
	logKeyEnabled              = "enabled"
	logKeyGost                 = "gost"
	logKeyHandshakeAgo         = "handshake_ago"
	logKeyHev                  = "hev"
	logKeyHTTP                 = "http"
	logKeyInterface            = "interface"
	logKeyKresd                = "kresd"
	logKeyLicensed             = "licensed"
	logKeyMLDSACapable         = "mldsa44_capable"
	logKeyMode                 = "mode"
	logKeyNameservers          = "nameservers"
	logKeyPath                 = "path"
	logKeyPeerEndpoint         = "peer_endpoint"
	logKeyPhase                = "phase"
	logKeyProbeDetail          = "probe_detail"
	logKeyProbeStatus          = "probe_status"
	logKeyProviders            = "providers"
	logKeyPreviousFailures     = "previous_failures"
	logKeyReadiness            = "readiness"
	logKeyReady                = "ready"
	logKeyReason               = "reason"
	logKeyResolvMtime          = "resolv_mtime"
	logKeyRXBytes              = "rx_bytes"
	logKeySource               = "source"
	logKeyState                = "state"
	logKeyStub                 = "stub"
	logKeyTransport            = "transport"
	logKeyTXBytes              = "tx_bytes"
	logKeyUpstreams            = "upstreams"
	logKeyVersion              = "version"
	logKeyWireGuard            = "wireguard"
)

// buildVersion may be populated at link time via -ldflags; empty omits service.version.
var buildVersion string

func main() {
	environ := os.Environ()
	if len(os.Args) > 1 {
		os.Exit(command(os.Args[1:], environ, manifestPath, os.Stdout, os.Stderr))
	}
	source, err := runMain(environ)
	os.Exit(exitCodeWithSource(err, os.Stderr, source))
}

func exitCode(err error, output io.Writer) int {
	return exitCodeWithSource(err, output, true)
}

func exitCodeWithSource(err error, output io.Writer, logSource bool) int {
	if err != nil {
		errLogger := logging.NewWithOptions(logging.Options{
			Level:          logging.LevelError,
			Output:         output,
			DisableSource:  !logSource,
			ServiceName:    serviceName,
			ServiceVersion: buildVersion,
		})
		record := logging.Record{
			Component:       logging.ComponentGateway,
			TargetComponent: logging.ComponentController,
			Action:          logging.EventGatewayExited,
			Outcome:         logging.OutcomeFailure,
			Message:         "Gateway exited with error",
			Err:             err,
			ErrorCode:       contracts.CodeControllerStart,
		}
		switch {
		case errors.Is(err, errInvalidPlan):
			record.Action = logging.EventGatewayConfigInvalid
			record.Message = "Invalid gateway configuration"
			record.ErrorType = logging.ErrTypeInvalidConfig
			record.ErrorCode = contracts.CodeConfigInvalid
		case strings.Contains(err.Error(), "shut down controller"):
			record.ErrorCode = contracts.CodeControllerShutdown
		case strings.Contains(err.Error(), "assemble V1 runtime"):
			record.ErrorCode = contracts.CodeAssemble
		case strings.Contains(err.Error(), "listen for readiness") || strings.Contains(err.Error(), "subreaper") || strings.Contains(err.Error(), "adopted child reaper"):
			record.TargetComponent = logging.ComponentGateway
			record.ErrorCode = ""
		}
		logging.Emit(context.Background(), errLogger, slog.LevelError, record)
		return 1
	}
	return 0
}

func runMain(environ []string) (bool, error) {
	plan, err := resolvePlan(environ, manifestPath)
	if err == nil {
		err = plan.validate()
	}
	if err != nil {
		return true, fmt.Errorf("%w: %w", errInvalidPlan, err)
	}
	return plan.cfg.LogSource, runMainWithDeps(runMainDeps{
		setSubreaper: supervisor.SetChildSubreaper,
		startReaper: func(ctx context.Context) (childReaper, error) {
			return supervisor.StartChildReaper(ctx)
		},
		run: func(ctx context.Context) error {
			return runOnAddress(ctx, &plan, readinessAddress)
		},
	})
}

type childReaper interface {
	Close()
}

type runMainDeps struct {
	setSubreaper func() error
	startReaper  func(context.Context) (childReaper, error)
	run          func(context.Context) error
}

func runMainWithDeps(deps runMainDeps) error {
	if err := deps.setSubreaper(); err != nil {
		return fmt.Errorf("set child subreaper: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	reaper, err := deps.startReaper(context.Background())
	if err != nil {
		return fmt.Errorf("start adopted child reaper: %w", err)
	}
	defer reaper.Close()
	return deps.run(ctx)
}

// newControllerLogger builds the controller logger: async-bounded at
// logging.DefaultAsyncLogCapacity so a wedged sink (full pipe, stalled
// stderr) can neither block the child-output emitters nor hang Shutdown and
// abortStartup. ctx is deliberately detached from signal scope
// (WithoutCancel at the call site): the log worker must outlive SIGTERM,
// because termination records are logged after the signal fires. Drain on
// the termination paths stops it. The bootstrap logger stays synchronous
// (logging.New): before the controller exists there is no shutdown path to
// protect. The R_LOGGER_HANDLER_CAP test pins this construction: a revert
// to a synchronous logger reintroduces the termination hang. leveler is the
// shared *slog.LevelVar in production, so the control file hot-reloads this
// logger (and the bounded tree under it) without a restart.
func newControllerLogger(ctx context.Context, level logging.Leveler) *slog.Logger {
	return newControllerLoggerWithSource(ctx, level, true)
}

func newControllerLoggerWithSource(ctx context.Context, level logging.Leveler, logSource bool) *slog.Logger {
	return logging.NewControllerLoggerWithOptions(ctx, logging.Options{
		Level:          level,
		Output:         os.Stderr,
		DisableSource:  !logSource,
		ServiceName:    serviceName,
		ServiceVersion: buildVersion,
	})
}

func runOnAddress(ctx context.Context, plan *runtimePlan, address string) error {
	return runOnAddressWithDeps(ctx, plan, address, runAddressDeps{
		assemble:  assembleControllerWithLogger,
		start:     startController,
		activate:  activateReadiness,
		dossier:   startupDossier{}.logStartupDossier,
		supervise: supervise,
	})
}

type runAddressDeps struct {
	assemble  func(config.Config, []string, *slog.Logger, *logging.LevelWatch) (*runtime.Controller, error)
	start     func(context.Context, *runtime.Controller, *slog.Logger) error
	activate  func(context.Context, config.Config, *runtime.Controller, *readinessServer)
	dossier   func(context.Context, *slog.Logger, config.Config, []string, *runtime.Controller, time.Time)
	supervise func(context.Context, *runtime.Controller, *readinessServer, *slog.Logger, time.Duration) error
}

func runOnAddressWithDeps(ctx context.Context, plan *runtimePlan, address string, deps runAddressDeps) error {
	started := time.Now()
	cfg, effectiveEnviron, hfpSpec := plan.cfg, plan.environ, plan.hfp
	applyGostSupervisorDefaults(cfg)
	level, err := logging.ParseLevel(cfg.LogLevel)
	if err != nil {
		return fmt.Errorf("parse log level: %w", err)
	}
	levelVar := new(slog.LevelVar)
	levelVar.Set(level)
	var readiness *readinessServer
	if cfg.ReadinessEnabled || hfpSpec.Enabled {
		listener, err := new(net.ListenConfig).Listen(ctx, "tcp", address)
		if err != nil {
			return fmt.Errorf("%w: %w", errListenReadiness, err)
		}
		check := transportReadinessCheck(cfg, effectiveEnviron)
		readinessLogger := logging.NewWithOptions(logging.Options{
			Level:          levelVar,
			Output:         os.Stderr,
			DisableSource:  !cfg.LogSource,
			ServiceName:    serviceName,
			ServiceVersion: buildVersion,
		})
		readiness = newReadinessServer(ctx, listener, check, logging.WithComponentLevels(readinessLogger, cfg.LogComponents))
		readiness.setHFPConfig(hfpSpec, !cfg.ReadinessEnabled && hfpSpec.Enabled)
		defer readiness.close(ctx)
	}
	logger := newControllerLoggerWithSource(context.WithoutCancel(ctx), levelVar, cfg.LogSource)
	logger = logging.WithComponentLevels(logger, cfg.LogComponents)
	levelWatch := &logging.LevelWatch{
		Path:     logLevelControlFile,
		Baseline: level,
		Level:    levelVar,
		Logger:   logger,
	}
	controller, err := deps.assemble(cfg, effectiveEnviron, logger, levelWatch)
	if err != nil {
		logging.Emit(ctx, logger, slog.LevelError, logging.Record{
			Component:       logging.ComponentGateway,
			TargetComponent: logging.ComponentController,
			Action:          logging.EventGatewayAssembleFailed,
			Outcome:         logging.OutcomeFailure,
			Message:         "Failed to assemble gateway controller",
			Err:             err,
			ErrorCode:       contracts.CodeAssemble,
		})
		logging.DrainLogger(logger, logging.DefaultDrainTimeout)
		return fmt.Errorf("assemble V1 runtime: %w", err)
	}
	startCtx := logging.WithOperationID(ctx, logging.NewCorrelationID())
	if err := deps.start(startCtx, controller, logger); err != nil {
		return err
	}
	if cfg.Hev.Enabled {
		stopHevOnce := launchHev(ctx, cfg.Hev, readiness, logger)
		var once sync.Once
		stopHev := func() { once.Do(stopHevOnce) }
		controller.SetPreShutdown(stopHev)
		defer stopHev()
	}
	if readiness != nil {
		deps.activate(ctx, cfg, controller, readiness)
	}
	if cfg.LogStartupSummary && logger.Enabled(startCtx, slog.LevelInfo) {
		deps.dossier(startCtx, logger, cfg, effectiveEnviron, controller, started)
	}
	return deps.supervise(ctx, controller, readiness, logger, cfg.WarpSleep)
}

func applyGostSupervisorDefaults(cfg config.Config) {
	if !cfg.GostEnabled {
		supervisor.SetDefaultGostAccessLogLevel("")
		supervisor.SetDefaultGostNoiseLogDisable(false)
		return
	}
	supervisor.SetDefaultGostAccessLogLevel(cfg.GostAccessLogLevel)
	supervisor.SetDefaultGostNoiseLogDisable(cfg.GostNoiseLogDisable)
}

var errTransportDisabled = errors.New("transport disabled")

func transportReadinessCheck(cfg config.Config, environ []string) readinessCheck {
	transport, err := cfg.Transport()
	if err != nil {
		return func(context.Context) error { return fmt.Errorf("resolve readiness transport: %w", err) }
	}
	if transport == config.TransportNone {
		return func(context.Context) error { return errTransportDisabled }
	}
	return healthReadinessCheck(environ, supervisor.ProcessRunner{})
}

func startController(startCtx context.Context, controller *runtime.Controller, logger *slog.Logger) error {
	events, err := controller.Start(startCtx)
	logEvents(startCtx, logger, events)
	if err != nil {
		// Single-emission rule: logEvents already emitted the failure
		// event with error_code when present. Only log here when startup
		// failed without an event (no duplicate error logging).
		if !eventsContainError(events) {
			logging.Emit(startCtx, logger, slog.LevelError, logging.Record{
				Component:       logging.ComponentGateway,
				TargetComponent: logging.ComponentController,
				Action:          logging.EventGatewayStartFailed,
				Outcome:         logging.OutcomeFailure,
				Message:         "Failed to start gateway runtime",
				Err:             err,
				ErrorCode:       contracts.CodeControllerStart,
			})
		}
		// Drain LAST: abortStartup deliberately does not drain (its caller
		// logs these failure events after it returns); draining earlier
		// would stop the worker first and silently discard them all.
		logging.DrainLogger(logger, logging.DefaultDrainTimeout)
		return fmt.Errorf("start V1 runtime: %w", err)
	}
	return nil
}

func activateReadiness(ctx context.Context, cfg config.Config, controller *runtime.Controller, readiness *readinessServer) {
	if !readiness.isHFPOnly() {
		readiness.setStatusProvider(newGatewayStatusProvider(cfg, controller))
		readiness.setCanaryGate(canaryReadinessGate(cfg, controller))
		readiness.start(ctx)
	}
	if transport, err := cfg.Transport(); err == nil && (transport == config.TransportWARP || transport == config.TransportWireGuard) {
		readiness.startHFP(ctx)
	}
}

const superviseRepeatLogInterval = 5 * time.Minute

type superviseTickLimiter struct {
	lastTickErr      string
	lastTickErrAt    time.Time
	lastExhaustedKey string
	lastExhaustedAt  time.Time
}

func (l *superviseTickLimiter) filterEvents(now time.Time, events []contracts.Event) []contracts.Event {
	sawExhausted := false
	filtered := make([]contracts.Event, 0, len(events))
	for _, event := range events {
		if event.Err != nil && (event.Type == contracts.EventKresdRecoveryExhausted || event.Type == contracts.EventDnsproxyRecoveryExhausted) {
			sawExhausted = true
			key := event.Type.String() + "|" + event.Detail + "|" + event.Err.Error()
			if l.lastExhaustedKey == key && !l.lastExhaustedAt.IsZero() && now.Sub(l.lastExhaustedAt) < superviseRepeatLogInterval {
				continue
			}
			l.lastExhaustedKey = key
			l.lastExhaustedAt = now
		}
		filtered = append(filtered, event)
	}
	if !sawExhausted {
		l.lastExhaustedKey = ""
		l.lastExhaustedAt = time.Time{}
	}
	return filtered
}

func (l *superviseTickLimiter) shouldLogTickError(now time.Time, err error, events []contracts.Event) bool {
	if err == nil || errors.Is(err, context.Canceled) || eventsContainError(events) {
		l.lastTickErr = ""
		l.lastTickErrAt = time.Time{}
		return false
	}
	msg := err.Error()
	if l.lastTickErr == msg && !l.lastTickErrAt.IsZero() && now.Sub(l.lastTickErrAt) < superviseRepeatLogInterval {
		return false
	}
	l.lastTickErr = msg
	l.lastTickErrAt = now
	return true
}

func supervise(ctx context.Context, controller *runtime.Controller, readiness *readinessServer, logger *slog.Logger, interval time.Duration) error {
	var readinessErrors <-chan error
	if readiness != nil {
		readinessErrors = readiness.errors
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var limiter superviseTickLimiter
	for {
		select {
		case serveErr := <-readinessErrors:
			readiness.close(ctx)
			shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			shutdownErr := controller.Shutdown(shutdownCtx)
			cancel()
			return errors.Join(serveErr, shutdownErr)
		case <-ctx.Done():
			if readiness != nil {
				readiness.close(ctx)
			}
			shutdownLogCtx := logging.WithOperationID(context.WithoutCancel(ctx), logging.NewCorrelationID())
			logging.Emit(shutdownLogCtx, logger, slog.LevelInfo, logging.Record{
				Component:       logging.ComponentGateway,
				TargetComponent: logging.ComponentController,
				Action:          logging.EventControllerShutdownRequested,
				Message:         "Controller shutdown requested",
				Attrs:           []slog.Attr{slog.String(logKeyReason, ctx.Err().Error())},
			})
			shutdownCtx, cancel := context.WithTimeout(shutdownLogCtx, 10*time.Second)
			err := controller.Shutdown(shutdownCtx)
			cancel()
			// Shutdown failures are emitted once inside Controller.Shutdown.
			if err != nil {
				return fmt.Errorf("shut down controller: %w", err)
			}
			return nil
		case <-ticker.C:
			now := time.Now()
			tickCtx := logging.WithReconcileID(ctx, logging.NewCorrelationID())
			events, err := controller.Recover(tickCtx)
			logEvents(tickCtx, logger, limiter.filterEvents(now, events))
			if limiter.shouldLogTickError(now, err, events) {
				logging.Emit(tickCtx, logger, slog.LevelWarn, logging.Record{
					Component:       logging.ComponentGateway,
					TargetComponent: logging.ComponentController,
					Action:          logging.EventRecoveryFailed,
					Outcome:         logging.OutcomeFailure,
					Message:         "Recovery tick failed",
					Err:             err,
					ErrorCode:       contracts.CodeRecoveryTick,
				})
			}
		}
	}
}

func newGatewayStatusProvider(cfg config.Config, controller *runtime.Controller) statusProvider {
	transport, transportErr := cfg.Transport()
	return func(probeCtx context.Context, deep bool) HealthStatus {
		st := HealthStatus{
			Status:    healthStatusHealthy,
			Transport: string(transport),
		}
		if transportErr != nil {
			st.Status = healthStatusUnhealthy
			st.Transport = "unknown"
		}
		if cfg.DnsproxyEnabled {
			rep := dns.EvaluateDnsproxyHealth(probeCtx, nil, dns.ResolveDnsproxyConfigPath(""), controller.KresdAlive(), deep)
			st.Dnsproxy = &rep
			if rep.Status != healthStatusHealthy {
				st.Status = rep.Status
			}
		}
		st.DNSSECCanary = dnssecCanaryStatus(cfg, controller.DNSSECCanaryReport())
		return st
	}
}

// canaryReporter is the controller's canary snapshot.
type canaryReporter interface {
	DNSSECCanaryReport() runtime.DNSSECCanaryReport
}

// canaryReadinessGate returns the readiness gate for the enforce opt-in
// (true while the canary is latched unhealthy) and nil, which never gates,
// for the default report mode.
func canaryReadinessGate(cfg config.Config, reporter canaryReporter) func() bool {
	if cfg.DNSSECCanaryReadiness != config.DNSSECCanaryReadinessEnforce {
		return nil
	}
	return func() bool { return reporter.DNSSECCanaryReport().State == runtime.DNSSECCanaryStateUnhealthy }
}

// dnssecCanaryStatus builds the /status canary detail; nil when the canary
// does not run so non-kresd deployments see no new field.
func dnssecCanaryStatus(cfg config.Config, report runtime.DNSSECCanaryReport) *DNSSECCanaryStatus {
	if report.State == runtime.DNSSECCanaryStateDisabled {
		return nil
	}
	mode := cfg.DNSSECCanaryReadiness
	if mode == "" {
		mode = config.DNSSECCanaryReadinessReport
	}
	return &DNSSECCanaryStatus{
		DNSSECCanaryReport: report,
		Readiness:          mode,
		BlocksReadiness:    mode == config.DNSSECCanaryReadinessEnforce && report.State == runtime.DNSSECCanaryStateUnhealthy,
	}
}

func eventsContainError(events []contracts.Event) bool {
	for _, event := range events {
		if event.Err != nil {
			return true
		}
	}
	return false
}

type startupDossier struct {
	wgRunner supervisor.CommandRunner
}

// logStartupDossier emits one bounded INFO summary answering the release
// questions in a single place: wg0 presence/health/peers, kresd liveness,
// warp license mode and egress location. Best-effort by design: every
// probe is individually guarded and degrades to "unknown", so diagnostics
// can never fail startup. Key material never leaves config (booleans
// only); the peer endpoint and tunnel addresses are operational facts,
// not secrets.
func (d startupDossier) logStartupDossier(ctx context.Context, logger *slog.Logger, cfg config.Config, environ []string, controller *runtime.Controller, started time.Time) {
	dctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if transport, err := cfg.Transport(); err == nil && transport != config.TransportWARP {
		d.logTransportDossierWithTrace(ctx, dctx, logger, transport, cfg, environ, controller, started, fetchWarpTraceDual)
		return
	}
	egressMode := "bootstrap"
	if controller.EgressStrict() {
		egressMode = "strict"
	}
	attrs := []slog.Attr{
		slog.Group(logKeyBoot, slog.String(logKeyTransport, string(config.TransportWARP)),
			slog.Int64(logKeyDurationMS, time.Since(started).Milliseconds())),
		slog.Group(logKeyEgress, slog.String(logKeyMode, egressMode)),
	}
	attrs = appendServiceDossier(dctx, attrs, cfg, controller)
	if dnsAttr, ok := buildDNSDossierAttr("/etc/resolv.conf", true); ok {
		attrs = append(attrs, dnsAttr)
	}
	if cfg.WGBootstrapConf != "" {
		if wgAttr, ok := d.buildWireGuardDossierAttr(dctx, environ, 0, true, true); ok {
			attrs = append(attrs, wgAttr)
		}
	}
	attrs = append(attrs, buildWarpDossierAttr(dctx, cfg))
	logging.Emit(ctx, logger, slog.LevelInfo, logging.Record{
		Component: logging.ComponentGateway,
		Action:    logging.EventGatewayStartupDossier,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Startup diagnostics collected",
		Attrs:     attrs,
	})
}

func disabledComponentAttr(name string) slog.Attr {
	return slog.Group(name, slog.Bool(logKeyEnabled, false), slog.String(logKeyProbeStatus, "disabled"))
}

func appendDisabledInventory(attrs []slog.Attr, cfg config.Config) []slog.Attr {
	if !cfg.LogIncludeDisabled {
		return attrs
	}
	manifest, err := loadManifest(manifestPath)
	active := activeComponents(cfg)
	var disabled []string
	for _, name := range componentNames {
		if err == nil && !manifest.Components[name] {
			continue
		}
		if !active[name] {
			disabled = append(disabled, name)
		}
	}
	if len(disabled) > 0 {
		attrs = append(attrs, slog.String(logKeyDisabled, strings.Join(disabled, ",")))
	}
	for _, resolver := range []string{compKresd, compDnsproxy} {
		if (err != nil || manifest.Components[resolver]) && !active[resolver] {
			attrs = append(attrs, disabledComponentAttr(resolver))
		}
	}
	return attrs
}

func appendServiceDossier(ctx context.Context, attrs []slog.Attr, cfg config.Config, controller *runtime.Controller) []slog.Attr {
	attrs = appendDisabledInventory(attrs, cfg)
	switch {
	case cfg.KresdEnabled:
		attrs = append(attrs, buildKresdDossierAttr(ctx, controller, cfg.WarpEnabled))
	case cfg.DnsproxyEnabled:
		attrs = append(attrs, buildDnsproxyDossierAttr(ctx, controller))
	default:
		if stub, ok := buildStubDossierAttr(cfg); ok {
			attrs = append(attrs, stub)
		}
	}
	if cfg.GostEnabled {
		attrs = append(attrs, slog.Group(logKeyGost, slog.Bool(logKeyEnabled, true)))
	}
	if cfg.Hev.Enabled {
		attrs = append(attrs, slog.Group(logKeyHev, slog.Bool(logKeyEnabled, true)))
	}
	return attrs
}

func logTransportDossier(ctx, dctx context.Context, logger *slog.Logger, transport config.Transport, kresdEnabled, dnsproxyEnabled bool, environ []string, controller *runtime.Controller, started time.Time) {
	cfg := config.Config{
		KresdEnabled:    kresdEnabled,
		DnsproxyEnabled: dnsproxyEnabled,
	}
	startupDossier{}.logTransportDossierWithTrace(ctx, dctx, logger, transport, cfg, environ, controller, started, fetchWarpTraceDual)
}

func (d startupDossier) logTransportDossierWithTrace(ctx, dctx context.Context, logger *slog.Logger, transport config.Transport, cfg config.Config, environ []string, controller *runtime.Controller, started time.Time, trace func(context.Context, bool, bool) (string, string, string)) {
	bootAttr := slog.Group(logKeyBoot, slog.String(logKeyTransport, string(transport)),
		slog.Int64(logKeyDurationMS, time.Since(started).Milliseconds()))
	if transport == config.TransportNone {
		logging.Emit(ctx, logger, slog.LevelInfo, logging.Record{
			Component: logging.ComponentGateway,
			Action:    logging.EventGatewayStartupDossier,
			Outcome:   logging.OutcomeSuccess,
			Message:   "Startup diagnostics collected",
			Attrs: appendDisabledInventory([]slog.Attr{
				bootAttr,
				slog.Group(logKeyEgress, slog.String(logKeyMode, "deny-all"), slog.String(logKeyPhase, "safe-disabled")),
			}, cfg),
		})
		return
	}
	disableIPv6 := cfg.WarpIPv6Disable || !cfg.WireguardTunnel.EffectiveIPv6()
	disableIPv4 := cfg.WarpIPv4Disable
	egressAttrs := appendTraceAttrs([]slog.Attr{slog.String(logKeyMode, "wgonly")}, dctx, disableIPv4, disableIPv6, trace)
	attrs := []slog.Attr{
		bootAttr,
		{Key: logKeyEgress, Value: slog.GroupValue(egressAttrs...)},
	}
	attrs = appendServiceDossier(dctx, attrs, cfg, controller)
	if dnsAttr, ok := buildDNSDossierAttr("/etc/resolv.conf", false); ok {
		attrs = append(attrs, dnsAttr)
	}
	if wgAttr, ok := d.buildWireGuardDossierAttr(dctx, environ, wireguard.WGModeTransport, false, false); ok {
		attrs = append(attrs, wgAttr)
	}
	logging.Emit(ctx, logger, slog.LevelInfo, logging.Record{
		Component: logging.ComponentGateway,
		Action:    logging.EventGatewayStartupDossier,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Startup diagnostics collected",
		Attrs:     attrs,
	})
}

func buildKresdDossierAttr(dctx context.Context, controller *runtime.Controller, includeMLDSA bool) slog.Attr {
	var capability func(context.Context) string
	if includeMLDSA {
		capability = dns.MLDSAACapability
	}
	return buildKresdDossierAttrWith(dctx, controller.KresdAlive,
		func(ctx context.Context) (string, error) { return controller.KresdProbe(ctx) },
		capability,
		func(ctx context.Context) string { return execVersion(ctx, "kresd", supervisor.ProcessRunner{}) },
		kresdForwardDossierInfo,
	)
}

func buildKresdDossierAttrWith(dctx context.Context, alive func() bool, probe func(context.Context) (string, error), capability func(context.Context) string, version func(context.Context) string, forwardInfo func() (string, []string)) slog.Attr {
	kresdAttrs := []slog.Attr{
		slog.Bool(logKeyEnabled, true),
		slog.Bool(logKeyAlive, alive()),
	}
	if value, err := probe(dctx); err != nil {
		kresdAttrs = append(kresdAttrs, slog.String(logKeyProbeStatus, "unhealthy"), slog.String(logKeyProbeDetail, logging.Redact(err.Error())))
	} else {
		kresdAttrs = append(kresdAttrs, slog.String(logKeyProbeStatus, "healthy"), slog.String(logKeyProbeDetail, value))
	}
	if capability != nil {
		if capVal := capability(dctx); capVal != "" && capVal != dossierUnknown {
			kresdAttrs = append(kresdAttrs, slog.String(logKeyMLDSACapable, capVal))
		}
	}
	if ver := version(dctx); ver != "" && ver != dossierUnknown {
		kresdAttrs = append(kresdAttrs, slog.String(logKeyVersion, ver))
	}
	if forwardInfo != nil {
		mode, upstreams := forwardInfo()
		kresdAttrs = appendDNSUpstreamAttrs(kresdAttrs, mode, upstreams)
	}
	return slog.Attr{Key: logKeyKresd, Value: slog.GroupValue(kresdAttrs...)}
}

func buildDnsproxyDossierAttr(dctx context.Context, controller *runtime.Controller) slog.Attr {
	return buildDnsproxyDossierAttrWith(dctx, controller.KresdAlive,
		func(ctx context.Context) (string, error) { return controller.KresdProbe(ctx) },
		func(ctx context.Context) string { return execVersion(ctx, "dnsproxy", supervisor.ProcessRunner{}) },
		dnsproxyUpstreamDossierInfo,
	)
}

func buildDnsproxyDossierAttrWith(dctx context.Context, alive func() bool, probe func(context.Context) (string, error), version func(context.Context) string, upstreamInfo func() (string, []string)) slog.Attr {
	attrs := []slog.Attr{
		slog.Bool(logKeyEnabled, true),
		slog.Bool(logKeyAlive, alive()),
	}
	if value, err := probe(dctx); err != nil {
		attrs = append(attrs, slog.String(logKeyProbeStatus, "unhealthy"), slog.String(logKeyProbeDetail, logging.Redact(err.Error())))
	} else {
		attrs = append(attrs, slog.String(logKeyProbeStatus, "healthy"), slog.String(logKeyProbeDetail, value))
	}
	if ver := version(dctx); ver != "" && ver != dossierUnknown {
		attrs = append(attrs, slog.String(logKeyVersion, ver))
	}
	if upstreamInfo != nil {
		mode, upstreams := upstreamInfo()
		attrs = appendDNSUpstreamAttrs(attrs, mode, upstreams)
	}
	return slog.Attr{Key: logKeyDNSProxy, Value: slog.GroupValue(attrs...)}
}

func kresdForwardDossierInfo() (string, []string) {
	return kresdForwardDossierInfoWith(dns.ResolveKresdConfigPath(""))
}

func kresdForwardDossierInfoWith(configPath string) (string, []string) {
	servers, err := dns.ParseKresdForwardServers(configPath)
	if err != nil {
		return "", nil
	}
	if len(servers) == 0 {
		return "recursive", nil
	}
	return "forward", servers
}

func dnsproxyUpstreamDossierInfo() (string, []string) {
	return dnsproxyUpstreamDossierInfoWith(dns.ResolveDnsproxyConfigPath(""))
}

func dnsproxyUpstreamDossierInfoWith(configPath string) (string, []string) {
	upstreams, err := dns.ParseDnsproxyUpstreams(configPath)
	if err != nil || len(upstreams) == 0 {
		return "", nil
	}
	return "forward", upstreams
}

func appendDNSUpstreamAttrs(attrs []slog.Attr, mode string, upstreams []string) []slog.Attr {
	if mode != "" {
		attrs = append(attrs, slog.String(logKeyMode, mode))
	}
	if len(upstreams) > 0 {
		attrs = append(attrs,
			slog.String(logKeyUpstreams, strings.Join(upstreams, ",")),
			slog.String(logKeyProviders, strings.Join(dns.ClassifyDNSProviders(upstreams), ",")),
		)
	}
	return attrs
}

func resolvedStubUpstreams(cfg config.Config) (string, []dns.StubUpstream) {
	if len(cfg.DNSUpstreams) > 0 {
		upstreams := make([]dns.StubUpstream, 0, len(cfg.DNSUpstreams))
		for _, u := range cfg.DNSUpstreams {
			upstreams = append(upstreams, dns.StubUpstream{Host: u.Host, Port: u.Port})
		}
		return "config", upstreams
	}
	if !cfg.KresdEnabled && !cfg.DnsproxyEnabled && cfg.WireguardEnabled {
		if wgUpstreams := wireguardStubUpstreams(cfg); len(wgUpstreams) > 0 {
			return compWireguard, wgUpstreams
		}
	}
	return "default", nil
}

func wireguardStubUpstreams(cfg config.Config) []dns.StubUpstream {
	var wgUpstreams []dns.StubUpstream
	if cfg.WireguardTunnel.HasInline() {
		for _, raw := range cfg.WireguardTunnel.DNS {
			if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
				wgUpstreams = append(wgUpstreams, dns.StubUpstream{Host: addr.Unmap().String(), Port: 53})
			}
		}
		return wgUpstreams
	}
	if cfg.WireguardConfig == "" {
		return nil
	}
	addrs, err := wireguard.ExtractTransportDNS(cfg.WireguardConfig, nil)
	if err != nil {
		return nil
	}
	for _, addr := range addrs {
		wgUpstreams = append(wgUpstreams, dns.StubUpstream{Host: addr.String(), Port: 53})
	}
	return wgUpstreams
}

func buildStubDossierAttr(cfg config.Config) (slog.Attr, bool) {
	if cfg.KresdEnabled || cfg.DnsproxyEnabled {
		return slog.Attr{}, false
	}
	source, resolved := resolvedStubUpstreams(cfg)
	upstreams := make([]string, 0, len(resolved))
	for _, u := range resolved {
		upstreams = append(upstreams, net.JoinHostPort(u.Host, strconv.Itoa(u.Port)))
	}
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "1.0.0.1:53"}
	}
	attrs := append([]slog.Attr{slog.String(logKeySource, source)}, appendDNSUpstreamAttrs(nil, "forward", upstreams)...)
	return slog.Attr{Key: logKeyStub, Value: slog.GroupValue(attrs...)}, true
}

func buildDNSDossierAttr(resolvPath string, includeMTime bool) (slog.Attr, bool) {
	var dnsAttrs []slog.Attr
	if nameservers, err := readResolvNameservers(resolvPath); err == nil && len(nameservers) > 0 {
		dnsAttrs = append(dnsAttrs, slog.String(logKeyNameservers, strings.Join(nameservers, ",")))
	}
	if includeMTime {
		if stat, err := os.Stat(resolvPath); err == nil {
			dnsAttrs = append(dnsAttrs, slog.Int64(logKeyResolvMtime, stat.ModTime().Unix()))
		}
	}
	if len(dnsAttrs) == 0 {
		return slog.Attr{}, false
	}
	return slog.Attr{Key: logKeyDNS, Value: slog.GroupValue(dnsAttrs...)}, true
}

func (d startupDossier) buildWireGuardDossierAttr(dctx context.Context, environ []string, mode wireguard.WGMode, includePhase, bootstrapConfigured bool) (slog.Attr, bool) {
	bringer := wireguard.WGIfaceBringer{Env: environ, Mode: mode, Runner: d.wgRunner}
	return buildWireGuardDossierAttrWith(dctx, includePhase, bootstrapConfigured, bringer.Status)
}

func buildWireGuardDossierAttrWith(dctx context.Context, includePhase, bootstrapConfigured bool, statusFn func(context.Context) (wireguard.WGStatus, error)) (slog.Attr, bool) {
	status, err := statusFn(dctx)
	if err != nil {
		return slog.Attr{}, false
	}
	return wireGuardDossierAttr(status, includePhase, bootstrapConfigured, time.Now()), true
}

func wireGuardDossierAttr(status wireguard.WGStatus, includePhase, bootstrapConfigured bool, now time.Time) slog.Attr {
	if !status.Present {
		wgAttrs := []slog.Attr{slog.String(logKeyState, "down")}
		if includePhase {
			phase := "not_configured"
			if bootstrapConfigured {
				phase = "retired"
			}
			wgAttrs = append(wgAttrs, slog.String(logKeyPhase, phase))
		}
		return slog.Attr{Key: logKeyWireGuard, Value: slog.GroupValue(wgAttrs...)}
	}
	wgAttrs := []slog.Attr{slog.String(logKeyState, "up")}
	if includePhase {
		wgAttrs = append(wgAttrs, slog.String(logKeyPhase, "pre-retire"))
	}
	if len(status.Addresses) > 0 {
		wgAttrs = append(wgAttrs, slog.String(logKeyAddresses, strings.Join(status.Addresses, ",")))
	}
	if status.PeerEndpoint != "" {
		wgAttrs = append(wgAttrs, slog.String(logKeyPeerEndpoint, status.PeerEndpoint))
	}
	wgAttrs = append(wgAttrs, slog.String(logKeyHandshakeAgo, wireguard.FormatHandshakeAgo(status.LatestHandshakeEpoch, now)))
	wgAttrs = append(wgAttrs,
		slog.Int64(logKeyRXBytes, status.TransferRxBytes),
		slog.Int64(logKeyTXBytes, status.TransferTxBytes),
	)
	return slog.Attr{Key: logKeyWireGuard, Value: slog.GroupValue(wgAttrs...)}
}

const dossierUnknown = "unknown"

func buildWarpDossierAttr(dctx context.Context, cfg config.Config) slog.Attr {
	return buildWarpDossierAttrWith(dctx, cfg,
		func(ctx context.Context) string { return execVersion(ctx, "warp-cli", supervisor.ProcessRunner{}) },
		fetchWarpTraceDual,
	)
}

func buildWarpDossierAttrWith(dctx context.Context, cfg config.Config, version func(context.Context) string, trace func(context.Context, bool, bool) (string, string, string)) slog.Attr {
	warpAttrs := []slog.Attr{slog.Bool(logKeyLicensed, !cfg.LicenseKey.Empty())}
	if ver := version(dctx); ver != "" && ver != dossierUnknown {
		warpAttrs = append(warpAttrs, slog.String(logKeyVersion, ver))
	}
	warpAttrs = appendTraceAttrs(warpAttrs, dctx, cfg.WarpIPv4Disable, cfg.WarpIPv6Disable, trace)
	return slog.Attr{Key: compWarp, Value: slog.GroupValue(warpAttrs...)}
}

func appendTraceAttrs(attrs []slog.Attr, dctx context.Context, disableIPv4, disableIPv6 bool, trace func(context.Context, bool, bool) (string, string, string)) []slog.Attr {
	if trace == nil {
		return attrs
	}
	colo, ipv4, ipv6 := trace(dctx, disableIPv4, disableIPv6)
	if colo != "" {
		attrs = append(attrs, slog.String(logKeyEgressColo, colo))
	}
	if ipv4 != "" {
		attrs = append(attrs, slog.String(logKeyEgressIPv4, ipv4))
	}
	if ipv6 != "" {
		attrs = append(attrs, slog.String(logKeyEgressIPv6, ipv6))
	}
	return attrs
}

// execVersion runs a version command with a bounded timeout for the
// dossier (best-effort: anything unexpected yields "unknown"). The
// allowlist dispatch keeps every spawned command literal, and commands
// run through the managed runner (registered children — never the racy
// direct exec that intermittently lost `ip route` to our own reaper).
func execVersion(ctx context.Context, tool string, runner supervisor.CommandRunner) string {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var spec supervisor.CommandSpec
	switch tool {
	case "warp-cli":
		spec = supervisor.CommandSpec{Path: "/usr/bin/warp-cli", Args: []string{"--version"}, Component: "version-probe"}
	case "kresd":
		spec = supervisor.CommandSpec{Path: "/usr/sbin/kresd", Args: []string{"--version"}, Component: "version-probe"}
	case "dnsproxy":
		spec = supervisor.CommandSpec{Path: dns.DefaultDnsproxyPath, Args: []string{"--version"}, Component: "version-probe"}
	default:
		return dossierUnknown
	}
	result, err := runner.RunCommand(runCtx, spec, 10*time.Second)
	if err != nil || result.Exit.Code != 0 {
		return dossierUnknown
	}
	return versionLine(result.Exit.Stdout)
}

func versionLine(stdout string) string {
	line, _, _ := strings.Cut(stdout, "\n")
	line = strings.TrimSpace(line)
	if len(line) > 80 {
		line = line[:80]
	}
	if line == "" {
		return dossierUnknown
	}
	return line
}

// readResolvNameservers returns the system resolver addrs for the dossier
// (best-effort: unreadable yields an error and the dossier says unknown).
func readResolvNameservers(path string) ([]string, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("read resolver nameservers: %w", err)
	}
	var found []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 && fields[0] == "nameserver" {
			found = append(found, fields[1])
		}
	}
	return found, nil
}

// fetchWarpTraceDual returns the egress colo, IPv4, and IPv6 addresses from
// the Cloudflare trace endpoint via concurrent tcp4/tcp6 probes. Best-effort:
// missing families remain empty.

func fetchWarpTraceDual(ctx context.Context, disableIPv4, disableIPv6 bool) (colo, ipv4, ipv6 string) {
	return fetchWarpTraceDualWith(ctx, disableIPv4, disableIPv6, traceURL, fetchWarpTraceNetwork)
}

func fetchWarpTraceDualWith(ctx context.Context, disableIPv4, disableIPv6 bool, url string, fetchFn func(context.Context, string, string) (string, string, error)) (colo, ipv4, ipv6 string) {
	type traceRes struct {
		isV6 bool
		colo string
		ip   string
		err  error
	}
	ch := make(chan traceRes, 2)
	run := func(network string, isV6 bool) {
		c, ip, err := fetchFn(ctx, network, url)
		ch <- traceRes{isV6: isV6, colo: c, ip: ip, err: err}
	}
	expected := 0
	if !disableIPv4 {
		expected++
		go run("tcp4", false)
	}
	if !disableIPv6 {
		expected++
		go run("tcp6", true)
	}
	for range expected {
		res := <-ch
		if res.err != nil {
			continue
		}
		if colo == "" && res.colo != "" {
			colo = res.colo
		}
		if res.isV6 {
			ipv6 = res.ip
		} else {
			ipv4 = res.ip
		}
	}
	return colo, ipv4, ipv6
}

func fetchWarpTraceNetwork(ctx context.Context, network, url string) (string, string, error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return fetchWarpTraceURL(ctx, http.DefaultClient, url)
	}
	transport := base.Clone()
	defer transport.CloseIdleConnections()
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport.DialContext = func(dctx context.Context, _, addr string) (net.Conn, error) {
		return dialer.DialContext(dctx, network, addr)
	}
	client := &http.Client{Transport: transport}
	return fetchWarpTraceURL(ctx, client, url)
}

func fetchWarpTraceURL(ctx context.Context, client *http.Client, url string) (string, string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", fmt.Errorf("create WARP trace request: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return "", "", fmt.Errorf("fetch WARP trace: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		statusErr := &traceStatusError{statusCode: response.StatusCode}
		if closeErr := response.Body.Close(); closeErr != nil {
			return "", "", errors.Join(statusErr, closeErr)
		}
		return "", "", statusErr
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
	closeErr := response.Body.Close()
	if readErr != nil {
		return "", "", errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return "", "", fmt.Errorf("close WARP trace response: %w", closeErr)
	}
	var colo, ip string
	for _, line := range strings.Split(string(body), "\n") {
		key, value, found := strings.Cut(line, "=")
		switch {
		case !found:
		case key == "colo":
			colo = value
		case key == "ip":
			ip = value
		}
	}
	if colo == "" || ip == "" {
		return "", "", errTraceMissingColoIP
	}
	return colo, ip, nil
}

func logEvents(ctx context.Context, logger *slog.Logger, events []contracts.Event) {
	for _, event := range events {
		logging.Emit(ctx, logger, contracts.EventLevel(event), contracts.EventToLogRecord(event))
	}
}

// parseUnderlayDevice extracts the device of the first IPv4 default route
// (the path to the WG peer before wg0 exists). No interface name is ever
// hardcoded in policy; this is the single resolution point.
// parseDefaultRoute reads an IPv4 default interface from /proc/net/route
// content (no child process: direct exec races our own zombie reaper,
// which intermittently stole `ip route` and surfaced as
// "waitid: no child processes"). Columns: Iface Destination Gateway Flags
// RefCnt Use Metric Mask MTU Window IRTT. Selects the lowest-metric
// RTF_UP default; IPv6 needs /proc/net/ipv6_route (unsupported here).
func parseDefaultRoute(data []byte) (string, error) {
	device, err := netpath.ParsePhysicalUnderlayDevice(data)
	if err != nil {
		return "", fmt.Errorf("parse default route: %w", err)
	}
	return device, nil
}

// resolveUnderlayDevice reads the default route without spawning (see
// ParsePhysicalUnderlayDevice). A missing default fails closed after brief retries
// (transient boot-time route flaps): without an underlay path, neither
// the peer nor anything else is reachable.
func resolveUnderlayDevice(ctx context.Context) (string, error) {
	device, err := netpath.ResolvePhysicalUnderlayDevice(ctx)
	if err != nil {
		return "", fmt.Errorf("resolve underlay device: %w", err)
	}
	return device, nil
}

func assembleController(cfg config.Config, environ []string) (*runtime.Controller, error) {
	return assembleControllerWithLogger(cfg, environ, nil, nil)
}

// assembleControllerWithLogger selects the lifecycle by transport. The
// mode table is resolved first, so both-enabled and legacy-bootstrap
// conflicts can never reach assembly (and so never any side effect).
func assembleControllerWithLogger(cfg config.Config, environ []string, logger *slog.Logger, levelWatch *logging.LevelWatch) (*runtime.Controller, error) {
	transport, err := cfg.Transport()
	if err != nil {
		return nil, fmt.Errorf("select controller transport: %w", err)
	}
	switch transport {
	case config.TransportWireGuard:
		return assembleWireGuardController(cfg, environ, logger, levelWatch)
	case config.TransportNone:
		return assembleNoneController(cfg, environ, logger, levelWatch)
	case config.TransportWARP:
	}
	return assembleWarpController(cfg, environ, logger, levelWatch)
}

// assembleGostSpec parses GOST_ARGS and derives the readiness-probe protocol.
func assembleGostSpec(cfg config.Config) (gost.Spec, string, error) {
	defaultResolver := dns.DefaultKresdAddress
	if !cfg.KresdEnabled && !cfg.DnsproxyEnabled {
		defaultResolver = net.JoinHostPort(dns.DefaultStubIP, strconv.Itoa(dns.DefaultStubPort))
	}
	var (
		spec gost.Spec
		err  error
	)
	switch {
	case cfg.WarpIPv4Disable && cfg.WarpIPv6Disable:
		return gost.Spec{}, "", fmt.Errorf("%w: %w", errParseGOSTArgs, errIPFamilyConflict)
	case cfg.WarpIPv4Disable:
		spec, err = gost.ParseSpecIPv6OnlyWithResolver(cfg.GostArgs, defaultResolver)
	case cfg.WarpIPv6Disable:
		spec, err = gost.ParseSpecWithOptions(cfg.GostArgs, true, defaultResolver)
	default:
		spec, err = gost.ParseSpecWithOptions(cfg.GostArgs, false, defaultResolver)
	}
	if err != nil {
		return gost.Spec{}, "", fmt.Errorf("%w: %w", errParseGOSTArgs, err)
	}
	// Fail assembly here, before any child starts: a listener whose protocol
	// the readiness probe cannot speak must never run under a wrong-protocol
	// probe. The probe and the GOST child share this parsed spec, so they
	// can never disagree.
	probeProtocol, err := proxy.ProxyProbeProtocol(spec.Listener.Protocol)
	if err != nil {
		return gost.Spec{}, "", fmt.Errorf("select GOST probe protocol: %w", err)
	}
	return spec, probeProtocol, nil
}

func assembleGost(cfg config.Config, url string, statusOnly bool, env []string, logger *slog.Logger) (runtime.GostStarter, contracts.Probe, error) {
	if !cfg.GostEnabled {
		return nil, nil, nil
	}
	spec, protocol, err := assembleGostSpec(cfg)
	if err != nil {
		return nil, nil, err
	}
	return gostStarter(spec, env, logger), proxy.ProxyDataPlaneProbe{
		Address: spec.Listener.Address, URL: url, Protocol: protocol,
		StatusOnly: statusOnly, DisableIPv6: cfg.WarpIPv6Disable, DisableIPv4: cfg.WarpIPv4Disable,
	}, nil
}

func gostStarter(spec gost.Spec, env []string, logger *slog.Logger) runtime.GostStarter {
	return runtime.GostStarterFunc(func(ctx context.Context) (runtime.GostBoundary, error) {
		return proxy.LaunchGost(ctx, proxy.GostConfig{
			Path: productionGostPath, Args: spec, Env: env, Logger: logger,
			Timeout: proxy.ProductionGostListenerTimeout,
			Retries: proxy.ProductionGostListenerRetries,
			Poll:    proxy.ProductionGostListenerPoll,
		})
	})
}

func blockedDomainsForConfig(cfg config.Config) []string {
	if cfg.WarpL4StatsBlock {
		return []string{dns.WarpL4StatsDomain}
	}
	return nil
}

func kresdStarter(cfg config.Config, env []string, logger *slog.Logger) dns.KresdStarter {
	return dns.KresdStarterFunc(func(ctx context.Context) (dns.KresdBoundary, error) {
		return dns.StartKresd(ctx, dns.KresdConfig{
			Executable: dns.DefaultKresdPath, ConfigPath: dns.ResolveKresdConfigPath(""),
			Env: env, Logger: logger, Timeout: 90 * time.Second, Poll: 100 * time.Millisecond,
			WorkerLogFile:     cfg.KnotWorkerLogFile,
			SupervisorLogFile: cfg.KnotSupervisorLogFile,
			ListenInterfaces:  cfg.KnotListenInterfaces,
			LocalDNS:          cfg.LocalDNS,
			LocalDomains:      cfg.LocalDomains,
			LocalCIDRs:        cfg.LocalCIDRs,
			BlockedDomains:    blockedDomainsForConfig(cfg),
		})
	})
}

func dnsproxyStarter(cfg config.Config, env []string, logger *slog.Logger) dns.KresdStarter {
	return dns.KresdStarterFunc(func(ctx context.Context) (dns.KresdBoundary, error) {
		return dns.StartDnsproxy(ctx, dns.DnsproxyConfig{
			Executable:       dns.DefaultDnsproxyPath,
			ConfigPath:       dns.ResolveDnsproxyConfigPath(""),
			Env:              env,
			Logger:           logger,
			Timeout:          30 * time.Second,
			Poll:             100 * time.Millisecond,
			ListenInterfaces: cfg.DnsproxyListenInterfaces,
			LocalDNS:         cfg.LocalDNS,
			LocalDomains:     cfg.LocalDomains,
			LocalCIDRs:       cfg.LocalCIDRs,
		})
	})
}

func transportPolicyApplier(path string, env []string, logger *slog.Logger) runtime.EgressApplier {
	return runtime.EgressApplierFunc(func(ctx context.Context) error {
		return netpath.ApplyEgressPolicy(ctx, netpath.EgressPolicyConfig{PolicyPath: path, Env: env, Sudo: true, Logger: logger})
	})
}

func routeApplier(cfg config.Config, env []string, logger *slog.Logger) netpath.RouteApplier {
	if cfg.DefaultGateway == "" && len(cfg.ExtraRoutes) == 0 {
		return nil
	}
	routes := append([]config.ExtraRoute(nil), cfg.ExtraRoutes...)
	return netpath.RouteApplierFunc(func(ctx context.Context) error {
		return netpath.ApplyRoutes(ctx, netpath.RouteConfig{
			DefaultGateway: cfg.DefaultGateway,
			ExtraRoutes:    routes,
			Env:            env,
			Sudo:           true,
			Logger:         logger,
		})
	})
}

// transportPolicyVerifier lists the live table and checks it against the
// active mode's verifier (wgonly or deny-all).
func transportPolicyVerifier(verify func(context.Context, netpath.EgressPolicyConfig) error, env []string, logger *slog.Logger) runtime.PolicyVerifier {
	return runtime.PolicyVerifierFunc(func(ctx context.Context) error {
		return verify(ctx, netpath.EgressPolicyConfig{Env: env, Sudo: true, Logger: logger})
	})
}

// assembleWireGuardController wires the WireGuard-only transport: no D-Bus,
// warp-svc, warp-cli or registration objects exist in this mode.
func assembleWireGuardController(cfg config.Config, environ []string, logger *slog.Logger, levelWatch *logging.LevelWatch) (*runtime.Controller, error) {
	env := append([]string(nil), environ...)
	effectiveCfg := cfg
	var wgConfData []byte
	if cfg.WireguardTunnel.HasInline() {
		if cfg.WarpIPv4Disable && !cfg.WireguardTunnel.EffectiveIPv6() {
			return nil, errInlineWGIPv4Disable
		}
		wgConfData = cfg.WireguardTunnel.RenderWGQuickConf()
		effectiveCfg.WarpIPv6Disable = cfg.WarpIPv6Disable || !cfg.WireguardTunnel.EffectiveIPv6()
	}
	startGost, proxy, err := assembleGost(effectiveCfg, cfg.WireguardProbeURL, true, env, logger)
	if err != nil {
		return nil, err
	}
	_, stubUpstreams := resolvedStubUpstreams(cfg)
	stub, err := dns.NewStubResolver(dns.StubConfig{IP: dns.DefaultStubIP, Port: dns.DefaultStubPort, Upstreams: stubUpstreams, BlockedDomains: blockedDomainsForConfig(cfg), Env: env, Sudo: true, Logger: logger})
	if err != nil {
		return nil, fmt.Errorf("create stub resolver: %w", err)
	}
	var kresd dns.KresdStarter
	var canaryAddr string
	var dnsOwnerName string
	switch {
	case cfg.KresdEnabled:
		kresd = kresdStarter(cfg, env, logger)
		canaryAddr = dns.DefaultKresdAddress
		dnsOwnerName = "kresd"
	case cfg.DnsproxyEnabled:
		kresd = dnsproxyStarter(cfg, env, logger)
		dnsOwnerName = "dnsproxy"
	default:
		dnsOwnerName = "stub"
	}
	wg := wireguard.WGIfaceBringer{ConfPath: cfg.WireguardConfig, ConfData: wgConfData, Env: env, Logger: logger, Mode: wireguard.WGModeTransport, StubOwnsDNS: !cfg.KresdEnabled && !cfg.DnsproxyEnabled, DNSOwnerName: dnsOwnerName}
	return newController(runtime.ControllerConfig{
		Transport:      config.TransportWireGuard,
		LogSteadyState: !cfg.LogStateChangesOnly,
		WireGuard:      wg,
		WireGuardTransport: netpath.WireGuardTransportConfig{
			HandshakeTimeout:      cfg.WGHandshakeTimeout,
			HandshakeMaxAge:       cfg.WGHandshakeMaxAge,
			ProbeFailureThreshold: cfg.WGProbeFailureThreshold,
			Backoff: recovery.BackoffPolicy{
				Initial: time.Second,
				Maximum: cfg.WGBackoffMax,
			},
		},
		Routes:          routeApplier(cfg, env, logger),
		TransportPolicy: transportPolicyApplier(netpath.EgressPolicyPathWGOnly, env, logger),
		PolicyVerifier:  transportPolicyVerifier(netpath.VerifyWGOnlyPolicy, env, logger),
		TransportState:  netpath.FileTransportStateWriter{Path: netpath.DefaultTransportStatePath},
		Gost:            startGost,
		Kresd:           kresd,
		DnsproxyEnabled: cfg.DnsproxyEnabled,
		Stub:            stub,
		// Success is HTTP 2xx from the operator probe URL: the egress
		// policy leaves no path except wg0, so a response proves the tunnel.
		DataPlane:                netpath.HTTPTraceProbe{URL: cfg.WireguardProbeURL, StatusOnly: true, DisableIPv6: effectiveCfg.WarpIPv6Disable, DisableIPv4: effectiveCfg.WarpIPv4Disable},
		ProxyDataPlane:           proxy,
		KresdBackoff:             recovery.BackoffPolicy{Initial: 500 * time.Millisecond, Maximum: 30 * time.Second, Attempts: 5},
		KresdStableWindow:        30 * time.Second,
		GostProxyAttemptTimeout:  5 * time.Second,
		GostProxyRetryPoll:       500 * time.Millisecond,
		ResolvDebounce:           cfg.ResolvDebounce,
		ResolvMaxWait:            cfg.ResolvMaxWait,
		ResolvFlapMax:            cfg.ResolvFlapMax,
		ResolvFlapWindow:         cfg.ResolvFlapWindow,
		ResolvFlapCooldown:       cfg.ResolvFlapCooldown,
		ResolvAcceptedAddrs:      cfg.ResolvAcceptedAddrs,
		DNSSECCanaryAddress:      canaryAddr,
		DisableMLDSAProof:        cfg.DisableMLDSAProof,
		MLDSAProofName:           cfg.MLDSAProofName,
		DNSSECCanaryPositiveName: cfg.DNSSECCanaryPositiveName,
		DNSSECCanaryNegativeName: cfg.DNSSECCanaryNegativeName,
		LocalCIDRCount:           len(cfg.LocalCIDRs),
		LocalDNSCount:            len(cfg.LocalDNS),
		LocalProbeName:           cfg.LocalProbeName,
		LocalNTPAddr:             netpath.DefaultLocalNTPAddr,
		Logger:                   logger,
		LogLevelWatch:            levelWatch,
	})
}

// assembleNoneController wires the safe-disabled transport: only the
// deny-all policy and its verifier; nothing that could start a process.
func assembleNoneController(_ config.Config, environ []string, logger *slog.Logger, levelWatch *logging.LevelWatch) (*runtime.Controller, error) {
	env := append([]string(nil), environ...)
	return newController(runtime.ControllerConfig{
		Transport:       config.TransportNone,
		TransportPolicy: transportPolicyApplier(netpath.EgressPolicyPathNone, env, logger),
		PolicyVerifier:  transportPolicyVerifier(netpath.VerifyDenyAllPolicy, env, logger),
		TransportState:  netpath.FileTransportStateWriter{Path: netpath.DefaultTransportStatePath},
		Logger:          logger,
		LogLevelWatch:   levelWatch,
	})
}

// assembleWarpController is the original WARP assembly.
func assembleWarpController(cfg config.Config, environ []string, logger *slog.Logger, levelWatch *logging.LevelWatch) (*runtime.Controller, error) {
	controllerConfig, err := buildWarpControllerConfig(cfg, environ, logger, levelWatch, supervisor.ProcessRunner{})
	if err != nil {
		return nil, err
	}
	return newController(controllerConfig)
}

func newController(cfg runtime.ControllerConfig) (*runtime.Controller, error) {
	controller, err := runtime.NewController(cfg)
	if err != nil {
		return nil, fmt.Errorf("create controller: %w", err)
	}
	return controller, nil
}

func buildWarpControllerConfig(cfg config.Config, environ []string, logger *slog.Logger, levelWatch *logging.LevelWatch, cliRunner supervisor.CommandRunner) (runtime.ControllerConfig, error) {
	env := append([]string(nil), environ...)
	startGost, proxy, err := assembleGost(cfg, traceURL, false, env, logger)
	if err != nil {
		return runtime.ControllerConfig{}, err
	}
	cli, err := runtimewarp.NewWarpCLI(cliRunner, runtimewarp.WarpCLIConfig{Path: "/usr/bin/warp-cli", Env: env, Logger: logger, DaemonSocket: runtime.DefaultWARPRunSocket})
	if err != nil {
		return runtime.ControllerConfig{}, fmt.Errorf("%w: %w", errCreateWarpCLI, err)
	}
	_, stubUpstreams := resolvedStubUpstreams(cfg)
	stub, err := dns.NewStubResolver(dns.StubConfig{IP: dns.DefaultStubIP, Port: dns.DefaultStubPort, Upstreams: stubUpstreams, BlockedDomains: blockedDomainsForConfig(cfg), Env: env, Sudo: true, Logger: logger})
	if err != nil {
		return runtime.ControllerConfig{}, fmt.Errorf("%w: %w", errCreateStubResolver, err)
	}

	egressPath := defaultEgressPolicyPath
	var wgBringer wireguard.WireGuardBringer
	var bootstrapWGPolicy runtime.EgressApplier
	if cfg.WGBootstrapConf != "" {
		var err error
		egressPath, wgBringer, bootstrapWGPolicy, err = assembleWGBootstrap(cfg, env, logger)
		if err != nil {
			return runtime.ControllerConfig{}, err
		}
	}
	var kresd dns.KresdStarter
	var canaryAddr string
	verifyStrictPolicy := netpath.VerifyStrictPolicyContentNoKresd
	switch {
	case cfg.KresdEnabled:
		kresd = kresdStarter(cfg, env, logger)
		canaryAddr = dns.DefaultKresdAddress
		verifyStrictPolicy = netpath.VerifyStrictPolicyContent
	case cfg.DnsproxyEnabled:
		kresd = dnsproxyStarter(cfg, env, logger)
	}
	recoveryProfile := warpRecoverySettings(cfg.WarpAggressiveRecovery)
	return runtime.ControllerConfig{
		LogSteadyState: !cfg.LogStateChangesOnly,
		DBus: runtime.DBusStarterFunc(func(ctx context.Context) (runtime.DBusBoundary, error) {
			return runtime.StartDBus(ctx, runtime.DBusConfig{Path: "/usr/bin/dbus-daemon", Env: env, Sudo: true, Logger: logger})
		}),
		WarpService: runtime.WarpServiceStarterFunc(func(ctx context.Context) (runtime.WarpServiceBoundary, error) {
			return runtime.StartWarpService(ctx, runtime.WarpServiceConfig{Path: "/usr/bin/warp-svc", Env: env, Sudo: true, Logger: logger, WarpStatsLogDisable: cfg.WarpStatsLogDisable})
		}),
		Gost: startGost,
		EgressPolicy: runtime.EgressApplierFunc(func(ctx context.Context) error {
			return netpath.ApplyEgressPolicy(ctx, netpath.EgressPolicyConfig{
				PolicyPath:         egressPath,
				LocalCIDRs:         cfg.LocalCIDRs,
				LocalDNS:           cfg.LocalDNS,
				AllowTunnelStubDNS: !cfg.KresdEnabled,
				Env:                env,
				Sudo:               true,
				Logger:             logger,
			})
		}),
		PolicyVerifier: runtime.PolicyVerifierFunc(func(ctx context.Context) error {
			ruleset, err := netpath.ListEgressPolicyTable(ctx, netpath.EgressPolicyConfig{Env: env, Sudo: true, Logger: logger})
			if err != nil {
				return fmt.Errorf("read egress policy table: %w", err)
			}
			return verifyStrictPolicy(ruleset)
		}),
		BootstrapPolicy: runtime.EgressApplierFunc(func(ctx context.Context) error {
			return netpath.ApplyEgressPolicy(ctx, netpath.EgressPolicyConfig{PolicyPath: "/etc/wdns/bootstrap.nft", Env: env, Sudo: true, Logger: logger})
		}),
		BootstrapWGPolicy: bootstrapWGPolicy,
		Routes:            routeApplier(cfg, env, logger),
		Stub:              stub,
		Kresd:             kresd,
		DnsproxyEnabled:   cfg.DnsproxyEnabled,
		ObserveRegistration: func(ctx context.Context) (runtime.RegistrationObservation, error) {
			return runtime.ObserveRegistrationPrivilegedContext(ctx, warpStateDir, !cfg.LicenseKey.Empty(), cfg.RegisterWhenMDMExists, env)
		},
		CLI: cli,
		DirectEgress: netpath.NftDirectEgressInspector{
			Config: netpath.EgressPolicyConfig{Env: env, Sudo: true, Logger: logger},
		},
		WAN: netpath.UnderlayWANProbe{
			Targets:         cfg.WANProbe.Targets,
			SuccessQuorum:   cfg.WANProbe.SuccessQuorum,
			Timeout:         cfg.WANProbe.Timeout,
			RoundTimeout:    cfg.WANProbe.RoundTimeout,
			DisableIPv6:     cfg.WarpIPv6Disable,
			DisableIPv4:     cfg.WarpIPv4Disable,
			ResolveUnderlay: netpath.ResolvePhysicalUnderlayDevice,
		},
		UnderlayInterval: cfg.WANProbe.Interval,
		UnderlayHysteresis: netpath.UnderlayTrackerConfig{
			FailureThreshold:  cfg.WANProbe.FailureThreshold,
			RecoveryThreshold: cfg.WANProbe.RecoveryThreshold,
		},
		DataPlane: netpath.WarpTunnelProbe{
			DataPlane:       netpath.HTTPTraceProbe{URL: traceURL, DisableIPv6: cfg.WarpIPv6Disable, DisableIPv4: cfg.WarpIPv4Disable},
			DegradedLatency: netpath.DefaultWarpDegradedLatency,
		},
		ProxyDataPlane:            proxy,
		LicenseKey:                cfg.LicenseKey.Reveal(),
		WarpMode:                  cfg.WarpMode,
		WarpModeExplicit:          cfg.WarpModeExplicit,
		WarpTunnelProtocol:        cfg.WarpTunnelProtocol,
		DebugEnableQLog:           cfg.DebugEnableQLog,
		WANRecovery:               recoveryProfile.wan,
		MutationBackoff:           recoveryProfile.backoff,
		MutationAttempts:          recoveryProfile.attempts,
		MutationLockoutCap:        recoveryProfile.lockoutCap,
		GostProxyFailureThreshold: recoveryProfile.gostFailureLimit,
		KresdBackoff:              recovery.BackoffPolicy{Initial: 500 * time.Millisecond, Maximum: 30 * time.Second, Attempts: 5},
		KresdStableWindow:         30 * time.Second,
		GostProxyAttemptTimeout:   5 * time.Second,
		GostProxyRetryPoll:        500 * time.Millisecond,
		ResolvDebounce:            cfg.ResolvDebounce,
		ResolvMaxWait:             cfg.ResolvMaxWait,
		ResolvFlapMax:             cfg.ResolvFlapMax,
		ResolvFlapWindow:          cfg.ResolvFlapWindow,
		ResolvFlapCooldown:        cfg.ResolvFlapCooldown,
		ResolvAcceptedAddrs:       cfg.ResolvAcceptedAddrs,
		DNSSECCanaryAddress:       canaryAddr,
		DisableMLDSAProof:         cfg.DisableMLDSAProof,
		MLDSAProofName:            cfg.MLDSAProofName,
		DNSSECCanaryPositiveName:  cfg.DNSSECCanaryPositiveName,
		DNSSECCanaryNegativeName:  cfg.DNSSECCanaryNegativeName,
		LocalCIDRCount:            len(cfg.LocalCIDRs),
		LocalDNSCount:             len(cfg.LocalDNS),
		LocalProbeName:            cfg.LocalProbeName,
		LocalNTPAddr:              netpath.DefaultLocalNTPAddr,
		Logger:                    logger,
		LogLevelWatch:             levelWatch,
		WireGuard:                 wgBringer,
		WGSyncInterval:            cfg.WGSyncInterval,
		TransportState:            netpath.FileTransportStateWriter{Path: netpath.DefaultTransportStatePath},
	}, nil
}

type warpRecoveryProfile struct {
	wan              netpath.WANRecoveryConfig
	backoff          recovery.BackoffPolicy
	attempts         int
	lockoutCap       time.Duration
	gostFailureLimit int
}

func warpRecoverySettings(aggressive bool) warpRecoveryProfile {
	if aggressive {
		return warpRecoveryProfile{
			wan: netpath.WANRecoveryConfig{
				PassiveGrace:   time.Second,
				StableWindow:   5 * time.Second,
				DataPlaneGrace: 2 * time.Second,
			},
			backoff:          recovery.BackoffPolicy{Initial: time.Second, Maximum: 5 * time.Second, Attempts: 20},
			attempts:         20,
			lockoutCap:       5 * time.Second,
			gostFailureLimit: 1,
		}
	}
	return warpRecoveryProfile{
		wan: netpath.WANRecoveryConfig{
			PassiveGrace:   2 * time.Second,
			StableWindow:   10 * time.Second,
			DataPlaneGrace: 4 * time.Second,
		},
		backoff:          recovery.BackoffPolicy{Initial: 2 * time.Second, Maximum: 15 * time.Second, Attempts: 10},
		attempts:         10,
		lockoutCap:       15 * time.Second,
		gostFailureLimit: runtime.DefaultGostProxyFailureThreshold,
	}
}

func bootstrapPath(path string) (string, error) {
	const pinned = "/run/wg/wg0.conf"
	if path != "ON" && filepath.Clean(path) != pinned {
		return "", errInvalidWGBootstrapConf
	}
	return pinned, nil
}

func assembleWGBootstrap(cfg config.Config, env []string, logger *slog.Logger) (string, wireguard.WireGuardBringer, runtime.EgressApplier, error) {
	confPath, err := bootstrapPath(cfg.WGBootstrapConf)
	if err != nil {
		return "", nil, nil, err
	}
	wg := wireguard.WGIfaceBringer{
		ConfPath: confPath,
		Env:      env,
		Logger:   logger,
	}
	bootstrapWGPolicy := wireGuardBootstrapPolicy(wg, env, logger, "/run/wg")
	return defaultEgressPolicyPathWG, wg, bootstrapWGPolicy, nil
}

func wireGuardBootstrapPolicy(wg wireguard.WGIfaceBringer, env []string, logger *slog.Logger, runtimeDir string) runtime.EgressApplier {
	return runtime.EgressApplierFunc(func(ctx context.Context) error {
		peerIP, peerPort, err := wg.PeerEndpoint()
		if err != nil {
			return fmt.Errorf("resolve WireGuard peer endpoint: %w", err)
		}
		underlayDev, err := resolveUnderlayDevice(ctx)
		if err != nil {
			return err
		}
		if err := writeWGPeerDefinition(runtimeDir, peerIP, peerPort, underlayDev); err != nil {
			return err
		}
		return netpath.ApplyEgressPolicy(ctx, netpath.EgressPolicyConfig{PolicyPath: "/etc/wdns/bootstrap-wg.nft", Env: env, Sudo: true, Logger: logger})
	})
}

func writeWGPeerDefinition(dir, peerIP, peerPort, underlayDev string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("%w: %w", errCreateWGRuntimeDir, err)
	}
	peerDef := fmt.Sprintf("define WG_PEER_IP = %s;\ndefine WG_PEER_PORT = %s;\ndefine UNDERLAY_DEV = %s;\n", peerIP, peerPort, underlayDev)
	if err := os.WriteFile(filepath.Join(dir, "wg-peer.nft"), []byte(peerDef), 0o600); err != nil {
		return fmt.Errorf("%w: %w", errWriteWGPeerDef, err)
	}
	return nil
}

var (
	errListenReadiness        = errors.New("listen for readiness")
	errCreateWarpCLI          = errors.New("create warp-cli adapter")
	errCreateStubResolver     = errors.New("create stub resolver")
	errTraceMissingColoIP     = errors.New("trace missing colo/ip")
	errParseGOSTArgs          = errors.New("parse GOST_ARGS")
	errIPFamilyConflict       = errors.New("WARP_IPV4_DISABLE and WARP_IPV6_DISABLE cannot both be enabled")
	errInlineWGIPv4Disable    = errors.New("WARP_IPV4_DISABLE requires IPv6 enabled in the inline WireGuard tunnel")
	errInvalidWGBootstrapConf = errors.New("invalid WG_BOOTSTRAP_CONF")
	errCreateWGRuntimeDir     = errors.New("create WireGuard runtime directory")
	errWriteWGPeerDef         = errors.New("write WireGuard peer nft definition")
)

type traceStatusError struct {
	statusCode int
}

func (e *traceStatusError) Error() string {
	return fmt.Sprintf("trace status %d", e.statusCode)
}
