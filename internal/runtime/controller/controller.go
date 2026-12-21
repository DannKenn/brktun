//go:build linux

package controller

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	appconfig "github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/connection"
	"github.com/dannkenn/brktun/internal/gost"
	"github.com/dannkenn/brktun/internal/health"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/recovery"
	"github.com/dannkenn/brktun/internal/registration"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/dns"
	"github.com/dannkenn/brktun/internal/runtime/netpath"
	"github.com/dannkenn/brktun/internal/runtime/proxy"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
	runtimewarp "github.com/dannkenn/brktun/internal/runtime/warp"
	"github.com/dannkenn/brktun/internal/runtime/wireguard"
	"github.com/dannkenn/brktun/internal/warp"
)

var (
	ErrControllerStarted  = errors.New("runtime controller already started")
	ErrControllerStopped  = errors.New("runtime controller is stopped")
	ErrControllerNotReady = errors.New("runtime controller readiness is incomplete")
)

const (
	wgInterfaceName = "wg0"
	detailRecovered = "recovered"
	gostLevelError  = "error"
	unknownText     = "unknown"

	// DefaultGostProxyFailureThreshold is the number of consecutive steady-state
	// GOST proxy probe failures required before revalidateGost emits E_GOST_PROXY
	// and degrades readiness. A single transient probe timeout is absorbed within
	// one recovery tick; consecutive failures across ticks trip readiness.
	DefaultGostProxyFailureThreshold = 2
	// defaultWGSyncInterval bounds how often the recovery loop inspects
	// the wg0.conf path for user swaps when the config leaves it unset.
	defaultWGSyncInterval = appconfig.DefaultWGSyncInterval
	// Mutation retry budget defaults: five connect attempts inside ten
	// minutes, spaced from ten seconds up to two minutes. The passive grace
	// stays the floor; the growing backoff only extends it after failures.
	defaultMutationAttempts = 5
)

// timingDefaults holds the duration defaults the controller applies when its
// configuration leaves a value unset. They are computed in a function body
// rather than declared as package-scope constants so that coverage-driven
// mutation testing observes every duration expression.
type timingDefaults struct {
	StartupControlPoll    time.Duration
	StartupControlTimeout time.Duration
	// StartupReadinessTimeout bounds the data-plane wait separately
	// from control. Evidence (2026-10-11): quiet-path setup lands ~50s
	// (Tur 0; 5-lap mean 50, max 64); degraded-path setups seen at 80-150s
	// (E3 ~81, E4 ~150 — path state then not fully known). 240 = degraded
	// allowance + one lap: ample on a quiet path, barely fitting a slow
	// degraded run with no retry room. The budget does NOT fix unsettled
	// racing (E4: tunnels established, never committed, correctly failed
	// LOUD at the gate) — it only bounds total time so a dead plane fails
	// instead of hanging. If setups approach 150s again, treat it as a
	// DEGRADED-PATH SIGNAL (check the path) instead of inflating this
	// value. A dead control plane still fails fast at 30s.
	StartupReadinessTimeout time.Duration
	GostProxyRetryPoll      time.Duration
	GostProxyRetryTimeout   time.Duration
	// Mutation retry budget defaults: five connect attempts inside ten
	// minutes (defaultMutationAttempts), spaced from ten seconds up to two
	// minutes. The passive grace stays the floor; the growing backoff only
	// extends it after failures.
	MutationTimeout    time.Duration
	MutationWindow     time.Duration
	MutationLockoutCap time.Duration
	// KresdRevalidateTimeout bounds per-tick kresd revalidation
	// (Ready + LocalDNS + ExternalDNS) so a stalled DNS probe cannot block
	// the recovery tick loop for 8s–21s while still allowing normal WARP
	// recursive queries enough headroom to complete without false alarms.
	KresdRevalidateTimeout time.Duration
}

func defaultTimings() timingDefaults {
	return timingDefaults{
		StartupControlPoll:      100 * time.Millisecond,
		StartupControlTimeout:   30 * time.Second,
		StartupReadinessTimeout: 240 * time.Second,
		GostProxyRetryPoll:      100 * time.Millisecond,
		GostProxyRetryTimeout:   15 * time.Second,
		MutationTimeout:         30 * time.Second,
		MutationWindow:          10 * time.Minute,
		MutationLockoutCap:      60 * time.Second,
		KresdRevalidateTimeout:  5 * time.Second,
	}
}

type DBusBoundary interface {
	Ready(ctx context.Context) error
	Done() <-chan struct{}
	Stop(ctx context.Context) error
}

type DBusStarter interface {
	StartDBus(ctx context.Context) (DBusBoundary, error)
}

type DBusStarterFunc func(context.Context) (DBusBoundary, error)

func (f DBusStarterFunc) StartDBus(ctx context.Context) (DBusBoundary, error) { return f(ctx) }

type WarpServiceBoundary interface {
	Done() <-chan struct{}
	ControlReady(ctx context.Context, status runtimewarp.StatusReader) (warp.ConnectionState, error)
	Stop(ctx context.Context) error
}

// WarpServiceExitObserver provides the typed exit result for a settled
// warp-svc process. It lets recovery explicitly complete the sole Wait call
// before replacing the boundary without widening the lifecycle interface.
type WarpServiceExitObserver interface {
	Exit() supervisor.Exit
}

type WarpServiceStarter interface {
	StartWarpService(ctx context.Context) (WarpServiceBoundary, error)
}

type WarpServiceStarterFunc func(context.Context) (WarpServiceBoundary, error)

func (f WarpServiceStarterFunc) StartWarpService(ctx context.Context) (WarpServiceBoundary, error) {
	return f(ctx)
}

type GostBoundary interface {
	Done() <-chan struct{}
	Stop(ctx context.Context) error
	Spec() gost.Spec
}

type GostStarter interface {
	StartGost(ctx context.Context) (GostBoundary, error)
}
type GostStarterFunc func(context.Context) (GostBoundary, error)

func (f GostStarterFunc) StartGost(ctx context.Context) (GostBoundary, error) {
	return f(ctx)
}

// EgressApplier loads the wdns-owned fail-closed egress policy. It is
// independent of Cloudflare WARP's own nftables state; see
// internal/runtime/egress.go for the enforced rules and rationale.
type EgressApplier interface {
	ApplyEgressPolicy(ctx context.Context) error
}

type EgressApplierFunc func(context.Context) error

func (f EgressApplierFunc) ApplyEgressPolicy(ctx context.Context) error { return f(ctx) }

// PolicyVerifier confirms the loaded nftables table is the strict policy:
// bootstrap DNS access revoked, tunnel scoping intact. Transition fails
// closed when verification is unavailable or the content mismatches.
type PolicyVerifier interface {
	VerifyEgressPolicy(ctx context.Context) error
}

// PolicyVerifierFunc adapts a verification function to PolicyVerifier.
type PolicyVerifierFunc func(context.Context) error

func (f PolicyVerifierFunc) VerifyEgressPolicy(ctx context.Context) error { return f(ctx) }

type CLIAdapter interface {
	runtimewarp.StatusReader
	Register(ctx context.Context) (supervisor.CommandResult, error)
	ApplyLicense(ctx context.Context, license string) (supervisor.CommandResult, error)
	Connect(ctx context.Context) (supervisor.CommandResult, error)
	Disconnect(ctx context.Context) (supervisor.CommandResult, error)
	SetQLog(ctx context.Context, enabled bool) (supervisor.CommandResult, error)
	SetMode(ctx context.Context, mode string) (supervisor.CommandResult, error)
}

// StartupControlProbe is an optional narrow readiness contract. Unlike
// StatusReader, it proves only that the daemon accepted a status command.
type StartupControlProbe interface {
	ControlReady(ctx context.Context) error
}

// daemonSocketReporter is an optional narrow contract: CLIs that know
// the daemon IPC path let readiness wait on the socket (silent stat
// loop) instead of spawning status commands into a dead daemon.
type daemonSocketReporter interface {
	DaemonSocketPath() string
}

type tunnelProtocolSetter interface {
	SetTunnelProtocol(ctx context.Context, protocol string) (supervisor.CommandResult, error)
}

// waitForDaemonSocket polls socket existence (same cadence as the status
// loop it precedes) without spawning anything. Absence until ctx done.
func waitForDaemonSocket(ctx context.Context, path string, poll time.Duration) error {
	if path == "" {
		return nil
	}
	if poll <= 0 {
		poll = 100 * time.Millisecond
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("inspect daemon socket: %w", err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for daemon socket: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

type ControllerConfig struct {
	DBus                DBusStarter
	WarpService         WarpServiceStarter
	Gost                GostStarter
	Kresd               dns.KresdStarter
	DnsproxyEnabled     bool
	EgressPolicy        EgressApplier
	BootstrapPolicy     EgressApplier
	BootstrapWGPolicy   EgressApplier
	Routes              netpath.RouteApplier
	PolicyVerifier      PolicyVerifier
	Stub                dns.StubResolver
	CLI                 CLIAdapter
	ObserveRegistration func(context.Context) (RegistrationObservation, error)
	WAN                 contracts.Probe
	UnderlayInterval    time.Duration
	UnderlayHysteresis  netpath.UnderlayTrackerConfig
	DirectEgress        netpath.DirectEgressInspector
	DataPlane           contracts.Probe
	ProxyDataPlane      contracts.Probe
	LicenseKey          string
	WANRecovery         netpath.WANRecoveryConfig

	// GostBackoff.Attempts is the crash-loop alert threshold, not a retry limit.
	// Zero values select the default 1s–30s backoff and five-failure alert.
	GostBackoff               recovery.BackoffPolicy
	GostStableWindow          time.Duration // Zero selects a 30s stable run.
	GostProxyRetryTimeout     time.Duration // Zero selects 15s total startup probe budget.
	GostProxyAttemptTimeout   time.Duration // Zero selects 5s per-attempt probe timeout.
	GostProxyRetryPoll        time.Duration // Zero selects 500ms backoff between attempts.
	GostProxyFailureThreshold int           // Zero selects DefaultGostProxyFailureThreshold (2 consecutive probe failures).
	KresdBackoff              recovery.BackoffPolicy
	KresdStableWindow         time.Duration
	KresdRevalidateTimeout    time.Duration // Zero selects KresdRevalidateTimeout (2s).
	// WarpMode is requested after registration and before each connect.
	// WarpModeExplicit distinguishes operator errors from default fallback.
	WarpMode           string
	WarpModeExplicit   bool
	WarpTunnelProtocol string
	// MutationTimeout bounds one WARP state mutation (connect/register) so
	// a wedged CLI cannot hold the recovery tick open; zero selects
	// the default (see defaultTimings).
	MutationTimeout time.Duration
	// MutationAttempts/MutationWindow form the escalation retry budget:
	// at most MutationAttempts connect mutations inside MutationWindow
	// (zero selects defaults). A failed mutation is still counted and
	// re-arms the WAN grace, so a dead CLI cannot be hammered every tick.
	MutationAttempts int
	MutationWindow   time.Duration
	// MutationBackoff spaces repeated failed mutations; the WAN passive
	// grace is the floor, this grows past it as failures accumulate.
	MutationBackoff recovery.BackoffPolicy
	// MutationLockoutCap bounds the maximum silence between reconnect
	// mutations when the sliding window is exhausted (zero selects
	// defaultMutationLockoutCap = 60s). Once more than this duration has
	// elapsed since the most recent attempt, one last-resort attempt is
	// permitted without clearing the sliding window.
	MutationLockoutCap time.Duration
	DebugEnableQLog    bool
	// LogSteadyState enables successful recurring heartbeat/unchanged events.
	// By default successful logs are transition-oriented; failures remain visible.
	LogSteadyState bool
	// Resolv trigger knobs (debounced inotify rewrite); zero selects the
	// appconfig defaults (see resolvKnobs). Wired from RESOLV_* env.
	ResolvConfPath      string
	ResolvDebounce      time.Duration
	ResolvMaxWait       time.Duration
	ResolvFlapMax       int
	ResolvFlapWindow    time.Duration
	ResolvFlapCooldown  time.Duration
	ResolvAcceptedAddrs []string
	// DNSSECCanaryAddress is the kresd listener the validation canary
	// queries; empty disables the canary (hermetic configs stay quiet).
	// DNSSECCanaryInterval bounds validation-blindness; zero selects the
	// built-in default. DisableMLDSAProof disables the external ML-DSA-44
	// proof leg for isolated environments; MLDSAProofName overrides the
	// default public test zone. DNSSECCanaryPositiveName/NegativeName are
	// validated FQDNs (config load) selecting the classic legs' query names;
	// empty selects the built-in root-NS / dnssec-failed.org. defaults.
	DNSSECCanaryAddress      string
	DNSSECCanaryPositiveName string
	DNSSECCanaryNegativeName string
	DNSSECCanaryInterval     time.Duration
	KresdQueryTimeout        time.Duration
	DisableMLDSAProof        bool
	MLDSAProofName           string
	LocalCIDRCount           int
	LocalDNSCount            int
	LocalProbeName           string
	LocalNTPAddr             string
	StartupControlPoll       time.Duration
	StartupControlTimeout    time.Duration
	// StartupReadinessTimeout bounds waitStartupReadiness only; zero
	// selects the default (see defaultTimings). Control readiness keeps the
	// tighter StartupControlTimeout so dead daemons still fail fast.
	StartupReadinessTimeout time.Duration
	Cleanup                 CleanupBudgets
	Clock                   netpath.Clock
	Logger                  *slog.Logger
	// LogLevelWatch converges the operator's log-level control file onto
	// the shared level var on every recovery pass; nil disables the watch
	// (hermetic configs stay quiet).
	LogLevelWatch *logging.LevelWatch
	// WireGuard manages the wg0 interface when WG_BOOTSTRAP_CONF is set.
	// nil disables WireGuard mode; existing behavior is unchanged.
	WireGuard wireguard.WireGuardBringer
	// WGSyncInterval bounds how often the recovery loop inspects the
	// wg0.conf path for user swaps; zero selects defaultWGSyncInterval.
	WGSyncInterval time.Duration
	// Transport selects the lifecycle: warp (zero value, the original
	// behaviour), wireguard or none. NewController rejects dependency sets
	// that contradict the mode (e.g. warp-svc starters in wireguard mode).
	Transport appconfig.Transport
	// TransportPolicy loads the non-WARP egress table (egress-wgonly.nft or
	// egress-none.nft) as the first side effect of Start. Required in
	// wireguard and none modes; PolicyVerifier then confirms it is the
	// table of the active mode.
	TransportPolicy EgressApplier
	// TransportState receives every phase change for the health checks;
	// nil disables the state file (hermetic configs stay quiet).
	TransportState netpath.TransportStateWriter
	// WireGuardTransport tunes the wireguard-mode lifecycle; zero values
	// select the documented defaults.
	WireGuardTransport netpath.WireGuardTransportConfig
}

const kresdRetryableDetail = "retryable"

func degradedLogRepeatInterval() time.Duration {
	return 5 * time.Minute
}

type Controller struct {
	config                 ControllerConfig
	wan                    *netpath.WANRecovery
	underlay               *netpath.UnderlayTracker
	clock                  netpath.Clock
	mu                     sync.Mutex
	recoveryMu             sync.Mutex
	dbus                   DBusBoundary
	recoveryCancel         context.CancelFunc
	preShutdown            func()
	stub                   dns.StubResolver
	networkHealth          netpath.NetworkHealth
	hasLoggedNetworkHealth bool
	lastLoggedHealth       netpath.NetworkHealth
	hasLoggedPolicy        bool
	lastLoggedPolicy       netpath.DirectEgressPolicy
	lastWANResult          contracts.ProbeResult
	lastWANErr             error
	// strictActive tracks which egress table is loaded: false after any
	// bootstrap load, true after any strict load. Recover uses it to
	// restore the strict table on ticks that skipped the inline
	// restore (e.g. WAN-down early return), so steady-state traffic
	// always meets the strict table. Guarded by mu.
	strictActive bool
	// tickCount counts recoverTick passes for observability (escalation
	// events carry it as Detail). Guarded by mu.
	tickCount uint64
	// mutationAttempts is the sliding escalation budget; mutationNotBefore
	// spaces retries after a failed/delayed mutation. Reset when the data
	// plane proves healthy. Guarded by mu.
	mutationAttempts          []time.Time
	mutationNotBefore         time.Time
	warp                      WarpServiceBoundary
	warpModeApplied           bool
	warpTunnelProtocolApplied bool
	gost                      GostBoundary
	kresd                     dns.KresdBoundary
	started                   bool
	stopped                   bool
	gostFailures              int
	gostProxyFailures         int
	gostRetryAt               time.Time
	gostLastStart             time.Time
	kresdExited               bool
	kresdExitReported         bool
	kresdExhaustedReported    bool
	kresdDegraded             bool
	kresdDegradedErr          string
	kresdDegradedLogAt        time.Time
	gostProxyDegraded         bool
	gostProxyDegradedErr      string
	gostProxyDegradedLogAt    time.Time
	kresdAttempts             int
	kresdLastStart            time.Time
	canaryRunning             bool
	canaryCancel              context.CancelFunc
	canaryWG                  sync.WaitGroup
	// wanDownObserved latches an observed outage so its end emits a
	// VISIBLE close line. leaseViolated does the same for resolver
	// lease breaks. Guarded by mu; zero values assume a clean slate
	// (no spurious close at boot).
	wanDownObserved bool
	leaseViolated   bool

	// wanUnavailableAlerted latches the standing outage's visible alert:
	// the first wan.unavailable tick of an episode alerts at WARN, every
	// later tick of the same outage is a heartbeat (DEBUG). Reset by the
	// next healthy WAN observation, so a new outage alerts again.
	// Guarded by mu; zero values mean the next outage alerts.
	wanUnavailableAlerted bool
	lastUnderlayCheckedAt time.Time
	lastUnderlayOutcome   netpath.UnderlayProbeOutcome
	hasUnderlayOutcome    bool
	// resolvDeb/resolvFlap own debounce + rate-guard state across ticks
	// (inotify findings and tick observations share them). Guarded by mu.
	resolvDeb  dns.ResolvDebouncer
	resolvFlap dns.ResolvFlapGuard
	// resolverWatch is the lazy inotify watcher (nil until first
	// reconcile; nil forever when inotify is unavailable, leaving the
	// legacy immediate path). Guarded by mu.
	resolverWatch       *dns.ResolverWatcher
	resolverWatchFailed bool
	// supervisorClient overrides the worker-watch RPC client in tests;
	// nil selects the production unix-socket client.
	supervisorClient supervisor.SupervisorClient
	// supervisorWatch tracks supervisor worker restarts across Recover
	// passes (serialized by recoveryMu).
	supervisorWatch supervisor.SupervisorWatch
	localNTP        *netpath.LocalNTPResponder
	// canaryNextRun/canarySkipBackoffStep/canaryUnknownSince/canaryConsecFails/canaryAlarmed
	// own the DNSSEC validation canary flip and backoff state across ready
	// ticks. Guarded by mu; zero values run the first round immediately and
	// assume a clean slate (no spurious alarm at boot).
	canaryNextRun         time.Time
	canarySkipBackoffStep int
	canaryUnknownSince    time.Time
	canaryConsecFails     int
	canaryAlarmed         bool
	canaryUnknownAlarmed  bool
	// canaryLastOutcome feeds the visibility line only (healthy /
	// failing / skipped): transitions and failures log, steady state
	// stays silent. Guarded by mu; empty means unreported.
	canaryLastOutcome string
	// canaryFailLog rate-limits the WARN line of a failing streak and
	// canaryLastDetail is that streak's last failing description (reported
	// on /status). Both reset on a healthy round. Guarded by mu.
	canaryFailLog    canaryFailLogSchedule
	canaryLastDetail string
	// mldsaProven latches the first successful ML-DSA proof leg: the
	// third canary leg retires after proving, so steady state costs the
	// two classic UDP queries only. Guarded by mu.
	mldsaProven          bool
	mldsaUncheckedLogged bool
	// localProbeFailed latches WDNS_LOCAL_PROBE_NAME failures so steady
	// failure rounds demote from WARN to DEBUG until recovery. Guarded by mu.
	localProbeFailed bool
	// wgConfHash/wgLastSync own the wg0.conf swap watch across recovery
	// ticks. Guarded by mu; nil hash inspects on the first due tick.
	wgConfHash []byte
	wgLastSync time.Time
	// wireguard transport lifecycle state (wireguard mode only): the bringer
	// narrowed at construction, the last validated peer plan, the degraded
	// latch and the repair backoff ledger. Guarded by mu.
	wg               wireguard.WGTransportBringer
	wgPlan           wireguard.WGTransportPlan
	wgDegraded       bool
	wgProbeFailures  int
	wgLastRxBytes    int64
	wgLastTxBytes    int64
	wgCounterSource  wgCounterSource
	wgLastStatus     time.Time
	wgRepairAttempts int
	wgLastRepair     time.Time
	// stateErrLogged is the last state-file write failure that was logged
	// (one line per distinct failure, never per tick). Guarded by mu.
	stateErrLogged string
	// dnssecCanaryQuery/canaryJitter override the canary exchange and
	// backoff jitter in tests; nil selects production defaults.
	dnssecCanaryQuery dns.CanaryQueryFunc
	canaryJitter      func(base, maxInterval time.Duration) time.Duration
	// MLDSAProofQuery overrides the ML-DSA proof leg in tests; nil
	// selects the production UDP-then-TCP query.
	MLDSAProofQuery dns.MLDSAProofQuery
}

func (c *Controller) now() time.Time {
	if c.clock != nil {
		return c.clock.Now()
	}
	if c.wan != nil {
		return c.wan.Now()
	}
	return time.Now()
}

func NewController(config ControllerConfig) (*Controller, error) {
	if err := validateControllerDependencies(config); err != nil {
		return nil, err
	}
	if config.Clock == nil {
		config.Clock = netpath.RealClock{}
	}
	if config.StartupControlPoll <= 0 {
		config.StartupControlPoll = defaultTimings().StartupControlPoll
	}
	if config.StartupControlTimeout <= 0 {
		config.StartupControlTimeout = defaultTimings().StartupControlTimeout
	}
	if config.StartupReadinessTimeout <= 0 {
		config.StartupReadinessTimeout = defaultTimings().StartupReadinessTimeout
	}
	if config.Cleanup.PerChild <= 0 || config.Cleanup.Global <= 0 {
		config.Cleanup = DefaultCleanupBudgets()
	}
	if config.Kresd != nil && config.KresdBackoff.Attempts <= 0 {
		config.KresdBackoff = recovery.BackoffPolicy{Initial: 500 * time.Millisecond, Maximum: 30 * time.Second, Attempts: 5}
	}
	controller := &Controller{config: config, wan: netpath.NewWANRecovery(config.WANRecovery), clock: config.Clock}
	controller.networkHealth = controller.defaultNetworkHealth()
	controller.underlayTracker()
	if config.Transport == appconfig.TransportWireGuard {
		// validateControllerDependencies proved the assertion.
		if wg, ok := config.WireGuard.(wireguard.WGTransportBringer); ok {
			controller.wg = wg
		}
	}
	return controller, nil
}

func (c *Controller) waitStartupControl(ctx context.Context) ([]contracts.Event, error) {
	c.mu.Lock()
	service := c.warp
	poll := c.config.StartupControlPoll
	timeout := c.config.StartupControlTimeout
	c.mu.Unlock()
	if service == nil {
		return nil, ErrControllerStopped
	}
	if ctx == nil {
		return nil, errNilStartupControlContext
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if reporter, ok := c.config.CLI.(daemonSocketReporter); ok && reporter.DaemonSocketPath() != "" {
		started := c.now()
		if err := waitForDaemonSocket(waitCtx, reporter.DaemonSocketPath(), poll); err != nil {
			failure := fmt.Errorf("warp daemon socket: %w", err)
			return []contracts.Event{{Type: contracts.EventControlReady, Err: failure}}, failure
		}
		if c.config.Logger != nil {
			logging.Emit(ctx, c.config.Logger, slog.LevelInfo, logging.Record{
				Component: logging.ComponentWarp,
				Action:    logging.EventWarpDaemonReady,
				Outcome:   logging.OutcomeSuccess,
				Message:   "WARP daemon socket ready",
				Attrs:     []slog.Attr{slog.Group("startup", slog.Int64("wait_duration_ms", c.now().Sub(started).Milliseconds()))},
			})
		}
	}
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-service.Done():
			failure := errWarpExitedBeforeControlReady
			return []contracts.Event{{Type: contracts.EventControlReady, Err: failure}}, failure
		default:
		}
		var statusErr error
		if probe, ok := c.config.CLI.(StartupControlProbe); ok {
			statusErr = probe.ControlReady(waitCtx)
		} else {
			_, _, statusErr = c.config.CLI.ReadStatus(waitCtx)
		}
		if statusErr == nil {
			return nil, nil
		}
		select {
		case <-service.Done():
			failure := errWarpExitedBeforeControlReady
			return []contracts.Event{{Type: contracts.EventControlReady, Err: failure}}, failure
		case <-waitCtx.Done():
			if errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
				failure := fmt.Errorf("%w after %s", errWarpControlReadinessTimeout, timeout)
				return []contracts.Event{{Type: contracts.EventControlReady, Err: failure}}, failure
			}
			failure := fmt.Errorf("WARP control readiness canceled: %w", waitCtx.Err())
			return []contracts.Event{{Type: contracts.EventControlReady, Err: failure}}, failure
		case <-ticker.C:
		}
	}
}

func (c *Controller) waitStartupReadiness(ctx context.Context) error {
	c.mu.Lock()
	service := c.warp
	poll := c.config.StartupControlPoll
	timeout := c.config.StartupReadinessTimeout
	c.mu.Unlock()
	if service == nil {
		return ErrControllerStopped
	}
	if ctx == nil {
		return errNilStartupReadinessContext
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-service.Done():
			return errWarpExitedBeforeStartupReady
		default:
		}
		status, statusErr := service.ControlReady(waitCtx, c.config.CLI)
		if statusErr == nil && status == warp.StatusConnected {
			data, dataErr := c.config.DataPlane.Probe(waitCtx)
			if dataPlaneOperational(data, dataErr) {
				select {
				case <-service.Done():
					return errWarpExitedBeforeStartupReady
				default:
					return nil
				}
			}
		}
		select {
		case <-service.Done():
			return errWarpExitedBeforeStartupReady
		case <-waitCtx.Done():
			if errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
				// w1 lesson: success visible exactly at the deadline must
				// win over the timeout (a same-second late-connected warp
				// was torn down). One final synchronous check decides.
				if c.connectedHealthyNow(ctx) {
					return nil
				}
				return fmt.Errorf("%w after %s", errWarpStartupReadinessTimeout, timeout)
			}
			return fmt.Errorf("WARP startup readiness canceled: %w", waitCtx.Err())
		case <-ticker.C:
		}
	}
}

// connectedHealthyNow performs one synchronous connected+healthy check
// with a fresh short context (the caller’s deadline already fired, so the
// old context is unusable). Used only on the timeout edge.
func (c *Controller) connectedHealthyNow(ctx context.Context) bool {
	c.mu.Lock()
	service := c.warp
	poll := c.config.StartupControlPoll
	c.mu.Unlock()
	if service == nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, poll)
	defer cancel()
	status, statusErr := service.ControlReady(probeCtx, c.config.CLI)
	if statusErr != nil || status != warp.StatusConnected {
		return false
	}
	data, dataErr := c.config.DataPlane.Probe(probeCtx)
	return dataPlaneOperational(data, dataErr)
}

func (c *Controller) Start(ctx context.Context) ([]contracts.Event, error) {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return nil, ErrControllerStarted
	}
	if c.stopped {
		c.mu.Unlock()
		return nil, ErrControllerStopped
	}
	c.mu.Unlock()
	logging.Emit(ctx, c.config.Logger, slog.LevelInfo, logging.Record{
		Component: logging.ComponentController,
		Action:    logging.EventControllerStarted,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Controller starting",
		Attrs:     []slog.Attr{slog.String("transport", string(c.transport()))},
	})
	switch c.transport() {
	case appconfig.TransportWireGuard:
		return c.startWireGuardTransport(ctx)
	case appconfig.TransportNone:
		return c.startNoneTransport(ctx)
	case appconfig.TransportWARP:
	}
	c.publishState(ctx, netpath.TransportPhaseStarting, c.warpPolicyLabel(), "starting")
	events, err := c.startWarpTransport(ctx)
	c.publishWarpStartState(ctx, err)
	return events, err
}

// startWarpTransport is the original WARP startup sequence, unchanged.
func (c *Controller) startWarpTransport(ctx context.Context) ([]contracts.Event, error) {
	var events []contracts.Event
	if err := c.applyStartupRoutes(ctx); err != nil {
		return nil, err
	}
	// Bootstrap-scope egress policy is applied FIRST, before any child
	// process (D-Bus, warp-svc, GOST, Kresd) is spawned, so there is no
	// pre-policy network window. It is replaced by the strict table after
	// WARP data-plane readiness (see below). Nothing is running yet, so a
	// load failure is returned directly without aborting supervised
	// children.
	bootstrapPolicy := c.config.BootstrapPolicy
	if c.config.BootstrapWGPolicy != nil {
		bootstrapPolicy = c.config.BootstrapWGPolicy
	}
	if bootstrapPolicy != nil {
		if err := bootstrapPolicy.ApplyEgressPolicy(ctx); err != nil {
			failure := fmt.Errorf("apply bootstrap egress policy: %w", err)
			return []contracts.Event{{Type: contracts.EventEgressPolicyApplied, Detail: "bootstrap", Err: failure}}, failure
		}
		c.mu.Lock()
		c.strictActive = false
		c.mu.Unlock()
		events = append(events, contracts.Event{Type: contracts.EventEgressPolicyApplied, Detail: "bootstrap"})
	}
	if c.config.WireGuard != nil {
		if err := c.config.WireGuard.BringUp(ctx); err != nil {
			failure := fmt.Errorf("%w: %w", errBringUpWireGuard, err)
			return append(events, contracts.Event{Type: contracts.EventRecoveryObserved, Detail: "wireguard bring-up failed", Err: failure}), failure
		}
		c.logWireGuardLifted(ctx)
	}
	// Sandbox-local DNS stub comes next, before any network daemon: it
	// prepares the dummy address, serves public-only forwarding, proves
	// itself with a live query, and steers resolv.conf at it. Any failure
	// here aborts startup before warp-svc can observe a resolver.
	if stubEvents, err := c.startStubPhase(ctx); err != nil {
		c.abortStartup(ctx)
		return append(events, stubEvents...), err
	} else {
		events = append(events, stubEvents...)
	}
	if c.config.LocalNTPAddr != "" {
		ntp, err := netpath.StartLocalNTP(ctx, c.config.LocalNTPAddr)
		if err != nil {
			c.abortStartup(ctx)
			return events, fmt.Errorf("start local NTP responder: %w", err)
		}
		c.mu.Lock()
		c.localNTP = ntp
		c.mu.Unlock()
	}
	dbus, err := c.config.DBus.StartDBus(ctx)
	if err != nil {
		c.abortStartup(ctx)
		return events, fmt.Errorf("start D-Bus: %w", err)
	}
	c.mu.Lock()
	c.dbus = dbus
	c.mu.Unlock()
	events = append(events, contracts.Event{Type: contracts.EventDBusStarted})
	if err := dbus.Ready(ctx); err != nil {
		c.abortStartup(ctx)
		return events, fmt.Errorf("D-Bus readiness: %w", err)
	}
	service, err := c.config.WarpService.StartWarpService(ctx)
	if err != nil {
		c.abortStartup(ctx)
		return events, fmt.Errorf("start warp-svc: %w", err)
	}
	c.mu.Lock()
	c.warp = service
	c.started = true
	c.mu.Unlock()
	events = append(events, contracts.Event{Type: contracts.EventWarpServiceStarted})
	if err := c.verifyBootstrapLease(ctx); err != nil {
		c.abortStartup(ctx)
		return events, err
	}
	obs, err := c.config.ObserveRegistration(ctx)
	if err != nil {
		c.abortStartup(ctx)
		return events, fmt.Errorf("%w: %w", errObserveRegistration, err)
	}
	events = append(events, contracts.Event{Type: contracts.EventRegistrationObserved, Detail: obs.State.String()})
	events, err = c.runControlPhase(ctx, obs, events)
	if err != nil {
		c.abortStartup(ctx)
		return events, err
	}
	if c.config.Kresd != nil {
		kresdEvents, kresdErr := c.startKresd(ctx)
		events = append(events, kresdEvents...)
		if kresdErr != nil {
			c.abortStartup(ctx)
			return events, fmt.Errorf("%w: %w", errStartKresd, kresdErr)
		}
	}
	transitionEvents, transitionErr := c.transitionResolver(ctx)
	events = append(events, transitionEvents...)
	if transitionErr != nil {
		c.abortStartup(ctx)
		return events, transitionErr
	}
	gostEvents, gostErr := c.startGost(ctx)
	events = append(events, gostEvents...)
	if gostErr != nil {
		c.abortStartup(ctx)
		return events, fmt.Errorf("%w: %w", errStartGOST, gostErr)
	}
	proxyEvents, proxyErr := c.probeGostProxyStep(ctx)
	events = append(events, proxyEvents...)
	if proxyErr != nil {
		c.abortStartup(ctx)
		return events, fmt.Errorf("%w: %w", errStartGOST, proxyErr)
	}
	if c.config.Gost != nil || c.config.Kresd != nil {
		events = append(events, contracts.Event{Type: contracts.EventReady})
	}
	return events, nil
}

// startStubPhase prepares, starts, probes, and exposes the sandbox-local
// DNS stub. Nothing else runs yet, so failures return directly without
// aborting supervised children; a started-but-unproven stub is stopped
// before returning.
func (c *Controller) startStubPhase(ctx context.Context) ([]contracts.Event, error) {
	if c.config.Stub == nil {
		return nil, nil
	}
	if err := c.config.Stub.Prepare(ctx); err != nil {
		wrapped := fmt.Errorf("%w: %w", errPrepareStubResolver, err)
		return []contracts.Event{{Type: contracts.EventStubReady, Err: wrapped, Code: contracts.CodeStubReady}}, wrapped
	}
	if err := c.config.Stub.Start(ctx); err != nil {
		wrapped := fmt.Errorf("%w: %w", errStartStubResolver, err)
		return []contracts.Event{{Type: contracts.EventStubReady, Err: wrapped, Code: contracts.CodeStubReady}}, wrapped
	}
	c.mu.Lock()
	c.stub = c.config.Stub
	c.mu.Unlock()
	fail := func(err error) ([]contracts.Event, error) {
		if stopErr := c.config.Stub.Stop(ctx); stopErr != nil {
			err = errors.Join(err, fmt.Errorf("stop stub resolver: %w", stopErr))
		}
		c.mu.Lock()
		c.stub = nil
		c.mu.Unlock()
		return []contracts.Event{{Type: contracts.EventStubReady, Err: err, Code: contracts.CodeStubReady}}, err
	}
	if err := c.config.Stub.Probe(ctx); err != nil {
		return fail(fmt.Errorf("probe stub resolver: %w", err))
	}
	if err := c.config.Stub.EnsureSteered(ctx); err != nil {
		return fail(fmt.Errorf("%w: %w", errSteerStubResolver, err))
	}
	return []contracts.Event{{Type: contracts.EventStubReady}}, nil
}

// runControlPhase carries startup from registration observation through
// data-plane readiness, returning per-step errors for Start to abort on
// (single abort site: abortStartup is not re-entered here). The bootstrap
// lease is re-verified at each DNS-critical step (before control readiness
// and before the connect mutation): flips are sticky — nothing restores
// stub content — so each checkpoint catches every break since EnsureSteered,
// and the latest possible checkpoint bounds detection latency. There is
// deliberately no checkpoint after mutate: the connect itself legitimately
// rewrites the file, and transition classifies whatever it finds.
func (c *Controller) runControlPhase(ctx context.Context, obs RegistrationObservation, events []contracts.Event) ([]contracts.Event, error) {
	if obs.State == RegistrationCorrupt {
		decision := obs.Decide()
		return append(events, contracts.Event{Type: contracts.EventRegistrationCorrupt, Detail: decision.Reason, Err: decision.Err}), decision.Err
	}
	outcome, transition := c.observeControlPhaseWAN(ctx)
	if transition.Health == netpath.PathUnavailable {
		events = append(events, c.nextWANUnavailableEvent(contracts.ProbeResult{Status: health.Unavailable, Detail: outcome.Detail}, outcome.Err))
		c.wan.StepUnderlay(transition.Health, false, false)
		return events, noControllerError()
	}
	if err := c.verifyBootstrapLease(ctx); err != nil {
		return events, err
	}
	if wevents, err := c.waitStartupControl(ctx); err != nil {
		return append(events, wevents...), fmt.Errorf("WARP control readiness: %w", err)
	}
	if err := c.verifyBootstrapLease(ctx); err != nil {
		return events, err
	}
	mutations, err := c.mutate(ctx, obs)
	events = append(events, mutations...)
	if err != nil {
		return events, err
	}
	if err := c.waitStartupReadiness(ctx); err != nil {
		return events, fmt.Errorf("%w: %w", errDataPlaneReadiness, err)
	}
	readyEvents, readyErr := c.observeReadiness(ctx)
	events = append(events, readyEvents...)
	if readyErr != nil {
		return events, readyErr
	}
	return events, nil
}

// verifyBootstrapLease fails fast when an external writer replaced the
// steered resolver file between EnsureSteered and warp-svc start: the file
// is warp-svc's LAN-discovery input, and proceeding with wrong DNS would
// burn control-plane readiness timeouts before failing opaquely. A nil stub
// (stub phase disabled) verifies nothing.
func (c *Controller) verifyBootstrapLease(ctx context.Context) error {
	if c.config.Stub == nil {
		return nil
	}
	leaseErr := c.config.Stub.VerifyLease(ctx)
	if leaseErr == nil {
		return nil
	}
	// E1 lesson: warp-svc's LAN-discovery write and Docker Engine
	// regeneration can flip resolv.conf in the ~1s window between steering
	// and this checkpoint. Heal once (re-steer) and re-verify — but ONLY
	// pre-transition: after the strict table is active the system DNS
	// belongs to kresd, and restoring stub content would downgrade it
	// (observed live, EP13 installer refusal). A post-transition flip
	// keeps failing loudly below.
	c.mu.Lock()
	bootstrapping := !c.strictActive
	c.mu.Unlock()
	if !bootstrapping {
		return fmt.Errorf("bootstrap resolver lease: %w", leaseErr)
	}
	return c.healBootstrapLease(ctx)
}

// healBootstrapLease re-steers once and re-verifies: a transient flip
// passes, a persistent writer still fails closed.
func (c *Controller) healBootstrapLease(ctx context.Context) error {
	if steerErr := c.config.Stub.EnsureSteered(ctx); steerErr != nil {
		return fmt.Errorf("bootstrap resolver lease: re-steer after flip: %w", steerErr)
	}
	if err := c.config.Stub.VerifyLease(ctx); err != nil {
		return fmt.Errorf("bootstrap resolver lease: %w", err)
	}
	return nil
}

// restoreStrictPolicy converges a bootstrap-scoped table back to strict
// once WARP is demonstrably usable. Ticks that skipped the inline restore
// (e.g. a WAN-down early return left bootstrap loaded) heal here instead
// of lingering open.
func (c *Controller) restoreStrictPolicy(ctx context.Context) ([]contracts.Event, error) {
	c.mu.Lock()
	needsStrict := !c.strictActive && c.config.EgressPolicy != nil
	strictActive := c.strictActive
	c.mu.Unlock()
	if !needsStrict {
		if strictActive {
			if c.config.LogSteadyState {
				logging.Emit(ctx, c.config.Logger, slog.LevelDebug, logging.Record{
					Component: logging.ComponentEgress,
					Action:    logging.EventEgressPolicyUnchanged,
					Outcome:   logging.OutcomeSuccess,
					Message:   "Egress policy unchanged",
					Attrs:     []slog.Attr{slog.Group("policy", slog.String("mode", "strict"))},
				})
			}
		}
		return nil, nil
	}
	if err := c.config.EgressPolicy.ApplyEgressPolicy(ctx); err != nil {
		return nil, fmt.Errorf("apply egress policy: %w", err)
	}
	c.mu.Lock()
	c.strictActive = true
	c.mu.Unlock()
	return c.egressPolicyAppliedEvents(), nil
}

func (c *Controller) egressPolicyAppliedEvents() []contracts.Event {
	events := []contracts.Event{{Type: contracts.EventEgressPolicyApplied, Detail: "strict"}}
	if c.config.LocalCIDRCount > 0 || c.config.LocalDNSCount > 0 {
		events = append(events, contracts.Event{
			Type:   contracts.EventLocalEgressPolicyApplied,
			Detail: fmt.Sprintf("cidrs=%d dns=%d result=tightened", c.config.LocalCIDRCount, c.config.LocalDNSCount),
		})
	}
	return events
}

func (c *Controller) abortStartup(ctx context.Context) {
	// NOTE: no drainLogs here by design. abortStartup runs INSIDE Start,
	// and the caller (main) logs Start's failure events AFTER we return —
	// draining here would stop the worker first and silently discard every
	// one of those records (post-drain intake is dropped). The caller owns
	// the final drain (logging.DrainLogger) once its own logging is done.
	// Shutdown keeps its internal drain: nothing is logged after it.
	c.mu.Lock()
	kresd, gost, service, dbus := c.kresd, c.gost, c.warp, c.dbus
	stub := c.stub
	ntp := c.localNTP
	watcher := c.resolverWatch
	c.kresd = nil
	c.gost = nil
	c.warp = nil
	c.dbus = nil
	c.stub = nil
	c.localNTP = nil
	c.resolverWatch = nil
	c.started = false
	c.stopped = true
	c.mu.Unlock()
	var steps []cleanupStep
	if watcher != nil {
		steps = append(steps, cleanupStep{name: "resolver watcher", stop: watcher.Stop})
	}
	if kresd != nil {
		steps = append(steps, cleanupStep{name: "Kresd", stop: kresd.Stop})
	}
	if gost != nil {
		steps = append(steps, cleanupStep{name: "GOST", stop: gost.Stop})
	}
	if service != nil {
		steps = append(steps, cleanupStep{name: "warp-svc", stop: service.Stop})
	}
	if dbus != nil {
		steps = append(steps, cleanupStep{name: "D-Bus", stop: dbus.Stop})
	}
	if stub != nil {
		steps = append(steps, cleanupStep{name: "stub resolver", stop: stub.Stop})
	}
	if ntp != nil {
		steps = append(steps, cleanupStep{name: "local SNTP", stop: ntp.Stop})
	}
	if c.config.WireGuard != nil {
		steps = append(steps, cleanupStep{
			name: "WireGuard",
			stop: func(ctx context.Context) error {
				return c.config.WireGuard.TearDown(ctx)
			},
		})
	}
	errs := runCleanupSequence(ctx, c.cleanupBudgets(), steps, func(step string, err error) error {
		return fmt.Errorf("stop %s during startup abort: %w", step, err)
	})
	if len(errs) > 0 {
		logging.Emit(ctx, c.config.Logger, slog.LevelError, logging.Record{
			Component: logging.ComponentController,
			Action:    logging.EventControllerAbortCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Startup abort cleanup failed",
			Err:       errors.Join(errs...),
			ErrorCode: contracts.CodeControllerStart,
		})
	}
}

// CleanupBudgets bounds supervised-child cleanup: every stop runs with an
// independent PerChild budget and the whole sequence carries an explicit
// Global deadline. Docker stop_grace_period must exceed Global (see
// docker-compose.yml); typical cleanups finish in milliseconds, budgets
// only bind pathological stops.
type CleanupBudgets struct {
	PerChild time.Duration
	Global   time.Duration
}

// DefaultCleanupBudgets allows each of the five supervised children a full
// SIGTERM grace (DefaultGrace) and caps the whole sequence at five graces
// plus overhead: no single slow death can starve a later stop, and the
// total can never run unbounded.
func DefaultCleanupBudgets() CleanupBudgets {
	return CleanupBudgets{PerChild: supervisor.DefaultGrace, Global: 6 * supervisor.DefaultGrace}
}

// errCleanupGlobalTimeout reports steps never started because the Global
// deadline expired first. It is fail-closed: the skipped step is named,
// never silently dropped.
var errCleanupGlobalTimeout = errors.New("global cleanup deadline exceeded")

type cleanupStep struct {
	name string
	stop func(context.Context) error
}

// runCleanupSequence stops children in order. Each stop runs detached from
// the caller's cancellation with its own independent PerChild budget, so a
// racing SIGTERM can neither strand a child nor steal another stop's time;
// termination itself is still guaranteed by SIGTERM-to-SIGKILL escalation
// inside each child (a budget expiry abandons waiting, never killing).
// Steps unstarted when Global expires are reported as skipped errors.
// The wrap function formats per-step errors; ErrAlreadyStopped stays silent.
func runCleanupSequence(parent context.Context, budgets CleanupBudgets, steps []cleanupStep, wrap func(step string, err error) error) []error {
	// Detach from caller cancellation (a racing SIGTERM must neither
	// strand a child nor steal another stop's budget) while preserving
	// parent values; bounds come from budgets, never the caller.
	base, baseCancel := context.WithCancel(context.WithoutCancel(parent))
	defer baseCancel()
	globalCtx, globalCancel := context.WithTimeout(base, budgets.Global)
	defer globalCancel()
	var errs []error
	for _, step := range steps {
		select {
		case <-globalCtx.Done():
			errs = append(errs, wrap(step.name, errCleanupGlobalTimeout))
			continue
		default:
		}
		stepCtx, stopCancel := context.WithTimeout(base, budgets.PerChild)
		err := step.stop(stepCtx)
		stopCancel()
		if err != nil && !errors.Is(err, supervisor.ErrAlreadyStopped) {
			errs = append(errs, wrap(step.name, err))
		}
	}
	return errs
}

type resolverEventSet struct {
	started           contracts.EventType
	listenerReady     contracts.EventType
	localDNSReady     contracts.EventType
	externalDNSReady  contracts.EventType
	exited            contracts.EventType
	recoveryExhausted contracts.EventType
}

func (c *Controller) resolverEvents() resolverEventSet {
	if c.config.DnsproxyEnabled {
		return resolverEventSet{
			started:           contracts.EventDnsproxyStarted,
			listenerReady:     contracts.EventDnsproxyListenerReady,
			localDNSReady:     contracts.EventDnsproxyLocalDNSReady,
			externalDNSReady:  contracts.EventDnsproxyExternalDNSReady,
			exited:            contracts.EventDnsproxyExited,
			recoveryExhausted: contracts.EventDnsproxyRecoveryExhausted,
		}
	}
	return resolverEventSet{
		started:           contracts.EventKresdStarted,
		listenerReady:     contracts.EventKresdListenerReady,
		localDNSReady:     contracts.EventKresdLocalDNSReady,
		externalDNSReady:  contracts.EventKresdExternalDNSReady,
		exited:            contracts.EventKresdExited,
		recoveryExhausted: contracts.EventKresdRecoveryExhausted,
	}
}

func (c *Controller) resolverTitle() string {
	if c.config.DnsproxyEnabled {
		return "Dnsproxy"
	}
	return "Kresd"
}

func (c *Controller) startKresd(ctx context.Context) ([]contracts.Event, error) {
	if c.config.Kresd == nil {
		return nil, nil
	}
	ev := c.resolverEvents()
	kresd, err := c.config.Kresd.StartKresd(ctx)
	if err != nil {
		return []contracts.Event{{Type: ev.exited, Err: err}}, fmt.Errorf("start resolver: %w", err)
	}
	if kresd == nil {
		return []contracts.Event{{Type: ev.exited, Detail: "nil boundary"}}, errors.New(c.resolverTitle() + " starter returned nil boundary")
	}
	c.mu.Lock()
	c.kresd = kresd
	c.kresdExited = false
	c.kresdExitReported = false
	c.kresdExhaustedReported = false
	c.kresdLastStart = c.now()
	c.mu.Unlock()
	events := []contracts.Event{{Type: ev.started}}
	if err := kresd.Ready(ctx); err != nil {
		return append(events, contracts.Event{Type: ev.exited, Err: err}), err
	}
	events = append(events, contracts.Event{Type: ev.listenerReady})
	if err := kresd.LocalDNS(ctx); err != nil {
		return append(events, contracts.Event{Type: ev.localDNSReady, Err: err}), err
	}
	events = append(events, contracts.Event{Type: ev.localDNSReady})
	if err := kresd.ExternalDNS(ctx); err != nil {
		c.mu.Lock()
		c.kresdDegraded = true
		c.mu.Unlock()
		return append(events, contracts.Event{Type: ev.externalDNSReady, Err: err}), noControllerError()
	}
	c.mu.Lock()
	c.kresdDegraded = false
	c.mu.Unlock()
	events = append(events, contracts.Event{Type: ev.externalDNSReady})
	return events, nil
}

// KresdAlive reports whether the supervised kresd boundary is currently
// live. Best-effort liveness for the startup dossier, not a readiness
// proof (boot readiness events plus the supervisor watch own those).
func (c *Controller) KresdAlive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.kresdExited && c.kresd != nil && !boundaryDone(c.kresd.Done())
}

// EgressStrict reports whether the strict egress table is loaded
// (bootstrap phase over). Dossier fact, best-effort.
func (c *Controller) EgressStrict() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.strictActive
}

// KresdProbe runs one live local-DNS probe against the supervised
// boundary for the startup dossier (rcode + latency). Best-effort: any
// failure returns the error and the dossier records it instead.
func (c *Controller) KresdProbe(ctx context.Context) (string, error) {
	c.mu.Lock()
	kresd := c.kresd
	exited := c.kresdExited || kresd == nil || boundaryDone(kresd.Done())
	c.mu.Unlock()
	if exited {
		return "", errors.New(strings.ToLower(c.resolverTitle()) + " boundary not alive")
	}
	start := c.now()
	if err := kresd.LocalDNS(ctx); err != nil {
		return "", fmt.Errorf("probe resolver DNS: %w", err)
	}
	return fmt.Sprintf("rcode=0 latency=%dms", c.now().Sub(start).Milliseconds()), nil
}

func (c *Controller) kresdRevalidateTimeout() time.Duration {
	if c.config.KresdRevalidateTimeout > 0 {
		return c.config.KresdRevalidateTimeout
	}
	return defaultTimings().KresdRevalidateTimeout
}

func (c *Controller) revalidateKresd(ctx context.Context) []contracts.Event {
	ev := c.resolverEvents()
	c.mu.Lock()
	kresd := c.kresd
	exited := c.kresdExited || kresd == nil || boundaryDone(kresd.Done())
	if exited {
		c.kresdExited = true
	}
	c.mu.Unlock()
	if kresd == nil || exited {
		return []contracts.Event{{Type: ev.exited, Detail: "process not alive"}}
	}
	probeCtx, cancel := context.WithTimeout(ctx, c.kresdRevalidateTimeout())
	defer cancel()
	events := make([]contracts.Event, 0, 3)
	if err := kresd.Ready(probeCtx); err != nil {
		events = append(events, contracts.Event{Type: ev.listenerReady, Err: err})
		return events
	}
	events = append(events, contracts.Event{Type: ev.listenerReady})
	if err := kresd.LocalDNS(probeCtx); err != nil {
		events = append(events, contracts.Event{Type: ev.localDNSReady, Err: err})
		return events
	}
	events = append(events, contracts.Event{Type: ev.localDNSReady})
	if err := kresd.ExternalDNS(probeCtx); err != nil {
		events = append(events, contracts.Event{Type: ev.externalDNSReady, Err: err})
		return events
	}
	events = append(events, contracts.Event{Type: ev.externalDNSReady})
	return events
}

// exitCause renders a dead boundary's classified exit for
// death-evidence: signal kills ("signal=KILL"), numeric exits ("exit=3"),
// or unknown. Called only with Done closed, so Exit() never blocks;
// boundaries without an Exit observer report unobserved.
func exitCause(boundary interface{ Done() <-chan struct{} }) string {
	eo, ok := boundary.(interface{ Exit() supervisor.Exit })
	if !ok {
		return "exit=unobserved"
	}
	exit := eo.Exit()
	switch exit.Class {
	case supervisor.ExitSignal:
		return "signal=" + strings.ToUpper(exit.Signal.String())
	case supervisor.ExitCode:
		return fmt.Sprintf("exit=%d", exit.Code)
	case supervisor.ExitCanceled, supervisor.ExitTimedOut, supervisor.ExitUnknown:
	}
	return "exit=unknown"
}

func appendResolverExit(events []contracts.Event, alreadyReported bool, exitEvent contracts.Event) []contracts.Event {
	if !alreadyReported {
		return append(events, exitEvent)
	}
	return events
}

func (c *Controller) handleFailedRecoveredKresdStart(ctx context.Context, events []contracts.Event, kresd dns.KresdBoundary, exhaustedType contracts.EventType, err error) ([]contracts.Event, error) {
	stopErr := kresd.Stop(context.WithoutCancel(ctx))
	c.mu.Lock()
	c.kresd = nil
	c.kresdExited = true
	c.kresdExitReported = true
	c.mu.Unlock()
	if errors.Is(err, context.Canceled) && (ctx.Err() != nil || c.isStopped()) {
		return nil, fmt.Errorf("recovered resolver verification canceled: %w", ctx.Err())
	}
	err = errors.Join(err, stopErr)
	return append(events, contracts.Event{Type: exhaustedType, Detail: kresdRetryableDetail, Err: err}), nil
}

func (c *Controller) recoverKresd(ctx context.Context, wanAvailable bool) ([]contracts.Event, error) {
	if c.config.Kresd == nil {
		return nil, nil
	}
	c.mu.Lock()
	kresd := c.kresd
	exited := c.kresdExited || kresd == nil || boundaryDone(kresd.Done())
	alreadyReported := c.kresdExitReported
	if exited {
		c.kresdExited = true
		c.kresd = nil
	}
	attempt := c.kresdAttempts
	lastStart := c.kresdLastStart
	if c.config.KresdStableWindow > 0 && !lastStart.IsZero() && c.now().Sub(lastStart) >= c.config.KresdStableWindow {
		attempt = 0
		c.kresdAttempts = 0
		c.kresdExhaustedReported = false
		// Clear lastStart once so repeated failures after a stable run still
		// advance the retry budget instead of resetting every tick forever.
		c.kresdLastStart = time.Time{}
		lastStart = time.Time{}
	}
	delay := c.config.KresdBackoff.Delay(attempt)
	c.mu.Unlock()
	if !exited {
		return nil, nil
	}
	ev := c.resolverEvents()
	title := c.resolverTitle()
	exitEvent := contracts.Event{Type: ev.exited, Detail: "unexpected_exit"}
	// S (Item 4): attach the classified cause. Done is closed on this
	// path, so Exit() returns immediately; boundaries without an Exit
	// observer (test fakes) report unobserved rather than blocking.
	cause := " (" + exitCause(kresd) + ")"
	if !wanAvailable {
		if alreadyReported {
			return nil, nil
		}
		c.mu.Lock()
		c.kresdExitReported = true
		c.mu.Unlock()
		exitEvent.Detail = "unexpected_exit_wan_unavailable" + cause
		// L3 (Item 4): death is never silent. Events without Err log at
		// DEBUG and vanish at the production INFO level; a dead kresd
		// under WAN-down would otherwise leave only the 1Hz
		// wan.unavailable line. The Err forces FailureLevel
		// (INFO-visible) while the restart stays correctly deferred
		// until WAN returns.
		exitEvent.Err = errors.New(title + " exited while WAN unavailable: restart deferred until WAN returns")
		exitEvent.Detail = dns.AttachSupervisorTail(exitEvent.Detail)
		return []contracts.Event{exitEvent}, nil
	}
	exitEvent.Detail += cause
	if c.config.KresdBackoff.Attempts > 0 && attempt >= c.config.KresdBackoff.Attempts {
		err := errors.New(title + " recovery budget exhausted")
		c.mu.Lock()
		c.kresdExitReported = true
		c.kresdExhaustedReported = true
		c.mu.Unlock()
		if alreadyReported {
			return []contracts.Event{{Type: ev.recoveryExhausted, Err: err}}, err
		}
		return []contracts.Event{exitEvent, {Type: ev.recoveryExhausted, Err: err}}, err
	}
	if delay > 0 && !lastStart.IsZero() && c.now().Sub(lastStart) < delay {
		if alreadyReported {
			return []contracts.Event{{Type: contracts.EventRecoveryObserved, Detail: title + " recovery backoff"}}, nil
		}
		c.mu.Lock()
		c.kresdExitReported = true
		c.mu.Unlock()
		return []contracts.Event{exitEvent, {Type: contracts.EventRecoveryObserved, Detail: title + " recovery backoff"}}, nil
	}
	events := appendResolverExit(nil, alreadyReported, exitEvent)
	events = append(events, contracts.Event{Type: contracts.EventRecoveryObserved, Detail: title + " recovery started"})
	kresd, err := c.config.Kresd.StartKresd(context.WithoutCancel(ctx))
	c.mu.Lock()
	c.kresdAttempts++
	if err != nil || kresd == nil {
		c.kresdExitReported = true
	}
	c.mu.Unlock()
	if err != nil {
		events = append(events, contracts.Event{Type: ev.recoveryExhausted, Detail: kresdRetryableDetail, Err: err})
		return events, noControllerError()
	}
	if kresd == nil {
		err = fmt.Errorf("%s %w", title, errResolverRecoveryNilBoundary)
		events = append(events, contracts.Event{Type: ev.recoveryExhausted, Detail: kresdRetryableDetail, Err: err})
		return events, nil
	}
	c.mu.Lock()
	c.kresd = kresd
	c.kresdExited = false
	c.kresdExitReported = false
	c.kresdExhaustedReported = false
	c.kresdLastStart = c.now()
	c.mu.Unlock()
	if err := kresd.Ready(ctx); err != nil {
		return c.handleFailedRecoveredKresdStart(ctx, events, kresd, ev.recoveryExhausted, err)
	}
	events = append(events, contracts.Event{Type: ev.listenerReady})
	if err := kresd.LocalDNS(ctx); err != nil {
		return c.handleFailedRecoveredKresdStart(ctx, events, kresd, ev.recoveryExhausted, err)
	}
	if err := kresd.ExternalDNS(ctx); err != nil {
		c.mu.Lock()
		c.kresdAttempts = 0
		c.kresdDegraded = true
		c.mu.Unlock()
		events = append(events, contracts.Event{Type: ev.externalDNSReady, Detail: "degraded", Err: err})
		return events, noControllerError()
	}
	c.mu.Lock()
	c.kresdAttempts = 0
	c.kresdDegraded = false
	c.mu.Unlock()
	events = append(events, contracts.Event{Type: ev.externalDNSReady, Detail: "recovery_success"})
	return events, nil
}

func (c *Controller) logWireGuardLifted(ctx context.Context) {
	endpoint, addrs := c.wireguardPeerFields(ctx)
	logging.EmitSkip(ctx, c.config.Logger, slog.LevelInfo, 1, logging.Record{
		Component: logging.ComponentWireGuard,
		Action:    logging.EventWireGuardInitialized,
		Outcome:   logging.OutcomeSuccess,
		Message:   "WireGuard interface brought up",
		Attrs:     wireguardPeerAttrs(endpoint, addrs),
	})
}

func (c *Controller) logWireGuardRetired(ctx context.Context, endpoint string, addrs []string) {
	logging.EmitSkip(ctx, c.config.Logger, slog.LevelInfo, 1, logging.Record{
		Component: logging.ComponentWireGuard,
		Action:    logging.EventWireGuardRetired,
		Outcome:   logging.OutcomeSuccess,
		Message:   "WireGuard bootstrap interface retired",
		Attrs:     wireguardPeerAttrs(endpoint, addrs),
	})
}

func wireguardPeerAttrs(endpoint string, addrs []string) []slog.Attr {
	attrs := []slog.Attr{slog.Group("interface", slog.String("name", wgInterfaceName))}
	peerAttrs := make([]slog.Attr, 0, 2)
	if endpoint != "" {
		peerAttrs = append(peerAttrs, slog.String("endpoint", endpoint))
	}
	if len(addrs) > 0 {
		peerAttrs = append(peerAttrs, slog.String("addresses", strings.Join(addrs, ",")))
	}
	if len(peerAttrs) > 0 {
		attrs = append(attrs, slog.Attr{Key: "peer", Value: slog.GroupValue(peerAttrs...)})
	}
	return attrs
}

func (c *Controller) wireguardPeerFields(ctx context.Context) (endpoint string, addrs []string) {
	wg := c.config.WireGuard
	if wg == nil {
		return "", nil
	}
	endpoint = wireguardPeerEndpoint(wg)
	if st, ok := wireguardStatus(ctx, wg); ok {
		if st.PeerEndpoint != "" {
			endpoint = st.PeerEndpoint
		}
		addrs = append([]string(nil), st.Addresses...)
	}
	return endpoint, addrs
}

func wireguardPeerEndpoint(wg wireguard.WireGuardBringer) string {
	pp, ok := wg.(interface {
		PeerEndpoint() (string, string, error)
	})
	if !ok {
		return ""
	}
	ip, port, err := pp.PeerEndpoint()
	if err != nil || ip == "" {
		return ""
	}
	if port == "" {
		return ip
	}
	return net.JoinHostPort(ip, port)
}

func wireguardStatus(ctx context.Context, wg wireguard.WireGuardBringer) (wireguard.WGStatus, bool) {
	sp, ok := wg.(interface {
		Status(ctx context.Context) (wireguard.WGStatus, error)
	})
	if !ok {
		return wireguard.WGStatus{}, false
	}
	st, err := sp.Status(ctx)
	if err != nil {
		return wireguard.WGStatus{}, false
	}
	return st, true
}

func (c *Controller) probeGostProxy(ctx context.Context) (contracts.ProbeResult, error) {
	totalTimeout := c.config.GostProxyRetryTimeout
	if totalTimeout <= 0 {
		totalTimeout = defaultTimings().GostProxyRetryTimeout
	}
	attemptTimeout := c.config.GostProxyAttemptTimeout
	retryPoll := c.config.GostProxyRetryPoll
	if retryPoll <= 0 {
		retryPoll = defaultTimings().GostProxyRetryPoll
	}
	probeCtx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()
	var result contracts.ProbeResult
	var lastErr error
	attempts := 0
	for probeCtx.Err() == nil {
		attemptCtx := probeCtx
		attemptCancel := func() {}
		if attemptTimeout > 0 {
			// The child context inherits probeCtx's deadline, so the
			// per-attempt budget never outlives the total budget.
			attemptCtx, attemptCancel = context.WithTimeout(probeCtx, attemptTimeout)
		}
		attempts++
		var err error
		result, err = c.config.ProxyDataPlane.Probe(attemptCtx)
		attemptCancel()
		if err == nil {
			return result, nil
		}
		lastErr = err
		if probeCtx.Err() != nil {
			break
		}
		timer := time.NewTimer(retryPoll)
		select {
		case <-probeCtx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return result, &gostProxyProbeError{attempts: attempts, err: lastErr}
		case <-timer.C:
		}
	}
	if lastErr == nil {
		lastErr = probeCtx.Err()
	}
	return result, &gostProxyProbeError{attempts: attempts, err: lastErr}
}

func (c *Controller) startGost(ctx context.Context) ([]contracts.Event, error) {
	if c.config.Gost == nil {
		return nil, nil
	}
	if c.config.ProxyDataPlane == nil {
		return nil, errGostProxyDataPlaneProbeRequired
	}
	g, err := c.config.Gost.StartGost(ctx)
	if err != nil {
		return []contracts.Event{{Type: contracts.EventGostExited, Err: err}}, fmt.Errorf("start GOST: %w", err)
	}
	if err := c.installGost(ctx, g); err != nil {
		return []contracts.Event{{Type: contracts.EventGostExited, Err: err}}, err
	}
	events := []contracts.Event{gostStartedEvent(g)}
	if child, ok := g.(*proxy.Gost); ok {
		if err := child.WaitListener(ctx); err != nil {
			return append(events, contracts.Event{Type: contracts.EventGostListenerReady, Err: err}), err
		}
	}
	events = append(events, contracts.Event{Type: contracts.EventGostListenerReady, Detail: g.Spec().Listener.Address})
	return events, nil
}

var kresdBootstrapUpstream = func() dns.StubUpstream {
	endpoint := netip.MustParseAddrPort(dns.DefaultKresdAddress)
	return dns.StubUpstream{Host: endpoint.Addr().String(), Port: int(endpoint.Port())}
}()

// transitionResolver hands system DNS from the bootstrap stub to Kresd
// after startKresd proves local and upstream resolution. When retaining the
// WARP bootstrap alias, it retargets the stub to Kresd before strict policy
// revokes public bootstrap DNS access, avoiding a transition EPERM window.
func (c *Controller) transitionResolver(ctx context.Context) ([]contracts.Event, error) {
	var events []contracts.Event
	retainAlias := c.config.Kresd != nil && c.config.Stub != nil && c.config.Transport != appconfig.TransportWireGuard
	if retainAlias {
		if err := c.config.Stub.RetargetUpstream(ctx, kresdBootstrapUpstream); err != nil {
			return events, fmt.Errorf("retarget bootstrap DNS alias to Kresd: %w", err)
		}
	}
	if c.config.EgressPolicy != nil {
		if err := c.config.EgressPolicy.ApplyEgressPolicy(ctx); err != nil {
			return events, fmt.Errorf("%w: %w", errApplyFailClosedEgressPolicy, err)
		}
		c.mu.Lock()
		c.strictActive = true
		c.mu.Unlock()
		events = append(events, c.egressPolicyAppliedEvents()...)
	}
	if c.config.PolicyVerifier != nil {
		if err := c.config.PolicyVerifier.VerifyEgressPolicy(ctx); err != nil {
			return events, fmt.Errorf("verify strict egress policy: %w", err)
		}
	}
	if c.config.Kresd == nil || c.config.Stub == nil {
		return events, nil
	}
	if c.config.PolicyVerifier == nil {
		return events, errStrictEgressPolicyVerifierRequired
	}
	return c.handoffResolver(ctx, kresdBootstrapUpstream.Host, retainAlias, events)
}

func (c *Controller) handoffResolver(ctx context.Context, host string, retainAlias bool, events []contracts.Event) ([]contracts.Event, error) {
	if err := c.config.Stub.SteerTo(ctx, host); err != nil {
		return events, fmt.Errorf("steer system DNS to Kresd: %w", err)
	}
	if err := c.config.Stub.VerifyLease(ctx); err != nil {
		return events, fmt.Errorf("verify Kresd resolver lease: %w", err)
	}
	if retainAlias {
		return append(events, contracts.Event{Type: contracts.EventRecovered, Detail: "stub-alias-relaying-to-kresd"}), nil
	}
	if err := c.config.Stub.Decommission(ctx); err != nil {
		return events, fmt.Errorf("decommission bootstrap stub: %w", err)
	}
	return append(events, contracts.Event{Type: contracts.EventRecovered, Detail: "stub-decommissioned"}), nil
}

// probeGostProxyStep verifies end-to-end WARP data-plane traffic through
// the GOST listener. It runs after transition (system DNS on Kresd), never
// at socket-start time, so the probe resolves through the strict data
// plane. Failure aborts startup exactly like the former combined step.
func (c *Controller) probeGostProxyStep(ctx context.Context) ([]contracts.Event, error) {
	if c.config.Gost == nil {
		return nil, nil
	}
	if c.config.ProxyDataPlane == nil {
		return nil, errGostProxyDataPlaneProbeRequired
	}
	proxy, probeErr := c.probeGostProxy(ctx)
	if probeErr != nil || proxy.Status != health.Healthy {
		if probeErr == nil {
			probeErr = fmt.Errorf("GOST proxy status %s", proxy.Status)
		}
		events := []contracts.Event{{Type: contracts.EventGostProxyReady, Detail: proxy.Detail, Err: probeErr}}
		return events, ErrControllerNotReady
	}
	return []contracts.Event{{Type: contracts.EventGostProxyReady, Detail: proxy.Detail}}, nil
}

func (c *Controller) mutate(ctx context.Context, obs RegistrationObservation) ([]contracts.Event, error) {
	decision := obs.Decide()
	if decision.Err != nil {
		return []contracts.Event{{Type: contracts.EventRegistrationCorrupt, Detail: decision.Reason, Err: decision.Err, Code: contracts.CodeRegCorrupt}}, decision.Err
	}
	var events []contracts.Event
	registered := false
	for _, action := range decision.Actions {
		switch action {
		case registration.Skip:
		case registration.Register:
			mutationCtx, cancel := context.WithTimeout(ctx, c.mutationTimeout())
			_, err := c.config.CLI.Register(mutationCtx)
			cancel()
			if err != nil {
				failure := contracts.Event{Type: contracts.EventRegistered, Err: err, Code: contracts.CodeWarpRegister}
				return append(events, failure), err
			}
			registered = true
			events = append(events, contracts.Event{Type: contracts.EventRegistered})
		case registration.RegisterLicense:
			if _, err := c.config.CLI.ApplyLicense(ctx, c.config.LicenseKey); err != nil {
				failure := contracts.Event{Type: contracts.EventLicenseApplied, Err: err, Code: contracts.CodeLicenseApply}
				return append(events, failure), err
			}
			events = append(events, contracts.Event{Type: contracts.EventLicenseApplied})
		}
	}
	connectDecision := connection.Decide(connection.Inputs{RegJSONExists: obs.State == RegistrationPersisted, RegistrationSuccess: registered, MDMManaged: obs.MDMExists})
	if connectDecision.Connect || obs.State == RegistrationPersisted {
		qlogCtx, cancel := context.WithTimeout(ctx, c.mutationTimeout())
		_, qlogErr := c.config.CLI.SetQLog(qlogCtx, c.config.DebugEnableQLog)
		cancel()
		if qlogErr != nil && c.config.Logger != nil {
			logging.Emit(ctx, c.config.Logger, slog.LevelWarn, logging.Record{
				Component: logging.ComponentWarp,
				Action:    logging.EventWarpFailed,
				Outcome:   logging.OutcomeFailure,
				Message:   "Failed to configure WARP QLog",
				Err:       qlogErr,
				ErrorCode: "E_WARP_QLOG",
			})
		}
		if err := c.setWarpMode(ctx); err != nil {
			return events, err
		}
	}
	if connectDecision.Connect {
		mutationCtx, cancel := context.WithTimeout(ctx, c.mutationTimeout())
		_, err := c.config.CLI.Connect(mutationCtx)
		cancel()
		if err != nil {
			failure := contracts.Event{Type: contracts.EventConnected, Err: err, Code: contracts.CodeWarpConnect}
			return append(events, failure), err
		}
		events = append(events, contracts.Event{Type: contracts.EventConnected})
	}
	return events, nil
}

func (c *Controller) setWarpMode(ctx context.Context) error {
	c.mu.Lock()
	modeApplied := c.warpModeApplied
	mode := c.config.WarpMode
	if mode == "" {
		mode = appconfig.DefaultWarpMode
	}
	c.mu.Unlock()
	if !modeApplied {
		mutationCtx, cancel := context.WithTimeout(ctx, c.mutationTimeout())
		_, err := c.config.CLI.SetMode(mutationCtx, mode)
		cancel()
		if err != nil && c.config.WarpModeExplicit {
			return fmt.Errorf("%w %q: %w", errExplicitWarpModeFailed, mode, err)
		}
		if err != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil) {
			return fmt.Errorf("set WARP mode: %w", err)
		}
		c.mu.Lock()
		c.warpModeApplied = true
		c.mu.Unlock()
		if err != nil && c.config.Logger != nil {
			logging.Emit(ctx, c.config.Logger, slog.LevelWarn, logging.Record{
				Component: logging.ComponentWarp,
				Action:    logging.EventWarpModeFallback,
				Outcome:   logging.OutcomeSuccess,
				Message:   "WARP mode unavailable; using daemon default",
				Attrs:     []slog.Attr{slog.Group("warp", slog.String("requested_mode", mode), slog.String("reason", logging.Redact(err.Error())))},
			})
		}
	}
	return c.setWarpTunnelProtocol(ctx)
}

func (c *Controller) setWarpTunnelProtocol(ctx context.Context) error {
	c.mu.Lock()
	proto := c.config.WarpTunnelProtocol
	protoApplied := c.warpTunnelProtocolApplied || proto == ""
	c.mu.Unlock()
	if protoApplied {
		return nil
	}
	if setter, ok := c.config.CLI.(tunnelProtocolSetter); ok {
		mutationCtx, cancel := context.WithTimeout(ctx, c.mutationTimeout())
		_, err := setter.SetTunnelProtocol(mutationCtx, proto)
		cancel()
		if err != nil {
			return fmt.Errorf("%w %q: %w", errWarpTunnelProtocolFailed, proto, err)
		}
	}
	c.mu.Lock()
	c.warpTunnelProtocolApplied = true
	c.mu.Unlock()
	return nil
}

func (c *Controller) observeReadiness(ctx context.Context) ([]contracts.Event, error) {
	c.mu.Lock()
	dbus, service := c.dbus, c.warp
	c.mu.Unlock()
	if dbus == nil || service == nil {
		return nil, ErrControllerStopped
	}
	if err := dbus.Ready(ctx); err != nil {
		return nil, fmt.Errorf("observe D-Bus readiness: %w", err)
	}
	status, err := service.ControlReady(ctx, c.config.CLI)
	if err != nil {
		return nil, fmt.Errorf("observe WARP control readiness: %w", err)
	}
	events := []contracts.Event{{Type: contracts.EventControlReady, Detail: status.String()}}
	data, dataErr := c.config.DataPlane.Probe(ctx)
	if !dataPlaneOperational(data, dataErr) {
		if dataErr == nil {
			dataErr = fmt.Errorf("WARP data plane status %s", data.Status)
		}
		events = append(events, contracts.Event{Type: contracts.EventDataPlaneReady, Detail: data.Detail, Err: dataErr})
		return events, ErrControllerNotReady
	}
	events = append(events, contracts.Event{Type: contracts.EventDataPlaneReady, Detail: data.Detail})
	if status != warp.StatusConnected {
		// Attribute the mismatch explicitly: the data-plane probe just
		// succeeded while control reports a different warp status (daemon
		// vs CLI staleness). A bare ErrControllerNotReady here hid which
		// of the two disagreed; the event carries both sides.
		mismatch := fmt.Errorf("warp status %s, want connected (data plane %s)", status, data.Status)
		events = append(events, contracts.Event{Type: contracts.EventControlReady, Detail: status.String(), Err: mismatch})
		return events, errors.Join(ErrControllerNotReady, mismatch)
	}
	if c.config.Gost == nil && c.config.Kresd == nil {
		events = append(events, contracts.Event{Type: contracts.EventReady})
	}
	return events, nil
}

func boundaryDone(done <-chan struct{}) bool {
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

func (c *Controller) settleWarpService(ctx context.Context, service WarpServiceBoundary) error {
	if service == nil {
		return nil
	}
	if observer, ok := service.(WarpServiceExitObserver); ok {
		observer.Exit()
		return nil
	}
	done := service.Done()
	if done == nil {
		return errors.New("warp-svc boundary has no exit notification")
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("settle WARP service: %w", ctx.Err())
	}
}

func (c *Controller) stopAndSettleWarpService(ctx context.Context, service WarpServiceBoundary) error {
	if service == nil {
		return nil
	}
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), supervisor.DefaultGrace)
	stopErr := service.Stop(stopCtx)
	cancel()
	if stopErr != nil && !errors.Is(stopErr, supervisor.ErrAlreadyStopped) {
		return fmt.Errorf("stop WARP service: %w", stopErr)
	}
	return c.settleWarpService(ctx, service)
}

func (c *Controller) installWarpService(service WarpServiceBoundary) error {
	if service == nil {
		return fmt.Errorf("warp-svc recovery returned %w", errNilWarpServiceBoundary)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return ErrControllerStopped
	}
	c.warp = service
	c.warpModeApplied = false
	c.warpTunnelProtocolApplied = false
	return nil
}

func (c *Controller) revalidateGost(ctx context.Context) ([]contracts.Event, error) {
	if c.config.Gost == nil {
		return nil, nil
	}
	if c.config.ProxyDataPlane == nil {
		return nil, errGostProxyDataPlaneProbeRequired
	}
	if !c.gostRunning() {
		return nil, ErrControllerNotReady
	}
	proxy, probeErr := c.config.ProxyDataPlane.Probe(ctx)
	if probeErr == nil && proxy.Status == health.Healthy && c.gostRunning() {
		c.resetGostProxyFailures()
		return nil, nil
	}
	if !c.recordGostProxyFailure() {
		return nil, nil
	}
	if probeErr == nil {
		probeErr = errors.New("GOST proxy is not ready")
	}
	now := c.now()
	errText := probeErr.Error()
	c.mu.Lock()
	shouldEmit := !c.gostProxyDegraded || c.gostProxyDegradedErr != errText || c.gostProxyDegradedLogAt.IsZero() || now.Sub(c.gostProxyDegradedLogAt) >= degradedLogRepeatInterval()
	if shouldEmit {
		c.gostProxyDegraded = true
		c.gostProxyDegradedErr = errText
		c.gostProxyDegradedLogAt = now
	}
	c.mu.Unlock()
	if !shouldEmit {
		return nil, errors.Join(ErrControllerNotReady, probeErr)
	}
	return []contracts.Event{{Type: contracts.EventGostProxyReady, Detail: proxy.Detail, Err: probeErr}}, errors.Join(ErrControllerNotReady, probeErr)
}

func (c *Controller) resetGostProxyFailures() {
	c.mu.Lock()
	c.gostProxyFailures = 0
	c.gostProxyDegraded = false
	c.gostProxyDegradedErr = ""
	c.gostProxyDegradedLogAt = time.Time{}
	c.mu.Unlock()
}

func (c *Controller) recordGostProxyFailure() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gostProxyFailures++
	if c.gost == nil || boundaryDone(c.gost.Done()) {
		return true
	}
	return c.gostProxyFailures >= c.gostProxyFailureThreshold()
}

func (c *Controller) gostProxyFailureThreshold() int {
	if c.config.GostProxyFailureThreshold > 0 {
		return c.config.GostProxyFailureThreshold
	}
	return DefaultGostProxyFailureThreshold
}

func (c *Controller) startRecoveredDBus(ctx context.Context) (DBusBoundary, error) {
	replacement, err := c.config.DBus.StartDBus(context.WithoutCancel(ctx))
	if err != nil {
		return nil, fmt.Errorf("restart D-Bus: %w", err)
	}
	if replacement == nil {
		return nil, errNilDBusBoundary
	}
	if err := replacement.Ready(ctx); err != nil {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), supervisor.DefaultGrace)
		stopErr := replacement.Stop(stopCtx)
		cancel()
		return nil, fmt.Errorf("D-Bus recovery readiness: %w", errors.Join(err, stopErr))
	}
	c.mu.Lock()
	stopped := c.stopped
	if !stopped {
		c.dbus = replacement
	}
	c.mu.Unlock()
	if stopped {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), supervisor.DefaultGrace)
		stopErr := replacement.Stop(stopCtx)
		cancel()
		return nil, errors.Join(ErrControllerStopped, stopErr)
	}
	return replacement, nil
}

func (c *Controller) replaceWarpDependencies(ctx context.Context, warpService WarpServiceBoundary, dbusDead, serviceDead bool) ([]contracts.Event, error) {
	events := make([]contracts.Event, 0, 4)
	if dbusDead && !serviceDead {
		if err := c.stopAndSettleWarpService(ctx, warpService); err != nil {
			return events, fmt.Errorf("settle WARP service before D-Bus recovery: %w", err)
		}
	}
	if serviceDead && warpService != nil {
		if err := c.settleWarpService(ctx, warpService); err != nil {
			return events, fmt.Errorf("settle exited WARP service: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return events, fmt.Errorf("recover service boundaries: %w", err)
	}
	if dbusDead {
		if _, err := c.startRecoveredDBus(ctx); err != nil {
			return events, err
		}
		events = append(events, contracts.Event{Type: contracts.EventDBusStarted, Detail: detailRecovered})
	}
	if dbusDead || serviceDead {
		replacement, err := c.config.WarpService.StartWarpService(context.WithoutCancel(ctx))
		if err != nil {
			return events, fmt.Errorf("restart warp-svc: %w", err)
		}
		if err := c.installWarpService(replacement); err != nil {
			if replacement == nil {
				return events, err
			}
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), supervisor.DefaultGrace)
			stopErr := replacement.Stop(stopCtx)
			cancel()
			return events, errors.Join(err, stopErr)
		}
		events = append(events, contracts.Event{Type: contracts.EventWarpServiceStarted, Detail: detailRecovered})
	}
	return events, nil
}

func (c *Controller) restoreWarpRegistration(ctx context.Context, obs RegistrationObservation, wanAvailable bool) ([]contracts.Event, error) {
	events := []contracts.Event{{Type: contracts.EventRegistrationObserved, Detail: obs.State.String()}}
	if obs.State == RegistrationCorrupt {
		decision := obs.Decide()
		return append(events, contracts.Event{Type: contracts.EventRegistrationCorrupt, Detail: decision.Reason, Err: decision.Err}), decision.Err
	}
	if !wanAvailable {
		return events, nil
	}
	if obs.State != RegistrationPersisted {
		mutations, err := c.mutate(ctx, obs)
		return append(events, mutations...), err
	}
	status, _, err := c.config.CLI.ReadStatus(ctx)
	if err != nil {
		return events, fmt.Errorf("%w after recovery: %w", errReadWarpStatus, err)
	}
	if status == warp.StatusConnected {
		if err := c.setWarpMode(ctx); err != nil {
			return events, fmt.Errorf("set WARP mode after recovery: %w", err)
		}
		return events, nil
	}
	attempted, err := c.reconnect(ctx)
	if !attempted {
		return events, ErrControllerNotReady
	}
	if err != nil {
		return events, fmt.Errorf("%w: %w", errConnectPersistedRegistration, err)
	}
	return append(events, contracts.Event{Type: contracts.EventConnected, Detail: "persisted registration"}), nil
}

func (c *Controller) recoverWarpDependencies(ctx context.Context, wanAvailable bool) ([]contracts.Event, bool, error) {
	c.mu.Lock()
	dbus, service := c.dbus, c.warp
	dbusDead := dbus == nil || boundaryDone(dbus.Done())
	serviceDead := service == nil || boundaryDone(service.Done())
	c.mu.Unlock()
	if !dbusDead && !serviceDead {
		return nil, false, nil
	}
	// Recovery never reopens the bootstrap scope: the replacement daemons
	// start under the strict table with system DNS on Kresd (handed over at
	// transition). Their first packets meet the same fail-closed policy as
	// steady state; missing dependencies fail closed below instead of
	// widening the policy.
	events := make([]contracts.Event, 0, 4)
	replaceEvents, err := c.replaceWarpDependencies(ctx, service, dbusDead, serviceDead)
	events = append(events, replaceEvents...)
	if err != nil {
		return events, true, err
	}
	c.mu.Lock()
	dbus, service = c.dbus, c.warp
	c.mu.Unlock()
	if dbus == nil || service == nil {
		return events, true, ErrControllerStopped
	}
	if err := dbus.Ready(ctx); err != nil {
		return events, true, fmt.Errorf("D-Bus readiness after WARP recovery: %w", err)
	}
	if wevents, err := c.waitStartupControl(ctx); err != nil {
		return append(events, wevents...), true, fmt.Errorf("%w: %w", errWarpControlReadinessAfterRecovery, err)
	}
	obs, err := c.config.ObserveRegistration(ctx)
	if err != nil {
		return events, true, fmt.Errorf("observe registration after WARP recovery: %w", err)
	}
	registrationEvents, err := c.restoreWarpRegistration(ctx, obs, wanAvailable)
	events = append(events, registrationEvents...)
	if err != nil {
		return events, true, err
	}
	if !wanAvailable {
		return events, true, nil
	}
	if err := c.waitStartupReadiness(ctx); err != nil {
		return events, true, fmt.Errorf("%w: %w", errWarpReadinessAfterRecovery, err)
	}
	if c.config.EgressPolicy != nil {
		if err := c.config.EgressPolicy.ApplyEgressPolicy(ctx); err != nil {
			return events, true, fmt.Errorf("%w: %w", errReapplyFailClosedEgressAfterRecovery, err)
		}
		c.mu.Lock()
		c.strictActive = true
		c.mu.Unlock()
		events = append(events, contracts.Event{Type: contracts.EventEgressPolicyApplied, Detail: "strict"})
	}
	gostEvents, gostErr := c.revalidateGost(ctx)
	events = append(events, gostEvents...)
	if gostErr != nil {
		return events, true, fmt.Errorf("GOST readiness after WARP recovery: %w", gostErr)
	}
	depDetail := "WARP and GOST dependencies recovered"
	if c.config.Gost == nil {
		depDetail = "WARP dependencies recovered"
	}
	events = append(events, contracts.Event{Type: contracts.EventControlReady}, contracts.Event{Type: contracts.EventDataPlaneReady}, contracts.Event{Type: contracts.EventRecoveryObserved, Action: recovery.ReconnectWarp, Detail: depDetail})
	return events, true, nil
}

func (c *Controller) Recover(ctx context.Context) ([]contracts.Event, error) {
	if ctx == nil {
		return nil, errors.New("nil recovery context")
	}
	c.recoveryMu.Lock()
	defer c.recoveryMu.Unlock()
	opCtx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	if !c.started || c.stopped {
		c.mu.Unlock()
		cancel()
		return nil, ErrControllerStopped
	}
	c.recoveryCancel = cancel
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.recoveryCancel != nil {
			c.recoveryCancel()
			c.recoveryCancel = nil
		}
		c.mu.Unlock()
	}()
	if c.transport() != appconfig.TransportWARP {
		return c.recoverNonWarp(opCtx)
	}
	underlayHealth, wanOutcome, wanTransition, statusState, statusCmd, statusErr, hasStatus := c.observeRecoverWAN(opCtx)
	wanAvailable := underlayHealth != netpath.PathUnavailable
	c.mu.Lock()
	c.wanDownObserved = !wanAvailable
	if wanTransition.IncidentResolved {
		// Incident latch resets ONLY after the required consecutive healthy
		// underlay rounds, never merely on PathNotObservable transitions.
		c.wanUnavailableAlerted = false
	}
	c.mu.Unlock()
	events, verified, err := c.recoverTickWithState(opCtx, wanOutcome, wanTransition, statusState, statusCmd, statusErr, hasStatus)
	// Emit underlay policy/path log after DataPlane updates c.networkHealth.Warp
	// so the initial observation does not report warp="unknown" while healthy.
	c.maybeLogUnderlayObservation(opCtx, wanOutcome, wanTransition.Health)
	resolveEvents, resolveErr := c.reconcileResolver(opCtx)
	events = append(events, resolveEvents...)
	if err == nil {
		err = resolveErr
	}
	if closeEvent, ok := wanCloseEvent(wanTransition.IncidentResolved, true); ok {
		events = append(events, closeEvent)
	}
	events = append(c.reconcileSupervisorWorkers(opCtx), events...)
	c.reconcileLogLevelWatch(opCtx)
	stampEvents(events, c.now())
	if c.isStopped() || ctx.Err() != nil {
		return events, err
	}
	c.publishWarpRecoverState(ctx, events, err, wanAvailable, verified)
	return events, err
}

func (c *Controller) isStopped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stopped
}

// SetPreShutdown registers a hook run inside Shutdown before stopping managed
// children, emitting controller.shutdown_completed, and draining the logger.
func (c *Controller) SetPreShutdown(fn func()) {
	c.mu.Lock()
	c.preShutdown = fn
	c.mu.Unlock()
}

// stampEvents backfills missing observation times at the tick edge, so
// every event carries event_time/lag_ms and batch emission skew stays
// readable. Producers MAY set At themselves (authoritative); the tick
// fills the rest with its own clock (fake-clock deterministic in tests).
func stampEvents(events []contracts.Event, now time.Time) {
	for i := range events {
		if events[i].At.IsZero() {
			events[i].At = now
		}
	}
}

func (c *Controller) mutationTimeout() time.Duration {
	if c.config.MutationTimeout > 0 {
		return c.config.MutationTimeout
	}
	return defaultTimings().MutationTimeout
}

func (c *Controller) mutationLockoutCap() time.Duration {
	if c.config.MutationLockoutCap > 0 {
		return c.config.MutationLockoutCap
	}
	return defaultTimings().MutationLockoutCap
}

// mutationAllowed reports whether the escalation retry budget still permits
// one connect mutation at now. It prunes old attempts and enforces both the
// count budget and the post-failure backoff, while allowing one last-resort
// attempt once more than MutationLockoutCap has elapsed since the previous
// attempt without clearing the sliding window. Caller holds recoveryMu; the
// mutable fields are guarded by mu.
func (c *Controller) mutationAllowed(now time.Time) bool {
	attempts := c.config.MutationAttempts
	if attempts <= 0 {
		attempts = defaultMutationAttempts
	}
	window := c.config.MutationWindow
	if window <= 0 {
		window = defaultTimings().MutationWindow
	}
	lockoutCap := c.mutationLockoutCap()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.mutationNotBefore.IsZero() && now.Before(c.mutationNotBefore) {
		return false
	}
	cutoff := now.Add(-window)
	kept := c.mutationAttempts[:0]
	for _, attempt := range c.mutationAttempts {
		if attempt.After(cutoff) {
			kept = append(kept, attempt)
		}
	}
	c.mutationAttempts = kept
	if len(c.mutationAttempts) < attempts {
		return true
	}
	lastAttempt := c.mutationAttempts[len(c.mutationAttempts)-1]
	return now.After(lastAttempt.Add(lockoutCap))
}

func (c *Controller) recoveryBudgetSnapshot(now time.Time) (remaining int, backoffRemaining time.Duration) {
	attempts := c.config.MutationAttempts
	if attempts <= 0 {
		attempts = defaultMutationAttempts
	}
	window := c.config.MutationWindow
	if window <= 0 {
		window = defaultTimings().MutationWindow
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.mutationNotBefore.IsZero() && now.Before(c.mutationNotBefore) {
		backoffRemaining = c.mutationNotBefore.Sub(now)
	}
	cutoff := now.Add(-window)
	active := 0
	for _, attempt := range c.mutationAttempts {
		if attempt.After(cutoff) {
			active++
		}
	}
	return max(attempts-active, 0), backoffRemaining
}

// recordMutationAttempt consumes one budget slot and arms the growing
// post-failure backoff. It records even failed/timed-out mutations: the CLI
// was still exercised and must not be hammered on the next tick. Caller
// holds recoveryMu.
func (c *Controller) recordMutationAttempt(now time.Time) {
	policy := c.config.MutationBackoff
	if policy.Initial <= 0 {
		policy.Initial = 10 * time.Second
	}
	if policy.Maximum <= 0 {
		policy.Maximum = 2 * time.Minute
	}
	if policy.Attempts <= 0 {
		policy.Attempts = defaultMutationAttempts
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mutationAttempts = append(c.mutationAttempts, now)
	delay := min(policy.Delay(min(len(c.mutationAttempts), policy.Attempts)-1), c.mutationLockoutCap())
	c.mutationNotBefore = now.Add(delay)
}

// reconnect shares one retry budget between tunnel escalation and daemon
// replacement. The caller holds recoveryMu.
func (c *Controller) reconnect(ctx context.Context) (bool, error) {
	if !c.mutationAllowed(c.now()) {
		return false, nil
	}
	if err := c.setWarpMode(ctx); err != nil {
		c.recordMutationAttempt(c.now())
		return true, err
	}
	mutationCtx, cancel := context.WithTimeout(ctx, c.mutationTimeout())
	_, err := c.config.CLI.Connect(mutationCtx)
	cancel()
	c.recordMutationAttempt(c.now())
	if err != nil {
		return true, fmt.Errorf("reconnect WARP: %w", err)
	}
	return true, nil
}

// resetMutationBudget clears the escalation budget after the data plane
// proves healthy, so a new outage episode gets a fresh retry allowance.
func (c *Controller) resetMutationBudget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mutationAttempts = nil
	c.mutationNotBefore = time.Time{}
}

// recoverTick reconciles GOST liveness and reports whether this tick verified
// the WARP data plane. A successful recovery command is not verification.
func (c *Controller) recoverTick(opCtx context.Context, wan contracts.ProbeResult, probeErr error, wanAvailable bool) ([]contracts.Event, bool, error) {
	underlayHealth := netpath.PathHealthy
	if !wanAvailable {
		underlayHealth = netpath.PathUnavailable
	}
	outcome := netpath.UnderlayProbeOutcome{Health: underlayHealth, Detail: wan.Detail, Err: probeErr}
	return c.recoverTickWithState(opCtx, outcome, netpath.UnderlayTransition{Health: underlayHealth}, warp.StatusUnknown, supervisor.CommandResult{}, nil, false)
}

func (c *Controller) recoverTickWithState(
	opCtx context.Context,
	outcome netpath.UnderlayProbeOutcome,
	transition netpath.UnderlayTransition,
	preStatus warp.ConnectionState,
	preStatusResult supervisor.CommandResult,
	preStatusErr error,
	hasPreStatus bool,
) ([]contracts.Event, bool, error) {
	// WANUnavailablePhase suppresses external WARP daemon/CLI mutations
	// (connect/register/mode changes); local supervised GOST restarts and
	// read-only observations remain active.
	gostEvents, gostErr := c.restartGost(opCtx)
	events, verified, err := c.recoverWarpTickWithState(opCtx, outcome, transition, preStatus, preStatusResult, preStatusErr, hasPreStatus)
	return append(gostEvents, events...), verified, errors.Join(gostErr, err)
}

func (c *Controller) recoverWarpTick(opCtx context.Context, wan contracts.ProbeResult, probeErr error, wanAvailable bool) ([]contracts.Event, bool, error) {
	underlayHealth := netpath.PathHealthy
	if !wanAvailable {
		underlayHealth = netpath.PathUnavailable
	}
	outcome := netpath.UnderlayProbeOutcome{Health: underlayHealth, Detail: wan.Detail, Err: probeErr}
	return c.recoverWarpTickWithState(opCtx, outcome, netpath.UnderlayTransition{Health: underlayHealth}, warp.StatusUnknown, supervisor.CommandResult{}, nil, false)
}

func (c *Controller) recoverWarpTickWithState(
	opCtx context.Context,
	outcome netpath.UnderlayProbeOutcome,
	transition netpath.UnderlayTransition,
	preStatus warp.ConnectionState,
	preStatusResult supervisor.CommandResult,
	preStatusErr error,
	hasPreStatus bool,
) ([]contracts.Event, bool, error) {
	underlayHealth := transition.Health
	wanAvailable := underlayHealth != netpath.PathUnavailable
	c.mu.Lock()
	c.tickCount++
	tick := c.tickCount
	c.mu.Unlock()
	if c.config.WireGuard != nil {
		if wgEvents, wgErr := c.reconcileEphemeralWireGuard(opCtx); wgErr != nil {
			return wgEvents, false, wgErr
		}
	}
	if events, recovered, err := c.recoverWarpDependencies(opCtx, wanAvailable); recovered {
		kresdEvents, kresdErr := c.reconcileKresd(opCtx, wanAvailable)
		events = append(events, kresdEvents...)
		if err == nil {
			err = kresdErr
		}
		if underlayHealth == netpath.PathUnavailable {
			c.wan.StepUnderlay(underlayHealth, false, false)
			wanRes, wanErr := c.underlayAlertPayload(outcome)
			events = append(events, c.nextWANUnavailableEvent(wanRes, wanErr))
		}
		return events, false, err
	}
	tunnelReady, dataReady, obsEvents := c.observeWarpStatusAndDataPlane(
		opCtx, underlayHealth, hasPreStatus, preStatus, preStatusResult, preStatusErr,
	)

	if underlayHealth == netpath.PathUnavailable {
		c.wan.StepUnderlay(underlayHealth, tunnelReady, dataReady)
		kresdEvents, kresdErr := c.reconcileKresd(opCtx, false)
		obsEvents = append(obsEvents, kresdEvents...)
		wanRes, wanErr := c.underlayAlertPayload(outcome)
		return append(obsEvents, c.nextWANUnavailableEvent(wanRes, wanErr)), false, kresdErr
	}
	action := c.wan.StepUnderlay(underlayHealth, tunnelReady, dataReady)
	if c.config.Logger != nil && c.config.LogSteadyState {
		remAttempts, backoffRem := c.recoveryBudgetSnapshot(c.now())
		logging.Emit(opCtx, c.config.Logger, slog.LevelDebug, logging.Record{
			Component: logging.ComponentWarp,
			Action:    logging.EventRecoveryPolled,
			Outcome:   logging.OutcomeSuccess,
			Message:   "Recovery decision",
			Attrs: []slog.Attr{
				slog.Uint64("tick", tick),
				slog.Bool("tunnel_ready", tunnelReady),
				slog.Bool("data_ready", dataReady),
				slog.String("phase", c.wan.Phase().String()),
				slog.String("action", action.String()),
				slog.Int("remaining_attempts", remAttempts),
				slog.Int64("backoff_remaining_ms", backoffRem.Milliseconds()),
				slog.Bool("stable_window_completed", c.wan.Phase() == netpath.WANStable),
			},
		})
	}
	poll := contracts.Event{Type: contracts.EventRecoveryPoll, Action: recovery.ReportDegraded, Detail: action.String()}
	if tunnelReady && dataReady {
		if c.wan.Phase() == netpath.WANStable {
			c.resetMutationBudget()
		}
		readyEvents, err := c.recoverReady(opCtx)
		obsEvents = append(obsEvents, readyEvents...)
		if err != nil {
			return obsEvents, false, err
		}
		if len(readyEvents) == 0 {
			obsEvents = append(obsEvents, poll)
		}
		return obsEvents, true, nil
	}
	if action == netpath.WANSoftRecovery {
		softEvents, err := c.softRecoverDataPlane(opCtx)
		obsEvents = append(obsEvents, softEvents...)
		return append(obsEvents, poll), false, err
	}
	if action == netpath.WANEscalate {
		attempted, connectErr := c.reconnect(opCtx)
		if !attempted {
			poll.Detail = "escalation-budget-exhausted"
			return append(obsEvents, poll), false, nil
		}
		c.wan.MarkEscalationAttempt()
		detail := fmt.Sprintf("tick %d", tick)
		if connectErr != nil {
			if errors.Is(connectErr, context.Canceled) && (opCtx.Err() != nil || c.isStopped()) {
				return obsEvents, false, connectErr
			}
			return append(obsEvents, contracts.Event{Type: contracts.EventRecoveryEscalated, Action: recovery.ReconnectWarp, Detail: detail, Err: connectErr}), false, connectErr
		}
		return append(obsEvents, contracts.Event{Type: contracts.EventRecoveryEscalated, Action: recovery.ReconnectWarp, Detail: detail}), false, nil
	}
	return append(obsEvents, poll), false, nil
}

// reconcileEphemeralWireGuard converges wg0 toward the warp state with no
// mode flag (proven live, B1/B2): the interface is a bootstrap-DNS crutch,
// up while warp is down/connecting, retired once warp connects, re-lifted
// on the next drop. down+connected rests (retired-by-design, no call).
// Status blindness keeps the bootstrap posture (relift allowed): unknown
// fails toward connectivity, never toward a leak — without wg0 there is no
// WAN DNS path at all (fail-closed, B2-A packet proof).
// wgConfSyncer is the optional narrow contract for conf-swap
// convergence: bringers that stage from a file (WGIfaceBringer) inspect
// and converge on schedule; other bringers (test doubles) simply don't
// implement it, and the loop skips the watch for them.
type wgConfSyncer interface {
	SyncConfTo(ctx context.Context, prevHash []byte) (newHash []byte, changed bool, err error)
}

func (c *Controller) isCanceledShutdown(ctx context.Context, err error) bool {
	return errors.Is(err, context.Canceled) && (ctx.Err() != nil || c.isStopped())
}

func (c *Controller) reconcileEphemeralWireGuard(opCtx context.Context) ([]contracts.Event, error) {
	alive, aliveErr := c.config.WireGuard.Alive(opCtx)
	connected := c.warpReportsConnected(opCtx)
	wgDown := aliveErr != nil || !alive
	if wgDown && !connected {
		return c.bringUpEphemeralWireGuard(opCtx)
	}
	if !wgDown && connected {
		return c.retireEphemeralWireGuard(opCtx)
	}
	// Conf-swap watch (interval-gated): the user may replace wg0.conf at
	// any moment. Inspect on schedule, converge the sandbox copy plus the
	// live interface onto the file, and leave exactly one line per
	// inspection: a swap at INFO (wireguard.conf_updated), the unchanged
	// heartbeat at DEBUG (watch ticks live by raising the log level).
	// Bringers without the sync contract are skipped.
	if syncer, ok := c.config.WireGuard.(wgConfSyncer); ok {
		if events, err := c.syncWireGuardConf(opCtx, syncer); err != nil {
			return events, err
		}
	}
	return nil, nil
}

func (c *Controller) bringUpEphemeralWireGuard(opCtx context.Context) ([]contracts.Event, error) {
	if bringErr := c.config.WireGuard.BringUp(opCtx); bringErr != nil {
		if c.isCanceledShutdown(opCtx, bringErr) {
			return nil, fmt.Errorf("bring up WireGuard: %w", bringErr)
		}
		return []contracts.Event{{Type: contracts.EventRecoveryObserved, Detail: "wireguard_down", Err: bringErr}}, fmt.Errorf("bring up WireGuard: %w", bringErr)
	}
	c.logWireGuardLifted(opCtx)
	return c.maybeSyncWireGuardConf(opCtx)
}

func (c *Controller) retireEphemeralWireGuard(opCtx context.Context) ([]contracts.Event, error) {
	peerEndpoint, peerAddrs := c.wireguardPeerFields(opCtx)
	if downErr := c.config.WireGuard.TearDown(opCtx); downErr != nil {
		if c.isCanceledShutdown(opCtx, downErr) {
			return nil, fmt.Errorf("retire WireGuard: %w", downErr)
		}
		return []contracts.Event{{Type: contracts.EventRecoveryObserved, Detail: "wireguard_retire_failed", Err: downErr}}, fmt.Errorf("retire WireGuard: %w", downErr)
	}
	c.logWireGuardRetired(opCtx, peerEndpoint, peerAddrs)
	return c.maybeSyncWireGuardConf(opCtx)
}

func (c *Controller) maybeSyncWireGuardConf(opCtx context.Context) ([]contracts.Event, error) {
	if syncer, ok := c.config.WireGuard.(wgConfSyncer); ok {
		if events, err := c.syncWireGuardConf(opCtx, syncer); err != nil {
			return events, err
		}
	}
	return nil, nil
}

// syncWireGuardConf runs one due interval inspection of the wg0.conf
// path: converge sandbox+live onto the file, latch the hash, and leave
// exactly one line (updated at INFO; the unchanged checked-ok heartbeat
// at DEBUG, so INFO shows swaps and failures only). Not due (or no
// change ledger yet consumed) returns silent nil. Errors fail the tick
// loudly with the inspect stage attached.
func (c *Controller) syncWireGuardConf(opCtx context.Context, syncer wgConfSyncer) ([]contracts.Event, error) {
	interval := c.config.WGSyncInterval
	if interval <= 0 {
		interval = defaultWGSyncInterval
	}
	c.mu.Lock()
	due := c.wgLastSync.IsZero() || c.now().Sub(c.wgLastSync) >= interval
	prev := c.wgConfHash
	c.mu.Unlock()
	if !due {
		return nil, nil
	}
	newHash, changed, syncErr := syncer.SyncConfTo(opCtx, prev)
	c.mu.Lock()
	c.wgLastSync = c.now()
	if syncErr == nil {
		c.wgConfHash = newHash
	}
	c.mu.Unlock()
	if syncErr != nil {
		if errors.Is(syncErr, context.Canceled) && (opCtx.Err() != nil || c.isStopped()) {
			return nil, fmt.Errorf("synchronize WireGuard configuration: %w", syncErr)
		}
		return []contracts.Event{{Type: contracts.EventRecoveryObserved, Detail: "wireguard_conf_inspect", Err: syncErr}}, fmt.Errorf("synchronize WireGuard configuration: %w", syncErr)
	}
	if changed {
		logging.Emit(opCtx, c.config.Logger, slog.LevelInfo, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardConfigUpdated,
			Outcome:   logging.OutcomeSuccess,
			Message:   "WireGuard configuration updated",
			Attrs:     []slog.Attr{slog.Group("interface", slog.String("name", wgInterfaceName))},
		})
	} else if c.config.LogSteadyState {
		logging.Emit(opCtx, c.config.Logger, slog.LevelDebug, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardConfigUnchanged,
			Outcome:   logging.OutcomeSuccess,
			Message:   "WireGuard configuration unchanged",
			Attrs:     []slog.Attr{slog.Group("interface", slog.String("name", wgInterfaceName))},
		})
	}
	return nil, nil
}

// warpReportsConnected reads warp status once per recovery tick. A nil CLI
// or a read error reports not-connected (bootstrap posture): the crutch
// stays up rather than stranding DNS.
func (c *Controller) warpReportsConnected(opCtx context.Context) bool {
	if c.config.CLI == nil {
		return false
	}
	status, _, err := c.config.CLI.ReadStatus(opCtx)
	return err == nil && status == warp.StatusConnected
}

// wanCloseEvent emits the VISIBLE close line when an outage ends: the
// 1Hz wan.unavailable storm otherwise leaves no record of healing.
// Pure for table tests; state lives on the Controller.
func wanCloseEvent(wasDown, available bool) (contracts.Event, bool) {
	if wasDown && available {
		// No Err: closes are successes, and the INFO table keeps them
		// visible without borrowing the error channel.
		return contracts.Event{Type: contracts.EventRecovered, Detail: "wan cause=outage-ended"}, true
	}
	return contracts.Event{}, false
}

// nextWANUnavailableEvent builds the wan.unavailable event for one tick
// and folds it into the episode state: the first tick of an outage
// alerts (Heartbeat false -> WARN), every repeat of the standing outage
// is a heartbeat (true -> DEBUG via EventLevel), so a long outage costs
// one visible line per episode while debug level still shows the probe
// loop alive. The latch resets on the next healthy observation
// (Recover). Shared by the startup phase and both recovery paths, so
// the episode is one visible alert per outage wherever it starts.
func (c *Controller) nextWANUnavailableEvent(wan contracts.ProbeResult, probeErr error) contracts.Event {
	c.mu.Lock()
	heartbeat := c.wanUnavailableAlerted
	c.wanUnavailableAlerted = true
	c.mu.Unlock()
	return contracts.Event{Type: contracts.EventWANUnavailable, Detail: wan.Detail, Err: probeErr, Action: recovery.ReportDegraded, Heartbeat: heartbeat}
}

// reconcileSupervisorWorkers polls the supervisor worker watch once per
// Recover pass. It runs on every pass in any WAN state: worker restarts
// during outages must stay visible. An unreachable supervisor reports
// nothing; the gateway boundary owns that case.
func (c *Controller) reconcileSupervisorWorkers(ctx context.Context) []contracts.Event {
	if c.config.Kresd == nil {
		return nil
	}
	client := c.supervisorClient
	if client == nil {
		client = supervisor.SupervisorRPCClient{Socket: supervisor.SupervisorSocketPath}
	}
	c.supervisorWatch.Client = client
	return c.supervisorWatch.Poll(ctx)
}

// reconcileLogLevelWatch polls the operator's log-level control file once
// per Recover pass, in any WAN state: raising verbosity is most useful
// exactly when something is failing. Logging-only and event-free: the
// watcher emits its own transition lines.
func (c *Controller) reconcileLogLevelWatch(ctx context.Context) {
	if c.config.LogLevelWatch != nil {
		c.config.LogLevelWatch.Poll(ctx)
	}
}

func (c *Controller) reconcileKresd(ctx context.Context, wanAvailable bool) ([]contracts.Event, error) {
	if c.config.Kresd == nil {
		return nil, nil
	}
	c.mu.Lock()
	kresd := c.kresd
	exited := c.kresdExited || kresd == nil || boundaryDone(kresd.Done())
	c.mu.Unlock()
	if exited {
		return c.recoverKresd(ctx, wanAvailable)
	}
	if !wanAvailable {
		return nil, nil
	}
	events := c.revalidateKresd(ctx)
	exitType := c.resolverEvents().exited
	var errMsgs []string
	var sawExit bool
	for _, event := range events {
		if event.Type == exitType {
			sawExit = true
		}
		if event.Err != nil {
			errMsgs = append(errMsgs, event.Err.Error())
		}
	}
	if sawExit {
		c.mu.Lock()
		c.kresdExited = true
		c.kresd = nil
		c.kresdExitReported = true
		c.mu.Unlock()
		return events, noControllerError()
	}
	if len(errMsgs) > 0 {
		now := c.now()
		errSig := strings.Join(errMsgs, "\n")
		c.mu.Lock()
		shouldEmit := !c.kresdDegraded || c.kresdDegradedErr != errSig || c.kresdDegradedLogAt.IsZero() || now.Sub(c.kresdDegradedLogAt) >= degradedLogRepeatInterval()
		c.kresdDegraded = true
		if shouldEmit {
			c.kresdDegradedErr = errSig
			c.kresdDegradedLogAt = now
		}
		c.mu.Unlock()
		if !shouldEmit {
			return nil, noControllerError()
		}
		return events, noControllerError()
	}
	c.mu.Lock()
	wasDegraded := c.kresdDegraded
	c.kresdDegraded = false
	c.kresdDegradedErr = ""
	c.kresdDegradedLogAt = time.Time{}
	c.mu.Unlock()
	if wasDegraded {
		return []contracts.Event{{Type: c.resolverEvents().externalDNSReady, Detail: "recovery_success"}}, nil
	}
	return nil, nil
}

// softRecoverDataPlane performs only local, reversible convergence while
// the tunnel still reports connected but the data-plane probe fails: no
// warp-cli mutation is issued during this window. This separates a stale
// data plane from a lost tunnel, so a single failed probe cannot cause a
// reconnect every tick. The WAN FSM escalates to a reconnect only after its
// data-plane grace expires.
func (c *Controller) softRecoverDataPlane(opCtx context.Context) ([]contracts.Event, error) {
	events, err := c.restoreStrictPolicy(opCtx)
	if err != nil {
		return events, err
	}
	gostEvents, gostErr := c.revalidateGost(opCtx)
	events = append(events, gostEvents...)
	kresdEvents, kresdErr := c.reconcileKresd(opCtx, true)
	return append(events, kresdEvents...), errors.Join(gostErr, kresdErr)
}

// recoverReady verifies strict policy before checking GOST and Kresd readiness.
func (c *Controller) recoverReady(opCtx context.Context) ([]contracts.Event, error) {
	events := make([]contracts.Event, 0, 4)
	restoreEvents, err := c.restoreStrictPolicy(opCtx)
	if err != nil {
		return events, err
	}
	events = append(events, restoreEvents...)
	gostEvents, gostErr := c.revalidateGost(opCtx)
	events = append(events, gostEvents...)
	kresdEvents, kresdErr := c.reconcileKresd(opCtx, true)
	events = append(events, kresdEvents...)
	if err := errors.Join(gostErr, kresdErr); err != nil {
		return events, err
	}
	events = append(events, c.triggerDNSSECCanary(opCtx)...)
	c.reconcileLocalDNSProbe(opCtx)
	return events, nil
}

// reconcileResolver enforces post-transition resolver ownership on
// recovery: the phase lease (re-pinned on the Kresd content by SteerTo)
// is verified, and any out-of-phase content — a same-UID wrapper abuse
// replacing the Kresd endpoint, a warp-svc snapshot restore, any unknown
// writer — triggers supervised re-convergence through transitionResolver
// (verify-first: intact steady state costs one file read, zero writes).
// Kresd-less configurations skip entirely: without a transition target
// there is no defined expected content, so post-connect warp snapshots
// there are legitimate steady state, not violations. No blind rewriting:
// re-convergence runs only on a verified mismatch, through the same
// verified path startup itself uses.
func (c *Controller) reconcileResolver(ctx context.Context) ([]contracts.Event, error) {
	if c.config.Kresd == nil || c.config.Stub == nil {
		return nil, nil
	}
	c.ensureResolverWatcher(ctx)
	if err := c.config.Stub.VerifyLease(ctx); err != nil {
		if errors.Is(err, context.Canceled) && (ctx.Err() != nil || c.isStopped()) {
			return nil, fmt.Errorf("verify resolver lease: %w", err)
		}
		return c.reconcileResolverMismatch(ctx, err)
	}
	c.mu.Lock()
	violated := c.leaseViolated
	c.leaseViolated = false
	c.resolvDeb.Reset()
	if c.resolverWatch != nil {
		c.resolverWatch.Drain()
	}
	c.mu.Unlock()
	if violated {
		return []contracts.Event{{Type: contracts.EventRecovered, Detail: "resolver-lease cause=verified-held"}}, nil
	}
	return nil, nil
}

// resolvKnobs returns the trigger tuning with zero values replaced by the
// appconfig defaults (hand-built configs and tests stay hermetic).
func (c *Controller) resolvKnobs() (debounce, maxWait, flapWindow, flapCooldown time.Duration, flapMax int, accepted []string) {
	debounce, maxWait, flapWindow, flapCooldown, flapMax, accepted = c.config.ResolvDebounce, c.config.ResolvMaxWait, c.config.ResolvFlapWindow, c.config.ResolvFlapCooldown, c.config.ResolvFlapMax, c.config.ResolvAcceptedAddrs
	if debounce <= 0 {
		debounce = time.Duration(appconfig.DefaultResolvDebounceMs) * time.Millisecond
	}
	if maxWait <= 0 {
		maxWait = time.Duration(appconfig.DefaultResolvMaxWaitMs) * time.Millisecond
	}
	if flapMax <= 0 {
		flapMax = appconfig.DefaultResolvFlapMax
	}
	if flapWindow <= 0 {
		flapWindow = time.Duration(appconfig.DefaultResolvFlapWindow) * time.Second
	}
	flapCooldown = max(flapCooldown, 0)
	if len(accepted) == 0 {
		accepted = appconfig.DefaultResolvAcceptedAddrs
	}
	return debounce, maxWait, flapWindow, flapCooldown, flapMax, accepted
}

// ensureResolverWatcher lazily starts the inotify watch (once). Failure
// degrades to the legacy immediate path with a single loud line —
// precision lost, never silence.
func (c *Controller) ensureResolverWatcher(ctx context.Context) {
	c.ensureResolverWatcherWith(ctx, dns.StartResolverWatcher)
}

func (c *Controller) ensureResolverWatcherWith(ctx context.Context, start func(string, *slog.Logger) (*dns.ResolverWatcher, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.resolverWatch != nil {
		select {
		case <-c.resolverWatch.Dead:
			c.resolverWatch = nil
		default:
			return
		}
	}
	watcher, err := start(filepath.Dir(c.resolvConfPath()), c.config.Logger)
	if err != nil {
		if !c.resolverWatchFailed {
			c.resolverWatchFailed = true
			if c.config.Logger != nil {
				logging.Emit(ctx, c.config.Logger, slog.LevelWarn, logging.Record{
					Component:       logging.ComponentController,
					TargetComponent: logging.ComponentStub,
					Action:          logging.EventResolverWatchUnavailable,
					Outcome:         logging.OutcomeFailure,
					Message:         "Resolver inotify watcher unavailable; falling back to polling",
					Err:             err,
				})
			}
		}
		return
	}
	c.resolverWatch = watcher
}

// resolvKnobsAccepted returns just the accepted-writer set (normalized)
// for the classify call site.
func (c *Controller) resolvConfPath() string {
	if path := strings.TrimSpace(c.config.ResolvConfPath); path != "" {
		return path
	}
	return dns.DefaultResolvConfPath
}

func (c *Controller) resolvKnobsAccepted() []string {
	_, _, _, _, _, accepted := c.resolvKnobs()
	return accepted
}

// reconcileResolverMismatch handles a VerifyLease break: debounced
// single transition per burst (trailing edge), warp-vs-unknown
// classification, flap-gated rewrites. Without a watcher (init failed)
// it keeps the legacy immediate behavior so a missed event can never
// strand a broken lease.
func (c *Controller) reconcileResolverMismatch(ctx context.Context, verifyErr error) ([]contracts.Event, error) {
	now := c.now()
	debounce, maxWait, flapWindow, flapCooldown, flapMax, _ := c.resolvKnobs()
	c.resolvDeb.Debounce, c.resolvDeb.MaxWait = debounce, maxWait
	c.resolvFlap.Max, c.resolvFlap.Window, c.resolvFlap.Cooldown = flapMax, flapWindow, flapCooldown
	c.mu.Lock()
	c.leaseViolated = true
	watcher := c.resolverWatch
	// Decide on PRIOR findings first (trailing edge): noting this tick
	// before deciding would reset silence to zero and never fire.
	fire := c.resolvDeb.Due(now)
	drained := 0

	if watcher != nil {
		drained = watcher.Drain()
		for range drained {
			c.resolvDeb.NoteEvent(now)
		}
	}
	coalesced := drained
	if drained == 0 {
		// The tick's own observation counts when inotify saw nothing
		// (unwatched bursts, missed events): backstop, never double
		// count with drained findings.
		c.resolvDeb.NoteEvent(now)
		coalesced = 1
	}
	if watcher == nil && c.resolverWatchFailed {
		// Without a watcher (init failed), keep immediate behavior so a
		// missed event can never strand a broken lease.
		fire = true
	}
	if !fire {
		c.mu.Unlock()
		return nil, nil
	}
	c.mu.Unlock()
	// A writer can restore the file during debounce. Verify the installed
	// lease again, never treat arbitrary post-write bytes as trusted.
	if c.config.Stub.VerifyLease(ctx) == nil {
		c.mu.Lock()
		c.leaseViolated = false
		c.resolvDeb.Reset()
		c.mu.Unlock()
		return nil, nil
	}
	// A failed read leaves no nameservers, which classifies as unknown.
	_, current, readErr := dns.ReadResolvSnapshot(c.resolvConfPath())
	if readErr != nil {
		current = nil
	}
	// Gate on process liveness, not CLI-connected: warp-svc manages
	// resolv.conf from process start (pre-connect writes observed live),
	// so a connected-gate false-negatives during connecting. Stale
	// content with a dead warp still classifies unknown (strict).
	c.mu.Lock()
	warpAlive := c.warp != nil && !boundaryDone(c.warp.Done())
	allow, alarmed := c.resolvFlap.Check(now)
	if !allow {
		c.resolvDeb.Reset()
	}
	c.mu.Unlock()
	if !allow {
		if alarmed {
			return []contracts.Event{{Type: contracts.EventRecoveryEscalated, Detail: "resolver rewrite flapping: cooling down", Err: verifyErr}}, nil
		}
		return nil, nil
	}
	writer, secure := dns.ClassifyResolvOverwrite(current, c.resolvKnobsAccepted(), warpAlive)
	var events []contracts.Event
	if secure {
		events = append(events, contracts.Event{Type: contracts.EventResolverPhaseViolation, Detail: "post-transition resolver content replaced outside the transition", Err: verifyErr})
	} else {
		detail := fmt.Sprintf("%s replaced steered resolv.conf with its proxy DNS (ownership fight, not hijack) found=[%s]", dns.ResolverWarpWriter, strings.Join(current, ","))
		events = append(events, contracts.Event{Type: contracts.EventResolverWarpOverwrite, Detail: detail, Err: readErr})
	}
	// due() implies count>0, so attempts is always >= 1 here.
	attempts := coalesced
	te, terr := c.transitionResolver(ctx)
	events = append(events, te...)
	if terr != nil {
		c.mu.Lock()
		c.resolvFlap.DidRewrite(now)
		c.resolvDeb.Reset()
		c.mu.Unlock()
		return events, terr
	}
	c.mu.Lock()
	c.resolvFlap.DidRewrite(now)
	c.resolvDeb.Reset()
	c.leaseViolated = false
	c.mu.Unlock()
	events = append(events, contracts.Event{Type: contracts.EventRecovered, Detail: fmt.Sprintf("resolver-reconciled attempts=%d writer=%s", attempts, writer)})
	return events, nil
}

func (c *Controller) gostRunning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gost != nil && !boundaryDone(c.gost.Done())
}

func gostStartedEvent(g GostBoundary) contracts.Event {
	return contracts.Event{Type: contracts.EventGostStarted, Detail: fmt.Sprintf("%v", g.Spec().RedactedValues)}
}

func (c *Controller) installGost(ctx context.Context, g GostBoundary) error {
	if g == nil {
		return errors.New("GOST starter returned nil boundary")
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), supervisor.DefaultGrace)
		defer cancel()
		return errors.Join(ErrControllerStopped, g.Stop(stopCtx))
	}
	c.gost = g
	c.gostProxyFailures = 0
	c.gostProxyDegraded = false
	c.gostProxyDegradedErr = ""
	c.gostProxyDegradedLogAt = time.Time{}
	c.gostLastStart = c.now()
	c.mu.Unlock()
	if done := g.Done(); done != nil {
		watchCtx := context.WithoutCancel(ctx)
		go func() {
			<-done // Process.Wait has already reaped the child.
			c.observeGostExit(watchCtx, g)
		}()
	}
	return nil
}

func (c *Controller) observeGostExit(ctx context.Context, g GostBoundary) {
	c.mu.Lock()
	if c.stopped || c.gost != g {
		c.mu.Unlock()
		return
	}
	now := c.now()
	stableWindow := c.config.GostStableWindow
	if stableWindow <= 0 {
		stableWindow = 30 * time.Second
	}
	if !c.gostLastStart.IsZero() && now.Sub(c.gostLastStart) >= stableWindow {
		c.gostFailures = 0
	}
	c.gost = nil
	failures, delay := c.scheduleGostRetryLocked(now)
	c.mu.Unlock()
	if logger := c.config.Logger; logger != nil {
		logging.Emit(ctx, logger, slog.LevelWarn, logging.Record{
			Component: logging.ComponentGost,
			Action:    logging.EventGostExited,
			Outcome:   logging.OutcomeFailure,
			Message:   "GOST proxy exited",
			ErrorType: logging.ErrTypeProcessExit,
			ErrorCode: contracts.CodeGostExit,
			Attrs: []slog.Attr{
				slog.Group("process", slog.String("reason", exitCause(g))),
				slog.Group("retry", slog.Int("attempt", failures), slog.Int64("delay_ms", delay.Milliseconds())),
			},
		})
	}
	c.logGostCrashLoop(ctx, failures, delay)
}

func (c *Controller) gostCrashLoopThreshold() int {
	if n := c.config.GostBackoff.Attempts; n > 0 {
		return n
	}
	return 5
}

func (c *Controller) scheduleGostRetryLocked(now time.Time) (int, time.Duration) {
	policy := c.config.GostBackoff
	if policy.Initial <= 0 {
		policy.Initial = time.Second
	}
	// A Maximum of zero or less already selects the default inside Delay.
	policy.Maximum = min(policy.Maximum, recovery.DefaultMaximumBackoff)
	// Attempts is the alert threshold, not a retry limit. A duration
	// reaches the cap within 63 doublings even from one nanosecond.
	policy.Attempts = 64
	delay := policy.Delay(min(c.gostFailures, policy.Attempts-1))
	var jitter [1]byte
	rand.Read(jitter[:])
	delay = gostRetryJitter(delay, jitter[0])
	c.gostFailures++
	c.gostRetryAt = now.Add(delay)
	return c.gostFailures, delay
}

// gostRetryJitter shortens delay by up to 20% in 255 steps so concurrent
// gateways do not restart their proxies in lockstep.
func gostRetryJitter(delay time.Duration, jitter byte) time.Duration {
	return delay - delay/5/255*time.Duration(jitter)
}

func (c *Controller) logGostCrashLoop(ctx context.Context, failures int, delay time.Duration) {
	if logger := c.config.Logger; logger != nil && failures == c.gostCrashLoopThreshold() {
		logging.Emit(ctx, logger, slog.LevelError, logging.Record{
			Component: logging.ComponentGost,
			Action:    logging.EventGostCrashLoop,
			Outcome:   logging.OutcomeFailure,
			Message:   "GOST proxy crash loop detected",
			ErrorType: logging.ErrTypeProcessExit,
			ErrorCode: contracts.CodeGostExit,
			Attrs: []slog.Attr{
				slog.Group("retry", slog.Int("attempt", failures), slog.Int64("delay_ms", delay.Milliseconds())),
			},
		})
	}
}

// restartGost reconciles desired=running. Recovery is serialized by recoveryMu;
// neither the WAN nor any readiness probe decides whether to start a child.
func (c *Controller) restartGost(ctx context.Context) ([]contracts.Event, error) {
	c.mu.Lock()
	stopped, g := c.stopped, c.gost
	c.mu.Unlock()
	if stopped {
		return nil, ErrControllerStopped
	}
	if c.config.Gost == nil {
		return nil, nil
	}
	if g != nil {
		if !boundaryDone(g.Done()) {
			return nil, nil
		}
		// The tick may see Done before the watcher runs. Account for the
		// same exit exactly once before applying its backoff.
		c.observeGostExit(ctx, g)
	}
	c.mu.Lock()
	due := !c.now().Before(c.gostRetryAt)
	c.mu.Unlock()
	if !due {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("restart GOST: %w", err)
	}
	g, err := c.config.Gost.StartGost(context.WithoutCancel(ctx))
	if err == nil {
		err = c.installGost(ctx, g)
	}
	if errors.Is(err, ErrControllerStopped) {
		return nil, err
	}
	if err != nil {
		c.mu.Lock()
		failures, delay := c.scheduleGostRetryLocked(c.now())
		c.mu.Unlock()
		c.logGostCrashLoop(ctx, failures, delay)
		return []contracts.Event{{Type: contracts.EventGostExited, Detail: "GOST restart failed", Err: err}}, err
	}
	return []contracts.Event{gostStartedEvent(g)}, nil
}

func noControllerError() error { return nil }

func (c *Controller) Shutdown(ctx context.Context) error {
	if ctx == nil {
		return errors.New("nil shutdown context")
	}
	// Flush termination records on every return path (success and failure):
	// without this the bounded ring's evidence dies with the process.
	defer c.drainLogs()
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return nil
	}
	c.stopped = true
	// Preempt an in-flight recovery: without this Shutdown blocks on
	// recoveryMu until the recovery's own timeout chain (WAN probe, D-Bus
	// and WARP readiness, registration, GOST revalidation) finishes on its
	// own, delaying SIGTERM termination by up to minutes. Cancelling is
	// safe: every recovery blocking point honors the operation context, a
	// replacement that loses the stopped race stops itself at install, and
	// the snapshot below is retaken after the recovery has unwound.
	cancelRecovery := c.recoveryCancel
	c.recoveryCancel = nil
	cancelCanary := c.canaryCancel
	c.canaryCancel = nil
	preShutdown := c.preShutdown
	c.preShutdown = nil
	c.mu.Unlock()
	if cancelRecovery != nil {
		cancelRecovery()
	}
	if cancelCanary != nil {
		cancelCanary()
	}
	c.canaryWG.Wait()
	c.recoveryMu.Lock()
	defer c.recoveryMu.Unlock()
	if preShutdown != nil {
		preShutdown()
	}
	// Retake the snapshot after the cancelled recovery has fully unwound:
	// the pre-recoveryMu snapshot would miss replacements the recovery
	// assigned before dying (they self-stop on the stopped guard, and any
	// path that missed the guard is caught here instead of orphaned).
	c.mu.Lock()
	kresd, gost, service, dbus := c.kresd, c.gost, c.warp, c.dbus
	stub := c.stub
	ntp := c.localNTP
	watcher := c.resolverWatch
	c.localNTP = nil
	c.resolverWatch = nil
	c.mu.Unlock()
	var steps []cleanupStep
	if watcher != nil {
		steps = append(steps, cleanupStep{name: "resolver watcher", stop: watcher.Stop})
	}
	if kresd != nil {
		steps = append(steps, cleanupStep{name: "Kresd", stop: kresd.Stop})
	}
	if gost != nil {
		steps = append(steps, cleanupStep{name: "GOST", stop: gost.Stop})
	}
	if service != nil {
		steps = append(steps, cleanupStep{name: "warp-svc", stop: service.Stop})
	}
	if dbus != nil {
		steps = append(steps, cleanupStep{name: "D-Bus", stop: dbus.Stop})
	}
	if stub != nil {
		steps = append(steps, cleanupStep{name: "stub resolver", stop: stub.Stop})
	}
	if ntp != nil {
		steps = append(steps, cleanupStep{name: "local SNTP", stop: ntp.Stop})
	}
	if c.config.WireGuard != nil {
		steps = append(steps, cleanupStep{
			name: "WireGuard",
			stop: func(ctx context.Context) error {
				return c.config.WireGuard.TearDown(ctx)
			},
		})
	}
	errs := runCleanupSequence(ctx, c.cleanupBudgets(), steps, func(step string, err error) error {
		return fmt.Errorf("stop %s: %w", step, err)
	})
	if len(errs) > 0 {
		err := errors.Join(errs...)
		logging.Emit(ctx, c.config.Logger, slog.LevelError, logging.Record{
			Component: logging.ComponentController,
			Action:    logging.EventControllerShutdownFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Controller shutdown failed",
			Err:       err,
			ErrorCode: contracts.CodeControllerShutdown,
		})
		return fmt.Errorf("runtime shutdown: %w", err)
	}
	logging.Emit(ctx, c.config.Logger, slog.LevelInfo, logging.Record{
		Component: logging.ComponentController,
		Action:    logging.EventControllerShutdownCompleted,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Controller shutdown completed",
	})
	return nil
}

// drainLogs flushes the bounded async log ring when the controller logger
// is one (production). Synchronous loggers (tests, bootstrap) and a nil
// logger are untouched: the assertion is type-only, never behavioral.
// Called from Shutdown only (nothing is logged after it returns); the
// abort path must NOT drain here (see abortStartup) — its caller logs
// failure events after we return and drains last via logging.DrainLogger.
func (c *Controller) drainLogs() {
	if c.config.Logger == nil {
		return
	}
	logging.DrainLogger(c.config.Logger, logging.DefaultDrainTimeout)
}

// cleanupBudgets returns the configured cleanup budgets with production
// defaults for zero values, so white-box and zero-config controllers share
// the production contract.
func (c *Controller) cleanupBudgets() CleanupBudgets {
	budgets := c.config.Cleanup
	if budgets.PerChild <= 0 || budgets.Global <= 0 {
		return DefaultCleanupBudgets()
	}
	return budgets
}
