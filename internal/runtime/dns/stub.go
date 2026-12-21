//go:build linux

package dns

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

// Sandbox-local DNS stub.
//
// warp-svc discovers its "LAN resolver" from the ExtServers comment in
// /etc/resolv.conf and cross-checks the resolver address against LAN
// state: steering that signal at a raw public IP (1.1.1.1) never settles
// the captive-portal state machine (endless re-detection), while a
// sandbox-local RFC1918 stub that answers correctly settles it on the
// first burst. The stub therefore listens on a dummy-interface address
// (10.53.0.1, proven by packet-level audit) and forwards every query
// ONLY to Cloudflare public DNS. It never contacts the Docker embedded
// DNS, host resolvers, or any LAN destination.
//
// The stub is intentionally a byte relay, not a resolver: queries are
// forwarded verbatim and answers relayed verbatim, so there is no parse,
// cache, or policy logic that could drift from upstream behavior. The
// query-name parser below exists solely for structured log fields and
// never influences forwarding decisions.
const (
	DefaultStubIP   = "10.53.0.1"
	DefaultStubPort = 53

	defaultStubUpstreamPrimary   = "1.1.1.1"
	defaultStubUpstreamSecondary = "1.0.0.1"
	defaultStubUpstreamPort      = 53

	// DefaultResolvConfPath is the in-container resolver file the
	// controller steers at the stub before warp-svc starts.
	DefaultResolvConfPath = "/etc/resolv.conf"
	// DefaultResolvInstaller is the privileged install helper the stub
	// invokes via sudo. It is a root-owned script that copies staged
	// content to /etc/resolv.conf ONLY after verifying the exact
	// steered-resolver shape (see scripts/privileged/wdns-install-resolv.sh):
	// a bare `cp` allowlisting would let the invoking UID install arbitrary
	// DNS content by calling sudo directly (proven live), so the content
	// check lives in root-owned code, not in our unprivileged process.
	DefaultResolvInstaller = "/usr/local/bin/wdns-install-resolv"

	stubMaxDatagramBytes = 4096
	stubMaxInflight      = 64
	// stubBindAttempts bounds the ephemeral UDP/TCP pair retry. A `for range`
	// loop has no increment to mutate, so no mutant can turn it into an
	// unbounded retry that outlives the mutation watchdog.
	stubBindAttempts    = 8
	stubUpstreamTimeout = 3 * time.Second
	stubProbeTimeout    = 5 * time.Second
	stubConnIdleTimeout = 10 * time.Second
	stubCommandTimeout  = 15 * time.Second
)

// StubUpstream is one public DNS endpoint the stub may forward to. The
// first entry is primary; the rest are bounded failover, tried once each.
type StubUpstream struct {
	Host string
	Port int
}

// WarpL4StatsDomain is the host queried by warp-svc's L4 stats uploader
// (https://cloudflare-quic.com/cdn-cgi/l4-stats).
const WarpL4StatsDomain = "cloudflare-quic.com"

// StubConfig configures the sandbox-local DNS stub. Zero IP and upstreams
// select the audited production defaults; Port 0 requests an ephemeral
// bind (tests only -- production passes DefaultStubPort explicitly).
type StubConfig struct {
	IP             string
	Port           int
	Upstreams      []StubUpstream
	ResolvConfPath string
	StagedDir      string
	SudoPath       string
	// ResolvInstaller is the privileged install helper invoked via SudoPath
	// (default DefaultResolvInstaller). Tests point it at the repository
	// script so the real content-checking logic runs unprivileged.
	ResolvInstaller string
	UpstreamTimeout time.Duration
	ProbeTimeout    time.Duration
	BlockedDomains  []string
	Env             []string
	Sudo            bool
	Logger          *slog.Logger
}

func (c StubConfig) normalized() StubConfig {
	if c.IP == "" {
		c.IP = DefaultStubIP
	}
	if len(c.Upstreams) == 0 {
		c.Upstreams = []StubUpstream{
			{Host: defaultStubUpstreamPrimary, Port: defaultStubUpstreamPort},
			{Host: defaultStubUpstreamSecondary, Port: defaultStubUpstreamPort},
		}
	}
	if c.ResolvConfPath == "" {
		c.ResolvConfPath = DefaultResolvConfPath
	}
	if c.SudoPath == "" {
		c.SudoPath = supervisor.DefaultSudoPath
	}
	if c.ResolvInstaller == "" {
		c.ResolvInstaller = DefaultResolvInstaller
	}
	if c.UpstreamTimeout <= 0 {
		c.UpstreamTimeout = stubUpstreamTimeout
	}
	if c.ProbeTimeout <= 0 {
		c.ProbeTimeout = stubProbeTimeout
	}
	return c
}

// steeredResolvConf renders the resolver file content that points every
// stub-DNS consumer at the given resolver. Nameserver and ExtServers lines
// are byte-identical in shape to the audited passing configuration; only
// the address is parameterized. Bootstrap steers at the sandbox-local
// stub; transition re-steers at Kresd loopback with the same shape.
func steeredResolvConf(ip string) string {
	return `# WDNS steered resolver (managed by brktun).
nameserver ` + ip + `
options ndots:0

# ExtServers: [` + ip + `]
`
}

// StubResolver is the lifecycle owned by the controller: prepare the
// sandbox address, serve DNS, expose the steered resolver file, answer
// health probes, and shut down cleanly. Every failure is a typed error;
// a failed stub must prevent warp-svc from starting (fail closed).
// The WARP controller retains the bootstrap listener after handoff as a
// local alias for clients with a cached bootstrap resolver address.
type StubResolver interface {
	Prepare(ctx context.Context) error
	Start(ctx context.Context) error
	EnsureSteered(ctx context.Context) error
	SteerTo(ctx context.Context, ip string) error
	VerifyLease(ctx context.Context) error
	RetargetUpstream(ctx context.Context, upstream StubUpstream) error
	Probe(ctx context.Context) error
	Stop(ctx context.Context) error
	Decommission(ctx context.Context) error
	Addr() string
}

type stagedResolverFile interface {
	Name() string
	WriteString(content string) (int, error)
	Chmod(mode os.FileMode) error
	Close() error
}

// StubServer is the production StubResolver: a bounded UDP+TCP forwarder.
type StubServer struct {
	cfg              StubConfig
	logger           *slog.Logger
	retryWait        func(time.Duration)
	createStagedFile func(dir, pattern string) (stagedResolverFile, error)
	probeEntropy     io.Reader

	mu         sync.Mutex
	udpConn    *net.UDPConn
	tcpLn      net.Listener
	lifeCancel context.CancelFunc
	conns      map[net.Conn]struct{}
	sem        chan struct{}
	wg         sync.WaitGroup
	started    bool
	stopped    bool
	// leased tracks the phase resolver lease: the exact file content the
	// current phase installed (stub content after EnsureSteered, Kresd
	// content after SteerTo re-pins). VerifyLease fails loudly when an
	// external writer replaces the file, instead of letting startup
	// cascade into wrong-DNS timeouts or steady state drift silently.
	// Guarded by mu; leased=false means no active lease (pre-steer).
	leased     bool
	leasedWant string
	// episode tracks consecutive upstream failures for open/close lines:
	// the first failure opens (WARN, prompt signal), repeats stay silent
	// but counted, and the first success after failures closes (INFO with
	// the failure count). A permanently failing upstream (banned VIPs)
	// holds exactly one open line instead of thousands; the close arrives
	// if it ever heals. Guarded by mu.
	episode upstreamEpisode
}

// upstreamEpisode is the pure open/close state; the server owns locking.
type upstreamEpisode struct {
	down  bool
	fails int
}

// fail records one upstream failure, reporting whether this failure
// opens a new episode (first failure) or extends a silent one.
func (e *upstreamEpisode) fail() bool {
	e.fails++
	if !e.down {
		e.down = true
		return true
	}
	return false
}

// succeed records one upstream success, reporting the close detail when
// an open episode heals.
func (e *upstreamEpisode) succeed() (string, bool) {
	if !e.down {
		return "", false
	}
	e.down = false
	detail := fmt.Sprintf("stub.upstream_recovered failures=%d", e.fails)
	e.fails = 0
	return detail, true
}

func (s *StubServer) noteUpstreamFailure() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.episode.fail()
}

func (s *StubServer) noteUpstreamSuccess() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.episode.succeed()
}

var _ StubResolver = (*StubServer)(nil)

// NewStubResolver validates the configuration without touching the system.
func NewStubResolver(config StubConfig) (*StubServer, error) {
	config = config.normalized()
	for _, up := range config.Upstreams {
		if err := validateStubUpstream(up, config.IP, config.Port); err != nil {
			return nil, err
		}
	}
	config.Upstreams = append([]StubUpstream(nil), config.Upstreams...)
	logger := config.Logger
	if logger == nil {
		// No package-global fallback: an uninjected logger discards.
		logger = slog.New(slog.DiscardHandler)
	}
	return &StubServer{
		cfg:          config,
		logger:       logger,
		probeEntropy: rand.Reader,
		conns:        make(map[net.Conn]struct{}),
		sem:          make(chan struct{}, stubMaxInflight),
	}, nil
}

// Addr returns the stub socket address clients must use. After Start
// with Port 0 it reports the bound ephemeral port.
func (s *StubServer) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return net.JoinHostPort(s.cfg.IP, itoa(s.cfg.Port))
}

// RetargetUpstream keeps the stable 10.53.0.1 listener alive while moving
// its single relay target to the verified successor resolver.
func (s *StubServer) RetargetUpstream(ctx context.Context, upstream StubUpstream) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("retarget stub upstream: %w", err)
	}
	if !net.ParseIP(upstream.Host).IsLoopback() {
		return errors.New("bootstrap alias successor must be a loopback DNS endpoint")
	}
	s.mu.Lock()
	if !s.started || s.stopped {
		s.mu.Unlock()
		return errors.New("stub resolver is not running")
	}
	if err := validateStubUpstream(upstream, s.cfg.IP, s.cfg.Port); err != nil {
		s.mu.Unlock()
		return err
	}
	if len(s.cfg.Upstreams) == 1 && s.cfg.Upstreams[0] == upstream {
		s.mu.Unlock()
		return nil
	}
	s.cfg.Upstreams = []StubUpstream{upstream}
	s.mu.Unlock()
	logging.Emit(ctx, s.log(), slog.LevelInfo, logging.Record{
		Component: logging.ComponentStub,
		Action:    logging.EventStubUpstreamRetargeted,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Stub upstream retargeted",
		Attrs:     []slog.Attr{slog.Group("dns", slog.String("upstream", net.JoinHostPort(upstream.Host, itoa(upstream.Port))))},
	})
	return nil
}

func validateStubUpstream(upstream StubUpstream, listenIP string, listenPort int) error {
	if upstream.Host == "" || upstream.Port <= 0 || upstream.Port > 65535 {
		return fmt.Errorf("stub resolver has invalid upstream %+v", upstream)
	}
	if ip := net.ParseIP(upstream.Host); ip != nil && upstream.Port == listenPort && ip.Equal(net.ParseIP(listenIP)) {
		return fmt.Errorf("%w: %q", errStubOwnListenAddress, net.JoinHostPort(upstream.Host, itoa(upstream.Port)))
	}
	return nil
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}

func (s *StubServer) log() *slog.Logger {
	return s.logger
}

// closeBestEffort closes and logs failures at debug: cleanup paths must
// neither silently discard errors nor fail the operation over a close.
func (s *StubServer) closeBestEffort(ctx context.Context, closer io.Closer, object string) {
	if err := closer.Close(); err != nil {
		logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to close stub resource",
			Err:       err,
			ErrorCode: contracts.CodeStubClose,
			Attrs:     []slog.Attr{slog.String("object", object)},
		})
	}
}

// setDeadlineBestEffort applies a deadline and logs failures at debug.
func (s *StubServer) setDeadlineBestEffort(ctx context.Context, conn net.Conn, when time.Time, object string) {
	if err := conn.SetDeadline(when); err != nil {
		logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to set stub connection deadline",
			Err:       err,
			ErrorCode: contracts.CodeStubDeadline,
			Attrs:     []slog.Attr{slog.String("object", object)},
		})
	}
}

// stubCommandEnv forces the C locale for iproute2 helpers. Their diagnostics
// are classified by newStubCommandError from English wording, so a localized
// LANG/LC_* (for example Turkish) would otherwise silently leave every failure
// unclassified. Later entries win, so the forced values override inherited ones.
func stubCommandEnv(base []string) []string {
	if base == nil {
		base = os.Environ()
	}
	env := make([]string, 0, len(base)+3)
	for _, kv := range base {
		if strings.HasPrefix(kv, "LC_") || strings.HasPrefix(kv, "LANG=") || strings.HasPrefix(kv, "LANGUAGE=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "LC_ALL=C", "LANG=C", "LANGUAGE=C")
}

// runSudo executes one privileged helper command with a bounded timeout,
// mirroring the controller's existing sudo pattern (typed argv, no shell).
func (s *StubServer) runSudo(ctx context.Context, component, binary string, args ...string) (supervisor.Exit, error) {
	callCtx, cancel := context.WithTimeout(ctx, stubCommandTimeout)
	defer cancel()
	full := append([]string{binary}, args...)
	spec := supervisor.CommandSpec{Path: s.cfg.SudoPath, Args: full, Env: stubCommandEnv(s.cfg.Env), Component: component, Logger: s.log()}
	process, err := supervisor.Start(callCtx, spec, supervisor.DefaultGrace)
	if err != nil {
		return supervisor.Exit{}, fmt.Errorf("start stub helper %s: %w", component, err)
	}
	exit := process.Wait()
	if exit.Class != supervisor.ExitCode || exit.Code != 0 {
		return exit, newStubCommandError(component, exit)
	}
	return exit, nil
}

// Prepare creates the dummy interface and stub address idempotently: an
// existing interface/address is observed, never an error.
func (s *StubServer) Prepare(ctx context.Context) error {
	iface := dummyInterfaceName
	addr := s.Addr()
	if _, err := s.runSudo(ctx, "stub-iface-show", "/usr/sbin/ip", "link", "show", iface); err != nil {
		if !isMissingDevice(err) {
			return fmt.Errorf("%w: %w", errInspectStubInterface, err)
		}
		if _, err := s.runSudo(ctx, "stub-iface-add", "/usr/sbin/ip", "link", "add", iface, "type", "dummy"); err != nil {
			if !isMissingDevice(err) && !isAlreadyExists(err) {
				return fmt.Errorf("%w: %w", errCreateStubInterface, err)
			}
		}
	}
	show, err := s.runSudo(ctx, "stub-addr-show", "/usr/sbin/ip", "-o", "addr", "show", iface)
	if err != nil {
		return fmt.Errorf("%w: %w", errInspectStubAddress, err)
	}
	if !strings.Contains(show.Stdout, s.cfg.IP) {
		if _, err := s.runSudo(ctx, "stub-addr-add", "/usr/sbin/ip", "addr", "add", s.cfg.IP+"/32", "dev", iface); err != nil {
			if !isAlreadyExists(err) {
				return fmt.Errorf("%w: %w", errAssignStubAddress, err)
			}
		}
	}
	if _, err := s.runSudo(ctx, "stub-iface-up", "/usr/sbin/ip", "link", "set", iface, "up"); err != nil {
		return fmt.Errorf("%w: %w", errBringStubInterfaceUp, err)
	}
	logging.Emit(ctx, s.log(), slog.LevelInfo, logging.Record{
		Component: logging.ComponentStub,
		Action:    logging.EventStubNetworkReady,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Stub network interface ready",
		Attrs:     []slog.Attr{slog.Group("interface", slog.String("name", iface), slog.String("address", addr))},
	})
	return nil
}

// dummyInterfaceName is the sandbox-local interface carrying the stub
// address. Prepare creates it; Decommission removes it after transition.
const dummyInterfaceName = "dummy0"

func isMissingDevice(err error) bool {
	return errors.Is(err, errStubDeviceMissing)
}

// isMissingInterface also matches the delete-path wording ("Cannot find
// device") so teardown stays idempotent when the interface is already gone.
func isMissingInterface(err error) bool {
	return isMissingDevice(err) || errors.Is(err, errStubInterfaceMissing)
}

func isAlreadyExists(err error) bool {
	return errors.Is(err, errStubAlreadyExists)
}

// EnsureSteered converges resolv.conf on the HELD lease when one is active
// (bootstrap stub content, or Kresd content re-pinned by SteerTo), and
// establishes the stub lease when none exists. Re-asserting held bytes is
// idempotent in every phase (the installer allows Kresd reinstalls), so a
// heal can never downgrade across phases: the target always equals the
// held expectation.
func (s *StubServer) EnsureSteered(ctx context.Context) error {
	s.mu.Lock()
	leased, want := s.leased, s.leasedWant
	s.mu.Unlock()
	if !leased {
		if err := s.steerTo(ctx, s.cfg.IP); err != nil {
			return err
		}
		s.setLease(steeredResolvConf(s.cfg.IP))
		return nil
	}
	// Idempotent: skip the install when the file already holds the lease
	// (a redundant rewrite would move mtime and churn the installer).
	target := s.cfg.ResolvConfPath
	if current, err := os.ReadFile(filepath.Clean(target)); err == nil && string(current) == want {
		return nil
	}
	return s.installContent(ctx, want)
}

// installContent atomically installs exact bytes through the sudo installer
// and verifies by re-read. It is the single install path shared by
// steerTo (which adds skip-if-same and provenance logging around it).
func (s *StubServer) installContent(ctx context.Context, want string) error {
	target := s.cfg.ResolvConfPath
	var staged stagedResolverFile
	var err error
	if s.createStagedFile != nil {
		staged, err = s.createStagedFile(s.cfg.StagedDir, "wdns-resolv-")
	} else {
		staged, err = os.CreateTemp(s.cfg.StagedDir, "wdns-resolv-")
	}
	if err != nil {
		return fmt.Errorf("stage steered resolv.conf: %w", err)
	}
	stagedPath := staged.Name()
	defer func() {
		if err := os.Remove(stagedPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
				Component: logging.ComponentStub,
				Action:    logging.EventStubCleanupFailed,
				Outcome:   logging.OutcomeFailure,
				Message:   "Failed to remove staged resolv.conf file",
				Err:       err,
				ErrorCode: contracts.CodeStubCleanup,
				Attrs:     []slog.Attr{slog.Group("resolv", slog.String("path", stagedPath))},
			})
		}
	}()
	if _, err := staged.WriteString(want); err != nil {
		closeErr := staged.Close()
		return fmt.Errorf("write staged resolv.conf: %w", errors.Join(err, closeErr))
	}
	if err := staged.Chmod(0o644); err != nil {
		closeErr := staged.Close()
		return fmt.Errorf("chmod staged resolv.conf: %w", errors.Join(err, closeErr))
	}
	if err := staged.Close(); err != nil {
		return fmt.Errorf("close staged resolv.conf: %w", err)
	}
	if _, err := s.runSudo(ctx, "stub-resolv-install", s.cfg.ResolvInstaller, stagedPath, target); err != nil {
		return fmt.Errorf("install steered resolv.conf: %w", err)
	}
	installed, err := os.ReadFile(filepath.Clean(target))
	if err != nil || string(installed) != want {
		return fmt.Errorf("verify steered resolv.conf %q", target)
	}
	return nil
}

// SteerTo points system DNS at the given resolver IP using the same staged
// atomic install as bootstrap steering. Transition calls it with the Kresd
// loopback address after Kresd proves recursive resolution. It classifies
// (log-only) whatever it overwrites, then RE-PINS the lease on the new
// content instead of clearing it: ownership transfers to the Kresd phase,
// and the same VerifyLease machinery keeps enforcing the new expectation
// on every recovery tick. A post-transition external rewrite is therefore
// a phase violation with an attributed held/found pair, not silent drift.
func (s *StubServer) SteerTo(ctx context.Context, ip string) error {
	s.classifyPriorLease(ctx)
	if err := s.steerTo(ctx, ip); err != nil {
		return err
	}
	s.setLease(steeredResolvConf(ip))
	return nil
}

// VerifyLease reports whether the phase resolver lease still holds: the
// file must byte-match what the current phase installed (EnsureSteered for
// bootstrap, SteerTo re-pin for Kresd). A mismatch names the held and found
// nameservers so the external writer's imprint is attributed instead of
// cascading into wrong-DNS timeouts or silent steady-state drift. With no
// active lease (before EnsureSteered) there is nothing to verify and the
// result is nil.
func (s *StubServer) VerifyLease(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("verify stub resolver lease: %w", err)
	}
	target := s.cfg.ResolvConfPath
	s.mu.Lock()
	leased, want := s.leased, s.leasedWant
	s.mu.Unlock()
	if !leased {
		logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubResolvLeaseChecked,
			Status:    logging.StatusSkipped,
			Message:   "Resolver lease inactive",
			Attrs:     []slog.Attr{slog.Group("resolv", slog.String("path", target), slog.String("state", "inactive"))},
		})
		return nil
	}
	current, err := os.ReadFile(filepath.Clean(target))
	if err != nil {
		return fmt.Errorf("resolver lease unverifiable: read %q: %w", target, err)
	}
	if string(current) == want {
		return nil
	}
	return &resolverLeaseBrokenError{
		held:   summarizeResolvers(want),
		found:  summarizeResolvers(string(current)),
		target: target,
	}
}

// setLease records the exact installed content as the held lease.
func (s *StubServer) setLease(want string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leased = true
	s.leasedWant = want
}

// classifyPriorLease logs what the next SteerTo is about to overwrite: when
// the phase lease is active but broken, the found content is the
// external writer's imprint (normally warp-svc's connect snapshot) and is
// recorded for forensics before it is replaced. Log-only: transitions
// proceed regardless.
func (s *StubServer) classifyPriorLease(ctx context.Context) {
	target := s.cfg.ResolvConfPath
	s.mu.Lock()
	leased, want := s.leased, s.leasedWant
	s.mu.Unlock()
	if !leased {
		return
	}
	current, err := os.ReadFile(filepath.Clean(target))
	if err != nil {
		logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubResolvUnreadable,
			Outcome:   logging.OutcomeFailure,
			Message:   "Prior steered resolv.conf unreadable",
			Err:       err,
			Attrs:     []slog.Attr{slog.Group("resolv", slog.String("path", target))},
		})
		return
	}
	if string(current) == want {
		logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubResolvLeaseChecked,
			Outcome:   logging.OutcomeSuccess,
			Status:    logging.StatusUnchanged,
			Message:   "Prior resolver lease intact",
			Attrs:     []slog.Attr{slog.Group("resolv", slog.String("path", target), slog.String("state", "intact"))},
		})
		return
	}
	logging.Emit(ctx, s.log(), slog.LevelInfo, logging.Record{
		Component: logging.ComponentStub,
		Action:    logging.EventStubResolvLeaseBroken,
		Outcome:   logging.OutcomeFailure,
		Message:   "Prior resolver lease broken before overwrite",
		Attrs: []slog.Attr{
			slog.Group("resolv",
				slog.String("path", target),
				slog.String("held", summarizeResolvers(want)),
				slog.String("found", summarizeResolvers(string(current))),
			),
		},
	})
}

// summarizeResolvers extracts the nameserver addresses from resolver file
// content for lease errors and forensics. The full file carries no secrets
// (address lines only), but the summary keeps attribution one line.
func summarizeResolvers(content string) string {
	var servers []string
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "nameserver" {
			servers = append(servers, fields[1])
		}
	}
	if len(servers) == 0 {
		return "(no nameserver lines)"
	}
	return "nameserver " + strings.Join(servers, ",nameserver ")
}

func (s *StubServer) steerTo(ctx context.Context, ip string) error {
	target := s.cfg.ResolvConfPath
	want := steeredResolvConf(ip)
	current, err := os.ReadFile(filepath.Clean(target))
	if err == nil && string(current) == want {
		logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubResolvUnchanged,
			Outcome:   logging.OutcomeSuccess,
			Message:   "Steered resolv.conf unchanged",
			Attrs:     []slog.Attr{slog.Group("resolv", slog.String("path", target))},
		})
		return nil
	}
	if err != nil {
		logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubResolvUnreadable,
			Outcome:   logging.OutcomeFailure,
			Message:   "Resolver configuration file unreadable",
			Err:       err,
			ErrorCode: contracts.CodeStubReady,
			Attrs:     []slog.Attr{slog.Group("resolv", slog.String("path", target))},
		})
	}
	if err := s.installContent(ctx, want); err != nil {
		return err
	}
	// Provenance for the audit trail: resolv.conf is a symlink on many
	// hosts, so the log records which file was actually steered, not just
	// the configured link. Resolution is best-effort (the install already
	// verified); a failure keeps the configured path.
	resolved := target
	if canonical, err := filepath.EvalSymlinks(target); err == nil {
		resolved = canonical
	}
	logging.Emit(ctx, s.log(), slog.LevelInfo, logging.Record{
		Component: logging.ComponentStub,
		Action:    logging.EventStubResolvInstalled,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Steered resolv.conf installed",
		Attrs: []slog.Attr{
			slog.Group("resolv",
				slog.String("path", target),
				slog.String("resolved_path", resolved),
				slog.String("address", ip),
			),
		},
	})
	return nil
}

// Decommission stops the stub resolver and tears down the dummy interface
// it created. Transition calls it after system DNS moves to Kresd, so no
// bootstrap fallback remains. Unlike Stop (used by abort paths on a dying
// container), missing interface state is tolerated: teardown is idempotent.
func (s *StubServer) Decommission(ctx context.Context) error {
	if err := s.Stop(ctx); err != nil {
		return err
	}
	if _, err := s.runSudo(ctx, "stub-iface-del", "/usr/sbin/ip", "link", "del", dummyInterfaceName); err != nil {
		if !isMissingInterface(err) {
			return fmt.Errorf("delete stub interface: %w", err)
		}
	}
	return nil
}

// Start binds UDP+TCP and serves in the background. It returns once both
// listeners are up; use Probe to verify end-to-end forwarding. A
// configured Port 0 binds an ephemeral port (tests) and records it, so
// Addr stays accurate without a close-rebind race.
func (s *StubServer) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start stub resolver: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("stub resolver already started")
	}
	udp, tcp, port, err := bindStubPair(ctx, s.cfg.IP, s.cfg.Port)
	if err != nil {
		return err
	}
	s.cfg.Port = port
	s.udpConn = udp
	s.tcpLn = tcp
	s.started = true
	s.stopped = false
	lifeCtx, lifeCancel := context.WithCancel(ctx)
	s.lifeCancel = lifeCancel
	s.wg.Add(2)
	go s.serveUDP(lifeCtx)
	go s.serveTCP(lifeCtx)
	upstreams := make([]string, 0, len(s.cfg.Upstreams))
	for _, up := range s.cfg.Upstreams {
		upstreams = append(upstreams, net.JoinHostPort(up.Host, itoa(up.Port)))
	}
	logging.Emit(ctx, s.log(), slog.LevelInfo, logging.Record{
		Component: logging.ComponentStub,
		Action:    logging.EventStubStarted,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Stub DNS resolver started",
		Attrs: []slog.Attr{
			slog.Group("listener", slog.String("address", net.JoinHostPort(s.cfg.IP, itoa(s.cfg.Port)))),
			slog.Group("dns", slog.String("upstreams", strings.Join(upstreams, ","))),
		},
	})
	return nil
}

// bindStubPair binds UDP and TCP on one port. With port 0 the kernel picks
// an ephemeral port for UDP and TCP takes the same number, retrying as a
// pair so no close-rebind gap can hand the number away mid-bind.
func bindStubPair(ctx context.Context, ip string, port int) (*net.UDPConn, net.Listener, int, error) {
	listenTCP := func(ctx context.Context, addr string) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	}
	return bindStubPairWithTCP(ctx, ip, port, listenTCP)
}

func bindStubPairWithTCP(ctx context.Context, ip string, port int, listenTCP func(context.Context, string) (net.Listener, error)) (*net.UDPConn, net.Listener, int, error) {
	if port != 0 {
		udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ip, itoa(port)))
		if err != nil {
			return nil, nil, 0, fmt.Errorf("resolve stub UDP: %w", err)
		}
		udp, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("bind stub UDP: %w", err)
		}
		tcp, err := listenTCP(ctx, net.JoinHostPort(ip, itoa(port)))
		if err != nil {
			closeErr := udp.Close()
			return nil, nil, 0, fmt.Errorf("bind stub TCP: %w", errors.Join(err, closeErr))
		}
		return udp, tcp, port, nil
	}
	var lastErr error
	for range stubBindAttempts {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, fmt.Errorf("bind stub ephemeral pair: %w", err)
		}
		udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ip, "0"))
		if err != nil {
			return nil, nil, 0, fmt.Errorf("resolve stub UDP: %w", err)
		}
		udp, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			lastErr = err
			continue
		}
		// A UDPConn returned by ListenUDP has a *net.UDPAddr local address.
		boundAddr, _ := udp.LocalAddr().(*net.UDPAddr)
		tcp, err := listenTCP(ctx, net.JoinHostPort(ip, itoa(boundAddr.Port)))
		if err != nil {
			closeErr := udp.Close()
			lastErr = errors.Join(err, closeErr)
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, nil, 0, fmt.Errorf("bind stub ephemeral pair: %w", errors.Join(ctxErr, lastErr))
			}
			continue
		}
		return udp, tcp, boundAddr.Port, nil
	}
	return nil, nil, 0, fmt.Errorf("bind stub ephemeral pair: %w", lastErr)
}

// Stop closes listeners and tracked connections, then drains in-flight
// queries within the caller's context. It is idempotent.
func (s *StubServer) Stop(ctx context.Context) error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	udp, tcp := s.udpConn, s.tcpLn
	cancel := s.lifeCancel
	s.lifeCancel = nil
	s.udpConn = nil
	s.tcpLn = nil
	s.started = false
	tracked := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		tracked = append(tracked, conn)
	}
	for conn := range s.conns {
		delete(s.conns, conn)
	}
	s.mu.Unlock()
	if udp != nil {
		s.closeBestEffort(ctx, udp, "udp-listener")
	}
	if tcp != nil {
		s.closeBestEffort(ctx, tcp, "tcp-listener")
	}
	if cancel != nil {
		cancel()
	}
	for _, conn := range tracked {
		s.closeBestEffort(ctx, conn, "tracked-conn")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.wg.Wait()
	}()
	select {
	case <-done:
		logging.Emit(ctx, s.log(), slog.LevelInfo, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubStopped,
			Outcome:   logging.OutcomeSuccess,
			Message:   "Stub DNS resolver stopped",
			Attrs:     []slog.Attr{slog.Group("listener", slog.String("address", s.Addr()))},
		})
		return nil
	case <-ctx.Done():
		return fmt.Errorf("stop stub resolver: %w", ctx.Err())
	}
}

func (s *StubServer) closed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

const (
	stubRetryBaseDelay       = 10 * time.Millisecond
	stubRetryMaxDelay        = 5 * time.Second
	stubLoopWarnRepeatWindow = 5 * time.Minute
)

type stubAcceptLoopLimiter struct {
	delay     time.Duration
	lastErr   string
	lastLogAt time.Time
}

func (l *stubAcceptLoopLimiter) reset() {
	l.delay = 0
	l.lastErr = ""
	l.lastLogAt = time.Time{}
}

func (l *stubAcceptLoopLimiter) onError(now time.Time, err error) (delay time.Duration, shouldLog bool) {
	if l.delay <= 0 {
		l.delay = stubRetryBaseDelay
	} else {
		l.delay = min(l.delay*2, stubRetryMaxDelay)
	}
	msg := err.Error()
	if l.lastErr != msg || l.lastLogAt.IsZero() || now.Sub(l.lastLogAt) >= stubLoopWarnRepeatWindow {
		l.lastErr = msg
		l.lastLogAt = now
		shouldLog = true
	}
	return l.delay, shouldLog
}

func (s *StubServer) waitRetry(delay time.Duration) {
	s.waitRetryCtx(context.Background(), delay)
}

func (s *StubServer) waitRetryCtx(ctx context.Context, delay time.Duration) bool {
	if s.retryWait != nil {
		s.retryWait(delay)
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *StubServer) tryAcquire() bool {
	select {
	case s.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *StubServer) release() {
	<-s.sem
}

func (s *StubServer) serveUDP(ctx context.Context) {
	defer s.wg.Done()
	buf := make([]byte, stubMaxDatagramBytes)
	var limiter stubAcceptLoopLimiter
	for {
		packetConn, ok := s.udpPacketConn()
		if !ok {
			return
		}
		n, addr, err := packetConn.ReadFromUDP(buf)
		if err != nil {
			if s.closed() || ctx.Err() != nil {
				return
			}
			delay, shouldLog := limiter.onError(time.Now(), err)
			if shouldLog {
				logging.Emit(ctx, s.log(), slog.LevelWarn, logging.Record{
					Component: logging.ComponentStub,
					Action:    logging.EventStubReadFailed,
					Outcome:   logging.OutcomeFailure,
					Message:   "Stub UDP read failed",
					Err:       err,
					Attrs:     []slog.Attr{slog.Group("dns", slog.String("protocol", "udp"))},
				})
			}
			if !s.waitRetryCtx(ctx, delay) {
				return
			}
			continue
		}
		limiter.reset()
		if !s.tryAcquire() {
			logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
				Component: logging.ComponentStub,
				Action:    logging.EventStubOverloaded,
				Outcome:   logging.OutcomeFailure,
				Message:   "Stub resolver connection dropped due to load limit",
				Attrs:     []slog.Attr{slog.Group("dns", slog.String("protocol", "udp"))},
			})
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.release()
			s.handleDatagram(ctx, packetConn, pkt, addr)
		}()
	}
}

func (s *StubServer) udpPacketConn() (*net.UDPConn, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.udpConn == nil {
		return nil, false
	}
	return s.udpConn, true
}

func (s *StubServer) handleDatagram(ctx context.Context, conn net.PacketConn, pkt []byte, addr net.Addr) {
	callCtx, cancel := context.WithTimeout(ctx, s.queryBudget())
	defer cancel()
	resp, upstream, err := s.forward(callCtx, pkt)
	if err != nil {
		if s.closed() || errors.Is(err, context.Canceled) {
			return
		}
		if s.noteUpstreamFailure() {
			logging.Emit(ctx, s.log(), slog.LevelWarn, logging.Record{
				Component: logging.ComponentStub,
				Action:    logging.EventStubQueryFailed,
				Outcome:   logging.OutcomeFailure,
				Message:   "Stub DNS query forwarding failed",
				Err:       err,
				Attrs:     []slog.Attr{slog.Group("dns", slog.String("protocol", "udp"))},
			})
		}
		return
	}
	if _, err := conn.WriteTo(resp, addr); err != nil {
		if s.closed() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			return
		}
		logging.Emit(ctx, s.log(), slog.LevelWarn, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubReplyFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to write stub DNS reply",
			Err:       err,
			Attrs:     []slog.Attr{slog.Group("dns", slog.String("protocol", "udp"))},
		})
		return
	}
	if detail, ok := s.noteUpstreamSuccess(); ok {
		logging.Emit(ctx, s.log(), slog.LevelInfo, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubUpstreamRecovered,
			Outcome:   logging.OutcomeSuccess,
			Message:   "Stub upstream recovered",
			Attrs: []slog.Attr{
				slog.Group("dns", slog.String("protocol", "udp")),
				slog.Group("recovery", slog.String("summary", detail)),
			},
		})
	}
	logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
		Component: logging.ComponentStub,
		Action:    logging.EventStubQueryCompleted,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Stub DNS query completed",
		Attrs: []slog.Attr{
			slog.Group("dns",
				slog.String("protocol", "udp"),
				slog.String("upstream", upstream),
				slog.Int("rcode", rcodeOf(resp)),
			),
		},
	})
}

func (s *StubServer) serveTCP(ctx context.Context) {
	defer s.wg.Done()
	var limiter stubAcceptLoopLimiter
	for {
		listener, ok := s.tcpListener()
		if !ok {
			return
		}
		conn, err := listener.Accept()
		if err != nil {
			if s.closed() || ctx.Err() != nil {
				return
			}
			delay, shouldLog := limiter.onError(time.Now(), err)
			if shouldLog {
				logging.Emit(ctx, s.log(), slog.LevelWarn, logging.Record{
					Component: logging.ComponentStub,
					Action:    logging.EventStubAcceptFailed,
					Outcome:   logging.OutcomeFailure,
					Message:   "Stub TCP accept failed",
					Err:       err,
					Attrs:     []slog.Attr{slog.Group("dns", slog.String("protocol", "tcp"))},
				})
			}
			if !s.waitRetryCtx(ctx, delay) {
				return
			}
			continue
		}
		limiter.reset()
		if !s.tryAcquire() {
			s.closeBestEffort(ctx, conn, "overloaded-conn")
			dnsAttrs := []slog.Attr{slog.String("protocol", "tcp")}
			if remote := conn.RemoteAddr(); remote != nil {
				dnsAttrs = append(dnsAttrs, slog.String("client", remote.String()))
			}
			logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
				Component: logging.ComponentStub,
				Action:    logging.EventStubOverloaded,
				Outcome:   logging.OutcomeFailure,
				Message:   "Stub resolver connection dropped due to load limit",
				Attrs:     []slog.Attr{{Key: "dns", Value: slog.GroupValue(dnsAttrs...)}},
			})
			continue
		}
		s.track(conn)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.release()
			defer s.untrack(conn)
			s.handleStream(ctx, conn)
		}()
	}
}

func (s *StubServer) tcpListener() (net.Listener, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.tcpLn == nil {
		return nil, false
	}
	return s.tcpLn, true
}

func (s *StubServer) track(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		s.conns[conn] = struct{}{}
	}
}

func (s *StubServer) untrack(conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, conn)
}

func (s *StubServer) handleStream(ctx context.Context, conn net.Conn) {
	defer s.closeBestEffort(ctx, conn, "stream-conn")
	remote := "unknown"
	if addr := conn.RemoteAddr(); addr != nil {
		remote = addr.String()
	}
	s.setDeadlineBestEffort(ctx, conn, time.Now().Add(stubConnIdleTimeout), "stream")
	header := make([]byte, 2)
	if err := readExactly(conn, header); err != nil {
		return
	}
	length := binary.BigEndian.Uint16(header)
	if length == 0 || length > stubMaxDatagramBytes {
		logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubOversized,
			Outcome:   logging.OutcomeFailure,
			Message:   "Stub TCP query exceeded maximum frame size",
			Attrs:     []slog.Attr{slog.Group("dns", slog.String("protocol", "tcp"), slog.Int("bytes", int(length)))},
		})
		return
	}
	pkt := make([]byte, length)
	if err := readExactly(conn, pkt); err != nil {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, s.queryBudget())
	defer cancel()
	resp, upstream, err := s.forward(callCtx, pkt)
	if err != nil {
		if s.closed() || errors.Is(err, context.Canceled) {
			return
		}
		if s.noteUpstreamFailure() {
			logging.Emit(ctx, s.log(), slog.LevelWarn, logging.Record{
				Component: logging.ComponentStub,
				Action:    logging.EventStubQueryFailed,
				Outcome:   logging.OutcomeFailure,
				Message:   "Stub DNS query forwarding failed",
				Err:       err,
				Attrs:     []slog.Attr{slog.Group("dns", slog.String("protocol", "tcp"))},
			})
		}
		return
	}
	s.setDeadlineBestEffort(ctx, conn, time.Now().Add(stubConnIdleTimeout), "stream-reply")
	out := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(out, uint16(len(resp)&0xFFFF))
	copy(out[2:], resp)
	if _, err := conn.Write(out); err != nil {
		if s.closed() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			return
		}
		logging.Emit(ctx, s.log(), slog.LevelWarn, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubReplyFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to write stub DNS reply",
			Err:       err,
			Attrs:     []slog.Attr{slog.Group("dns", slog.String("protocol", "tcp"))},
		})
		return
	}
	if detail, ok := s.noteUpstreamSuccess(); ok {
		logging.Emit(ctx, s.log(), slog.LevelInfo, logging.Record{
			Component: logging.ComponentStub,
			Action:    logging.EventStubUpstreamRecovered,
			Outcome:   logging.OutcomeSuccess,
			Message:   "Stub upstream recovered",
			Attrs: []slog.Attr{
				slog.Group("dns", slog.String("protocol", "tcp")),
				slog.Group("recovery", slog.String("summary", detail)),
			},
		})
	}
	logging.Emit(ctx, s.log(), slog.LevelDebug, logging.Record{
		Component: logging.ComponentStub,
		Action:    logging.EventStubQueryCompleted,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Stub DNS query completed",
		Attrs: []slog.Attr{
			slog.Group("dns",
				slog.String("protocol", "tcp"),
				slog.String("client", remote),
				slog.String("upstream", upstream),
				slog.Int("rcode", rcodeOf(resp)),
			),
		},
	})
}

func readExactly(conn net.Conn, buf []byte) error {
	for len(buf) > 0 {
		n, err := conn.Read(buf)
		if err != nil {
			return fmt.Errorf("read DNS TCP frame: %w", err)
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
		buf = buf[n:]
	}
	return nil
}

// queryBudget bounds one client query end to end: every upstream gets a
// full UpstreamTimeout attempt across both UDP and TCP fallback, so failover
// can never starve behind an already-consumed shared deadline.
func (s *StubServer) queryBudget() time.Duration {
	s.mu.Lock()
	upstreamCount := len(s.cfg.Upstreams)
	s.mu.Unlock()
	return s.cfg.UpstreamTimeout * time.Duration(2*upstreamCount+1)
}

// forward relays one query over UDP first (matching warp-svc's captive-portal
// nftables rules, which allow UDP/53 but drop TCP/53) and falls back to TCP
// if the UDP response is truncated (TC=1) or UDP forwarding fails.
func (s *StubServer) forward(ctx context.Context, pkt []byte) ([]byte, string, error) {
	if resp, blocked := s.blockedResponse(pkt); blocked {
		return resp, "blocked", nil
	}
	resp, upstream, err := s.forwardUDP(ctx, pkt)
	if err == nil {
		if len(resp) >= 4 && (resp[2]&0x02) != 0 {
			if tcpResp, tcpUpstream, tcpErr := s.forwardTCP(ctx, pkt); tcpErr == nil {
				return tcpResp, tcpUpstream, nil
			}
		}
		return resp, upstream, nil
	}
	if tcpResp, tcpUpstream, tcpErr := s.forwardTCP(ctx, pkt); tcpErr == nil {
		return tcpResp, tcpUpstream, nil
	}
	return nil, "", err
}

func (s *StubServer) blockedResponse(pkt []byte) ([]byte, bool) {
	if len(s.cfg.BlockedDomains) == 0 {
		return nil, false
	}
	qname, qEnd, ok := parseStubQuestion(pkt)
	if !ok {
		return nil, false
	}
	for _, raw := range s.cfg.BlockedDomains {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if domain == "" {
			continue
		}
		if qname == domain || strings.HasSuffix(qname, "."+domain) {
			return buildStubNXDOMAIN(pkt, qEnd), true
		}
	}
	return nil, false
}

func parseStubQuestion(pkt []byte) (string, int, bool) {
	header, ok := canaryBytes(pkt, 0, 12)
	if !ok || binary.BigEndian.Uint16(header[4:6]) == 0 {
		return "", 0, false
	}
	rest := bytes.NewReader(pkt[min(12, len(pkt)):])
	var labels []string
	for {
		size, err := rest.ReadByte()
		if err != nil || size&0xC0 != 0 {
			return "", 0, false
		}
		if size == 0 {
			break
		}
		label := make([]byte, size)
		if _, err := io.ReadFull(rest, label); err != nil {
			return "", 0, false
		}
		labels = append(labels, strings.ToLower(string(label)))
	}
	var qtypeClass [4]byte
	if _, err := io.ReadFull(rest, qtypeClass[:]); err != nil {
		return "", 0, false
	}
	return strings.Join(labels, "."), len(pkt) - rest.Len(), true
}

func buildStubNXDOMAIN(pkt []byte, qEnd int) []byte {
	resp := make([]byte, qEnd)
	copy(resp, pkt[:qEnd])
	resp[2] = (pkt[2] & 0x01) | 0x80 // QR=1, preserve RD
	resp[3] = 0x83                   // RA=1, RCODE=3 (NXDOMAIN)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func (s *StubServer) upstreamsSnapshot() []StubUpstream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.cfg.Upstreams)
}

func (s *StubServer) forwardWithUpstreams(ctx context.Context, exchange func(context.Context, string) ([]byte, error)) ([]byte, string, error) {
	var lastErr error
	snapshot := s.upstreamsSnapshot()
	retargeted := false
	for i := 0; i < len(snapshot); i++ {
		up := snapshot[i]
		attempt, cancel := context.WithTimeout(ctx, s.cfg.UpstreamTimeout)
		target := net.JoinHostPort(up.Host, itoa(up.Port))
		resp, err := exchange(attempt, target)
		cancel()
		if err == nil {
			return resp, target, nil
		}
		lastErr = err
		if !retargeted && ctx.Err() == nil {
			if latest := s.upstreamsSnapshot(); !slices.Equal(latest, snapshot) {
				retargeted = true
				snapshot = latest
				i = -1
			}
		}
	}
	if lastErr == nil {
		lastErr = errNoStubUpstreams
	}
	return nil, "", fmt.Errorf("%w: %w", errForwardStubQuery, lastErr)
}

// forwardUDP relays one query over UDP to the first answering upstream.
// Upstreams are tried in order with a fresh per-attempt timeout, refreshing
// once if RetargetUpstream updates the target while an attempt is in flight.
func (s *StubServer) forwardUDP(ctx context.Context, pkt []byte) ([]byte, string, error) {
	return s.forwardWithUpstreams(ctx, func(attempt context.Context, target string) ([]byte, error) {
		dialer := net.Dialer{}
		conn, err := dialer.DialContext(attempt, "udp", target)
		if err != nil {
			return nil, fmt.Errorf("dial DNS UDP upstream: %w", err)
		}
		defer func() { s.closeBestEffort(attempt, conn, "upstream-udp-conn") }()
		return exchangeUDP(attempt, conn, pkt)
	})
}

func exchangeUDP(ctx context.Context, conn net.Conn, pkt []byte) ([]byte, error) {
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set DNS UDP deadline: %w", err)
		}
	}
	if _, err := conn.Write(pkt); err != nil {
		return nil, fmt.Errorf("write DNS UDP query: %w", err)
	}
	buf := make([]byte, stubMaxDatagramBytes)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read DNS UDP response: %w", err)
	}
	if n == 0 {
		return nil, errors.New("empty upstream udp response")
	}
	return buf[:n], nil
}

// forwardTCP relays one query over TCP to the first answering upstream.
// Upstreams are tried in order with a fresh per-attempt timeout, refreshing
// once if RetargetUpstream updates the target while an attempt is in flight.
func (s *StubServer) forwardTCP(ctx context.Context, pkt []byte) ([]byte, string, error) {
	return s.forwardWithUpstreams(ctx, func(attempt context.Context, target string) ([]byte, error) {
		dialer := net.Dialer{}
		conn, err := dialer.DialContext(attempt, "tcp", target)
		if err != nil {
			return nil, fmt.Errorf("dial DNS TCP upstream: %w", err)
		}
		defer func() { s.closeBestEffort(attempt, conn, "upstream-conn") }()
		return exchangeTCP(attempt, conn, pkt)
	})
}

func exchangeTCP(ctx context.Context, conn net.Conn, pkt []byte) ([]byte, error) {
	deadline, ok := ctx.Deadline()
	if ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set DNS TCP deadline: %w", err)
		}
	}
	out := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(out, uint16(len(pkt)&0xFFFF))
	copy(out[2:], pkt)
	if _, err := conn.Write(out); err != nil {
		return nil, fmt.Errorf("write DNS TCP query: %w", err)
	}
	header := make([]byte, 2)
	if err := readExactly(conn, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint16(header)
	if length == 0 || length > stubMaxDatagramBytes {
		return nil, fmt.Errorf("upstream oversize response %d", length)
	}
	resp := make([]byte, length)
	if err := readExactly(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// Probe sends one real query through the stub and requires a NOERROR
// answer with a matching transaction ID. It proves the full steered path
// (stub socket plus public upstream reachability) before warp-svc starts.
func (s *StubServer) Probe(ctx context.Context) error {
	callCtx, cancel := context.WithTimeout(ctx, s.cfg.ProbeTimeout)
	defer cancel()
	txid, err := randomTxIDFrom(s.probeEntropy)
	if err != nil {
		return fmt.Errorf("probe stub resolver: %w", err)
	}
	pkt := buildQuery(txid, "cloudflareportal.com")
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(callCtx, "udp", s.Addr())
	if err != nil {
		return fmt.Errorf("probe stub resolver dial: %w", err)
	}
	defer func() { s.closeBestEffort(ctx, conn, "probe-conn") }()
	stop := context.AfterFunc(callCtx, func() {
		s.setDeadlineBestEffort(ctx, conn, time.Now(), "probe-conn")
	})
	defer stop()
	start := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		return fmt.Errorf("probe stub resolver write: %w", errors.Join(callCtx.Err(), err))
	}
	resp := make([]byte, stubMaxDatagramBytes)
	n, err := conn.Read(resp)
	if err := errors.Join(callCtx.Err(), err); err != nil {
		return fmt.Errorf("probe stub resolver read: %w", err)
	}
	if err := checkStubProbeResponse(resp[:n], txid); err != nil {
		return err
	}
	logging.Emit(ctx, s.log(), slog.LevelInfo, logging.Record{
		Component: logging.ComponentStub,
		Action:    logging.EventStubReady,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Stub DNS resolver ready",
		Attrs: []slog.Attr{
			slog.Group("listener", slog.String("address", s.Addr())),
			slog.Group("probe", slog.String("status", "passed"), slog.Int64("duration_ms", time.Since(start).Milliseconds())),
		},
	})
	return nil
}

func randomTxIDFrom(reader io.Reader) (uint16, error) {
	var raw [2]byte
	if _, err := io.ReadFull(reader, raw[:]); err != nil {
		return 0, fmt.Errorf("read DNS transaction ID: %w", err)
	}
	return binary.BigEndian.Uint16(raw[:]), nil
}

// checkStubProbeResponse accepts a NOERROR answer to the probe query: same
// transaction, QR set, one question and at least one answer record.
func checkStubProbeResponse(resp []byte, txid uint16) error {
	if len(resp) <= 12 || binary.BigEndian.Uint16(resp[:2]) != txid ||
		binary.BigEndian.Uint16(resp[2:4])&0x8000 == 0 ||
		binary.BigEndian.Uint16(resp[4:6]) != 1 ||
		binary.BigEndian.Uint16(resp[6:8]) == 0 {
		return errors.New("probe stub resolver: malformed or mismatched response")
	}
	if rcodeOf(resp) != 0 {
		return &stubProbeRcodeError{rcode: rcodeOf(resp)}
	}
	return nil
}

// buildQuery renders a minimal recursive A query for name.
func buildQuery(txid uint16, name string) []byte {
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[:2], txid)
	binary.BigEndian.PutUint16(header[2:4], 0x0100)
	binary.BigEndian.PutUint16(header[4:6], 1)
	pkt := append([]byte(nil), header...)
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			continue
		}
		label = label[:min(len(label), 63)]
		pkt = append(pkt, byte(len(label)&0x3F))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[:2], 1)
	binary.BigEndian.PutUint16(tail[2:], 1)
	return append(pkt, tail...)
}

// parseQueryName extracts the question name best-effort for log fields.
// It never influences forwarding and never fails the query.
func parseQueryName(pkt []byte) string {
	if len(pkt) < 14 {
		return "<short>"
	}
	labels := make([]string, 0, 4)
	i := 12
	for i < len(pkt) && pkt[i] != 0 {
		length := int(pkt[i])
		i++
		if length == 0 || length > 63 || i+length > len(pkt) || len(labels) > 32 {
			return "<unparsable>"
		}
		labels = append(labels, string(pkt[i:i+length]))
		i += length
	}
	if len(labels) == 0 {
		return "<empty>"
	}
	return strings.Join(labels, ".")
}

func rcodeOf(resp []byte) int {
	if len(resp) < 4 {
		return -1
	}
	return int(binary.BigEndian.Uint16(resp[2:4]) & 0x000F)
}
