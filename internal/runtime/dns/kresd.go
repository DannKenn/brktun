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
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	appconfig "github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/health"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/netpath"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

const (
	DefaultKresdPath        = "/usr/bin/knot-resolver"
	DefaultKresdConfigPath  = "/etc/knot-resolver/config.yaml"
	FallbackKresdConfigPath = "/usr/share/brktun/defaults/knot/config.yaml"
	DefaultKresdAddress     = "127.0.0.1:53"
)

type KresdConfig struct {
	Executable string
	ConfigPath string
	Address    string
	Env        []string
	Dir        string
	Grace      time.Duration
	Timeout    time.Duration
	Poll       time.Duration
	Logger     *slog.Logger
	// WorkerLogFile, when set (KNOT_WORKER_LOG_FILE), captures kresd
	// worker stdout that the manager otherwise discards
	// (stdout_logfile=NONE is hardcoded upstream). Empty disables.
	WorkerLogFile string
	// SupervisorLogFile, when set (KNOT_SUPERVISOR_LOG_FILE), redirects
	// the supervisor log off /dev/null to the bounded W1 path so worker
	// exits land WITH cause. Empty disables.
	SupervisorLogFile string
	// ListenInterfaces, when set (KNOT_LISTEN_INTERFACES), configures the
	// non-loopback interface names kresd listens on (or ["all"] for all up
	// external interfaces except loopback and tunnel devices). Empty
	// defaults to kresdDefaultRouteDevice ("eth0") with runtime fallback to
	// discovered external interfaces.
	ListenInterfaces []string
	// LocalDNS, LocalDomains, and LocalCIDRs configure local domain and
	// RFC1918 reverse-zone forwarding in the rendered runtime Kresd config.
	LocalDNS       []string
	LocalDomains   []string
	LocalCIDRs     []string
	BlockedDomains []string
}

type KresdBoundary interface {
	Done() <-chan struct{}
	Stop(ctx context.Context) error
	Ready(ctx context.Context) error
	LocalDNS(ctx context.Context) error
	ExternalDNS(ctx context.Context) error
}

type KresdStarter interface {
	StartKresd(ctx context.Context) (KresdBoundary, error)
}

type KresdStarterFunc func(context.Context) (KresdBoundary, error)

func (f KresdStarterFunc) StartKresd(ctx context.Context) (KresdBoundary, error) { return f(ctx) }

type Kresd struct {
	process           *supervisor.Process
	config            KresdConfig
	runtimeConfigPath string
}

func (c KresdConfig) Normalized() KresdConfig {
	return c.normalized()
}

func NewTestKresd(p *supervisor.Process) *Kresd {
	return &Kresd{process: p}
}

func (k *Kresd) SetConfig(cfg KresdConfig) {
	k.config = cfg
}

func (c KresdConfig) normalized() KresdConfig {
	if c.Executable == "" {
		c.Executable = DefaultKresdPath
	}
	if c.ConfigPath == "" {
		c.ConfigPath = DefaultKresdConfigPath
	}
	if c.Address == "" {
		c.Address = DefaultKresdAddress
	}
	if c.Env == nil {
		c.Env = os.Environ()
	}
	if c.Dir == "" {
		c.Dir = "/"
	}
	if c.Grace <= 0 {
		c.Grace = supervisor.DefaultGrace
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if c.Poll <= 0 {
		c.Poll = 25 * time.Millisecond
	}
	return c
}

func (c KresdConfig) spec() supervisor.CommandSpec {
	c = c.normalized()
	return supervisor.CommandSpec{Path: c.Executable, Args: []string{"-c", c.ConfigPath}, Env: c.Env, Dir: c.Dir, Component: "kresd", Logger: c.Logger}
}

func StartKresd(ctx context.Context, config KresdConfig) (*Kresd, error) {
	return startKresd(ctx, config, cleanupStaleKresdProcesses, supervisorTemplatePath)
}

func startKresd(ctx context.Context, config KresdConfig, cleanup func() error, templatePath string) (result *Kresd, startErr error) {
	if err := appconfig.ValidateKnotWorkerLogFile(config.WorkerLogFile); err != nil {
		return nil, fmt.Errorf("validate kresd worker log: %w", err)
	}
	if err := appconfig.ValidateKnotSupervisorLogFile(config.SupervisorLogFile); err != nil {
		return nil, fmt.Errorf("validate kresd supervisor log: %w", err)
	}
	if config.WorkerLogFile != "" {
		config.WorkerLogFile = appconfig.KnotWorkerLogFilePath
	}
	if config.SupervisorLogFile != "" {
		config.SupervisorLogFile = appconfig.KnotSupervisorLogFilePath
	}
	if err := cleanup(); err != nil {
		return nil, fmt.Errorf("clean stale Kresd processes: %w", err)
	}
	if ctx == nil {
		return nil, errors.New("nil Kresd context")
	}
	config = config.normalized()
	config.ConfigPath = ResolveKresdConfigPath(config.ConfigPath)
	if _, err := os.Stat(config.ConfigPath); err != nil {
		return nil, fmt.Errorf("inspect Kresd config %q: %w", config.ConfigPath, err)
	}
	sourcePath := config.ConfigPath
	renderedPath, err := adaptKresdConfigForRuntime(ctx, sourcePath, config, net.Interfaces)
	if err != nil {
		return nil, fmt.Errorf("%w interfaces: %w", errAdaptKresdConfig, err)
	}
	var runtimePath string
	if renderedPath != sourcePath {
		runtimePath = renderedPath
	}
	defer func() {
		if startErr != nil {
			startErr = errors.Join(startErr, removeKresdRuntimeConfig(runtimePath))
		}
	}()
	config.ConfigPath = renderedPath
	if config.WorkerLogFile != "" {
		if err := enableKresdWorkerLog(config.WorkerLogFile, templatePath); err != nil {
			return nil, fmt.Errorf("%w: %w", errEnableKresdWorkerLog, err)
		}
	}
	if config.SupervisorLogFile != "" {
		if err := ensureSupervisorLogCaptureAt(templatePath); err != nil {
			return nil, fmt.Errorf("%w: %w", errEnableSupervisorLogCapture, err)
		}
	}
	process, err := supervisor.Start(ctx, config.spec(), config.Grace)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errStartKresd, err)
	}
	k := &Kresd{process: process, config: config, runtimeConfigPath: runtimePath}
	if err := k.Ready(ctx); err != nil {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), config.Grace)
		stopErr := process.StopWithClass(stopCtx, config.Grace, supervisor.ExitCanceled)
		cancel()
		return nil, kresdReadinessFailure(err, stopErr)
	}
	return k, nil
}

func kresdReadinessFailure(readinessErr, stopErr error) error {
	if stopErr != nil && !errors.Is(stopErr, supervisor.ErrAlreadyStopped) {
		return errors.Join(fmt.Errorf("Kresd readiness: %w", readinessErr), fmt.Errorf("%w after readiness failure: %w", errStopKresd, stopErr))
	}
	return fmt.Errorf("Kresd readiness: %w", readinessErr)
}

// supervisorTemplatePath is the manager-owned template rendering
// supervisord.conf. The image build grants the service user write access;
// the manager regenerates the live config from it on every start.
const supervisorTemplatePath = "/usr/lib/python3/dist-packages/knot_resolver/controller/supervisord/supervisord.conf.j2"

// supervisorTemplateMode is the packaged template's mode: it is a system file
// that must stay world-readable.
const supervisorTemplateMode os.FileMode = 0o644

// enableKresdWorkerLog points the [program:kresd] stdout capture at the
// canonical worker log destination with bounded rotation.
func enableKresdWorkerLog(path, templatePath string) error {
	if err := appconfig.ValidateKnotWorkerLogFile(path); err != nil {
		return fmt.Errorf("validate kresd worker log: %w", err)
	}
	if path == "" {
		return nil
	}
	return enableKresdWorkerLogAt(templatePath, os.WriteFile)
}

func enableKresdWorkerLogAt(templatePath string, write func(string, []byte, os.FileMode) error) error {
	content, err := os.ReadFile(filepath.Clean(templatePath))
	if err != nil {
		return fmt.Errorf("%w: %w", errReadSupervisorTemplate, err)
	}
	patched, err := patchSupervisordTemplate(string(content), appconfig.KnotWorkerLogFilePath)
	if err != nil {
		return err
	}
	if err := write(filepath.Clean(templatePath), []byte(patched), supervisorTemplateMode); err != nil {
		return fmt.Errorf("%w: %w", errWriteSupervisorTemplate, err)
	}
	return nil
}

func ensureSupervisorLogCaptureAt(templatePath string) error {
	return ensureSupervisorLogCaptureWith(templatePath, os.WriteFile)
}

func ensureSupervisorLogCaptureWith(templatePath string, write func(string, []byte, os.FileMode) error) error {
	content, err := os.ReadFile(filepath.Clean(templatePath))
	if err != nil {
		return fmt.Errorf("%w: %w", errReadSupervisorTemplate, err)
	}
	patched, err := patchSupervisordLogfile(string(content), appconfig.KnotSupervisorLogFilePath)
	if err != nil {
		return err
	}
	if patched == string(content) {
		return nil
	}
	if err := write(filepath.Clean(templatePath), []byte(patched), supervisorTemplateMode); err != nil {
		return fmt.Errorf("%w: %w", errWriteSupervisorTemplate, err)
	}
	return nil
}

// patchSupervisordLogfile redirects the [supervisord] logfile to path with
// bounded rotation. Destination lines match by key (whatever the current
// value: /dev/null pristine, path on re-runs), so repeated application is
// a fixed point. Bare `logfile` keys only exist under [supervisord];
// program sections use stdout/stderr_logfile and are untouched.
func patchSupervisordLogfile(content, path string) (string, error) {
	if err := appconfig.ValidateKnotSupervisorLogFile(path); err != nil {
		return "", fmt.Errorf("validate kresd supervisor log: %w", err)
	}
	if path == "" {
		return content, nil
	}
	lines := strings.Split(content, "\n")
	var sawFile, sawBytes, sawBackups bool
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		switch {
		case strings.HasPrefix(trimmed, "logfile ="):
			lines[i] = indent + "logfile = " + appconfig.KnotSupervisorLogFilePath
			sawFile = true
		case strings.HasPrefix(trimmed, "logfile_maxbytes ="):
			lines[i] = indent + "logfile_maxbytes = 10MB"
			sawBytes = true
		case strings.HasPrefix(trimmed, "logfile_backups ="):
			lines[i] = indent + "logfile_backups = 3"
			sawBackups = true
		}
	}
	if !sawFile || !sawBytes {
		return "", errors.New("supervisor template has no logfile/logfile_maxbytes lines (upstream layout changed?)")
	}
	out := strings.Join(lines, "\n")
	if !sawBackups {
		out = strings.Replace(out, "logfile_maxbytes = 10MB", "logfile_maxbytes = 10MB\nlogfile_backups = 3", 1)
	}
	return out, nil
}

// supervisorTailBytes caps the death-evidence attached to recovery events.
const supervisorTailBytes = 2048

func readSupervisorTailFrom(path string) string {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return ""
	}
	return string(data[max(0, len(data)-supervisorTailBytes):])
}

// attachSupervisorTail appends bounded supervisor-log evidence to a death
// event Detail. Empty evidence leaves the Detail untouched (deterministic
// in environments without capture).
func AttachSupervisorTail(detail string) string {
	return attachSupervisorTailFrom(detail, appconfig.KnotSupervisorLogFilePath)
}

func attachSupervisorTailFrom(detail, path string) string {
	tail := readSupervisorTailFrom(path)
	if tail == "" {
		return detail
	}
	return detail + "\nsupervisor.tail: " + tail
}

func patchSupervisordTemplate(content, path string) (string, error) {
	if err := appconfig.ValidateKnotWorkerLogFile(path); err != nil {
		return "", fmt.Errorf("validate kresd worker log: %w", err)
	}
	if path == "" {
		return content, nil
	}
	lines := strings.Split(content, "\n")
	inKresd := false
	done := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[program:") {
			inKresd = trimmed == "[program:kresd]"
			continue
		}
		if inKresd && !done && strings.HasPrefix(trimmed, "stdout_logfile=") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			lines[i] = indent + "stdout_logfile=" + appconfig.KnotWorkerLogFilePath + "\n" +
				indent + "stdout_logfile_maxbytes=50MB\n" +
				indent + "stdout_logfile_backups=3"
			done = true
		}
	}
	if !done {
		return "", errors.New("supervisor template has no [program:kresd] stdout_logfile line (upstream layout changed?)")
	}
	return strings.Join(lines, "\n"), nil
}

// kresdDefaultRouteDevice is the template interface placeholder in
// knot/config.yaml and the backward-compatible default for
// KNOT_LISTEN_INTERFACES when no explicit interface list or "all" mode
// is configured. Never a literal LAN IP and never the wildcard 0.0.0.0
// (wildcard :53 collides with the stub's specific-IP :53 — bind EADDRINUSE).
const kresdDefaultRouteDevice = appconfig.DefaultKnotListenInterface

// adaptKresdConfigInterfaces renders a private runtime copy only when interface
// names need adaptation. Operator configuration may be mounted read-only.
func adaptKresdConfigInterfaces(configPath string) (string, error) {
	return adaptKresdConfigInterfacesFor(configPath, nil, nil)
}

func adaptKresdConfigInterfacesFor(configPath string, configured, env []string) (string, error) {
	return adaptKresdConfigForRuntime(context.Background(), configPath, KresdConfig{
		ConfigPath:       configPath,
		ListenInterfaces: configured,
		Env:              env,
	}, net.Interfaces)
}

func adaptKresdConfigForRuntime(ctx context.Context, configPath string, cfg KresdConfig, listInterfaces func() ([]net.Interface, error)) (string, error) {
	target, err := normalizeKresdListenInterfaces(cfg.ListenInterfaces, cfg.Env)
	if err != nil {
		return "", err
	}
	localDomains, localCIDRs, localDNS, err := normalizeKresdLocalForwarding(cfg.LocalDomains, cfg.LocalCIDRs, cfg.LocalDNS, cfg.Env)
	if err != nil {
		return "", err
	}
	if len(localDNS) > 0 && cfg.Logger != nil {
		_, warnings := appconfig.DeriveReverseZones(localCIDRs)
		for _, warning := range warnings {
			logging.Emit(ctx, cfg.Logger, slog.LevelWarn, logging.Record{
				Component: logging.ComponentKresd,
				Action:    logging.EventKresdReverseZoneSkipped,
				Outcome:   logging.OutcomeSuccess,
				Status:    logging.StatusSkipped,
				Message:   "Skipped local reverse zone derivation",
				Attrs:     []slog.Attr{slog.String("reason", warning)},
			})
		}
	}
	ifaces, err := listInterfaces()
	if err != nil {
		return "", err
	}
	selected := selectKresdListenInterfaces(target, externalInterfaceNames(ifaces))
	listenTargets := resolveKresdListenTargets(selected, interfaceGlobalUnicastAddrs)
	return adaptKresdConfigFull(configPath, listenTargets, localDomains, localCIDRs, localDNS, cfg.BlockedDomains, os.CreateTemp)
}

// resolveKresdListenTargets resolves each selected interface name to its
// concrete global-unicast IP addresses so Knot Resolver renders literal
// net.listen('<ip>', ...) calls instead of net['<iface>'], which evaluates
// to nil and crashes worker startup/reload when an interface is down.
func resolveKresdListenTargets(ifaces []string, addrsFor func(string) ([]net.Addr, error)) []string {
	var targets []string
	for _, name := range ifaces {
		addrs, err := addrsFor(name)
		if err != nil {
			targets = append(targets, name)
			continue
		}
		resolved := extractGlobalUnicastIPs(addrs)
		if len(resolved) == 0 {
			targets = append(targets, name)
			continue
		}
		targets = append(targets, resolved...)
	}
	return uniqueNonEmptyStrings(targets)
}

var interfaceAddrs = (*net.Interface).Addrs

func interfaceGlobalUnicastAddrs(name string) ([]net.Addr, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("find kresd interface %s: %w", name, err)
	}
	addrs, err := interfaceAddrs(iface)
	if err != nil {
		return addrs, fmt.Errorf("list kresd interface addresses: %w", err)
	}
	return addrs, nil
}

func extractGlobalUnicastIPs(addrs []net.Addr) []string {
	var ips []string
	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || !ip.IsGlobalUnicast() {
			continue
		}
		ips = append(ips, ip.String())
	}
	return ips
}

func normalizeKresdLocalForwarding(domains, cidrs, dns, env []string) (normDomains, normCIDRs, normDNS []string, err error) {
	rawDomains := strings.Join(domains, ",")
	if len(domains) == 0 {
		rawDomains = lookupKresdEnv(env, "WDNS_LOCAL_DOMAINS")
	}
	rawCIDRs := strings.Join(cidrs, ",")
	if len(cidrs) == 0 {
		rawCIDRs = lookupKresdEnv(env, "WDNS_LOCAL_CIDRS")
	}
	rawDNS := strings.Join(dns, ",")
	if len(dns) == 0 {
		rawDNS = lookupKresdEnv(env, "WDNS_LOCAL_DNS")
	}
	normDomains, err = appconfig.ParseLocalDomains(rawDomains)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse kresd local domains: %w", err)
	}
	normCIDRs, err = appconfig.ParseLocalCIDRs(rawCIDRs)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse kresd local CIDRs: %w", err)
	}
	normDNS, err = appconfig.ParseLocalDNS(rawDNS)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse kresd local DNS: %w", err)
	}
	if len(normDomains) > 0 && len(normDNS) == 0 {
		return nil, nil, nil, errors.New("unsupported V1 configuration: WDNS_LOCAL_DOMAINS requires WDNS_LOCAL_DNS")
	}
	return normDomains, normCIDRs, normDNS, nil
}

func normalizeKresdListenInterfaces(configured, env []string) ([]string, error) {
	raw := strings.Join(configured, ",")
	if len(configured) == 0 {
		raw = lookupKresdEnv(env, "KNOT_LISTEN_INTERFACES")
	}
	ifaces, err := appconfig.ParseKnotListenInterfaces(raw)
	if err != nil {
		return nil, fmt.Errorf("parse kresd listen interfaces: %w", err)
	}
	return ifaces, nil
}

func lookupKresdEnv(env []string, key string) string {
	prefix := key + "="
	value := ""
	found := false
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			value = entry[len(prefix):]
			found = true
		}
	}
	if found {
		return value
	}
	return os.Getenv(key)
}

// selectKresdListenInterfaces resolves the effective non-loopback listen
// interfaces from the configured KNOT_LISTEN_INTERFACES setting and the
// discovered up external interfaces:
//   - "all" selects every discovered external interface (excluding loopback
//     and tunnel devices).
//   - Default ("eth0") preserves eth0 when present (backward-compatible) and
//     otherwise falls back to discovered external interfaces.
//   - An explicit interface list selects matching up external interfaces in
//     configured order, falling back to discovered external interfaces when
//     none of the configured names exist on the host.
func selectKresdListenInterfaces(configured, extIfaces []string) []string {
	if len(extIfaces) == 0 {
		return nil
	}
	if len(configured) == 1 && configured[0] == appconfig.KnotListenInterfacesAll {
		return append([]string(nil), extIfaces...)
	}
	if len(configured) == 0 {
		configured = []string{kresdDefaultRouteDevice}
	}
	present := make(map[string]struct{}, len(extIfaces))
	for _, name := range extIfaces {
		present[name] = struct{}{}
	}
	var matched []string
	for _, name := range configured {
		if _, ok := present[name]; ok {
			matched = append(matched, name)
		}
	}
	if len(matched) > 0 {
		return matched
	}
	return append([]string(nil), extIfaces...)
}

func adaptKresdConfigForInterfaces(configPath string, ifaces []string) (string, error) {
	return adaptKresdConfigForInterfacesAndForwarding(configPath, ifaces, nil, nil, nil)
}

func adaptKresdConfigForInterfacesAndForwarding(configPath string, ifaces, localDomains, localCIDRs, localDNS []string) (string, error) {
	return adaptKresdConfigFull(configPath, ifaces, localDomains, localCIDRs, localDNS, nil, os.CreateTemp)
}

func adaptKresdConfigFull(configPath string, ifaces, localDomains, localCIDRs, localDNS, blockedDomains []string, createTemp func(string, string) (*os.File, error)) (string, error) {
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		return "", fmt.Errorf("read kresd configuration: %w", err)
	}
	content := string(data)
	patched := adaptKresdConfigContent(content, ifaces)
	patched = adaptKresdConfigForwarding(patched, localDomains, localCIDRs, localDNS)
	patched = adaptKresdConfigLocalData(patched, blockedDomains)
	if patched == content {
		return configPath, nil
	}
	file, err := createTemp("", "wdns-kresd-*.yaml")
	if err != nil {
		return "", fmt.Errorf("%w: %w", errCreateRuntimeKresdConfig, err)
	}
	_, writeErr := file.WriteString(patched)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return "", errors.Join(err, removeKresdRuntimeConfig(file.Name()))
	}
	return file.Name(), nil
}

// adaptKresdConfigForwarding appends a Knot Resolver v6 `forward:` section
// for operator-declared local domains and /8, /16, /24 reverse zones when
// localDNS is populated. If the operator config already declares a top-level
// `forward:` section, content is returned untouched so the operator's block
// takes precedence without creating a duplicate YAML key. Without localDNS or
// without any forwardable subtree, content is also returned untouched.
func adaptKresdConfigForwarding(content string, localDomains, localCIDRs, localDNS []string) string {
	if hasTopLevelForward(content) {
		return content
	}
	servers := uniqueNonEmptyStrings(localDNS)
	if len(servers) == 0 {
		return content
	}
	reverseZones, _ := appconfig.DeriveReverseZones(localCIDRs)
	subtrees := uniqueNonEmptyStrings(append(append([]string(nil), localDomains...), reverseZones...))
	if len(subtrees) == 0 {
		return content
	}
	var b strings.Builder
	b.WriteString(strings.TrimRight(content, "\n"))
	b.WriteString("\n\nforward:\n  - subtree:\n")
	for _, domain := range subtrees {
		fmt.Fprintf(&b, "      - %q\n", domain)
	}
	b.WriteString("    servers:\n")
	for _, server := range servers {
		fmt.Fprintf(&b, "      - %q\n", server)
	}
	b.WriteString("    options:\n      dnssec: false\n")
	return b.String()
}

// hasTopLevelForward reports whether content already contains an uncommented
// top-level `forward:` YAML key at column 0.
func hasTopLevelForward(content string) bool {
	return hasTopLevelYAMLKey(content, "forward")
}

func hasTopLevelYAMLKey(content, key string) bool {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == key+":" || strings.HasPrefix(line, key+": ") || strings.HasPrefix(line, key+":\t") {
			return true
		}
	}
	return false
}

func adaptKresdConfigLocalData(content string, blockedDomains []string) string {
	if hasTopLevelYAMLKey(content, "local-data") {
		return content
	}
	domains := uniqueNonEmptyStrings(blockedDomains)
	if len(domains) == 0 {
		return content
	}
	var b strings.Builder
	b.WriteString(strings.TrimRight(content, "\n"))
	b.WriteString("\n\nlocal-data:\n  rules:\n")
	for _, domain := range domains {
		fqdn := strings.TrimSuffix(strings.TrimSpace(domain), ".") + "."
		fmt.Fprintf(&b, "    - name: %q\n      subtree: nxdomain\n", fqdn)
	}
	return b.String()
}

func removeKresdRuntimeConfig(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove runtime Kresd config: %w", err)
	}
	return nil
}

// externalInterfaceNames returns up interface names excluding loopback,
// down, dummy, tunnel and warp devices.
func externalInterfaceNames(ifaces []net.Interface) []string {
	var names []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		name := iface.Name
		if strings.HasPrefix(name, "dummy") || strings.HasPrefix(name, "Cloudflare") || strings.HasPrefix(name, "tun") || netpath.IsVirtualOrTunnelIface(name) {
			continue
		}
		names = append(names, name)
	}
	return names
}

// adaptKresdConfigContent rewrites the default-route device entry: with no
// external interface the entry is dropped (loopback still serves; kresd
// would otherwise fail obscurely on a dangling name), with a single
// matching eth0 device the content is untouched, and with a renamed device
// or multi-interface list it renders one listen entry per interface.
func adaptKresdConfigContent(content string, extIfaces []string) string {
	marker := `interface: "` + kresdDefaultRouteDevice + `"`
	if !hasListenEntry(content, marker) {
		return content
	}
	cleaned := uniqueNonEmptyStrings(extIfaces)
	if len(cleaned) == 0 {
		return dropListenEntry(content, marker)
	}
	if len(cleaned) == 1 && cleaned[0] == kresdDefaultRouteDevice {
		return content
	}
	replacements := make([]string, 0, len(cleaned))
	for _, name := range cleaned {
		replacements = append(replacements, fmt.Sprintf(`interface: %q`, name))
	}
	return replaceListenEntries(content, marker, replacements)
}

func uniqueNonEmptyStrings(items []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		name := strings.TrimSpace(item)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			out = append(out, name)
		}
	}
	return out
}

// hasListenEntry reports whether a `- interface: <marker>` list item exists
// (a bare substring match would also hit comments).
func hasListenEntry(content, marker string) bool {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- "))
		if strings.HasPrefix(trimmed, marker) {
			return true
		}
	}
	return false
}

// replaceListenEntries expands each list item carrying marker (along with
// its indented port/kind followers) into one list item per replacement,
// leaving comments mentioning the name untouched.
func replaceListenEntries(content, marker string, replacements []string) string {
	if len(replacements) == 0 {
		return dropListenEntry(content, marker)
	}
	lines := strings.Split(content, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
		if !strings.HasPrefix(trimmed, "- ") || !strings.HasPrefix(item, marker) {
			out = append(out, line)
			continue
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		var followers []string
		for _, follower := range lines[i+1:] {
			if !isListenFollowerLine(follower) {
				break
			}
			followers = append(followers, follower)
		}
		i += len(followers)
		for _, replacement := range replacements {
			out = append(out, indent+"- "+replacement)
			out = append(out, followers...)
		}
	}
	return strings.Join(out, "\n")
}

func isListenFollowerLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "- ") {
		return false
	}
	return strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
}

// dropListenEntry removes the whole `- interface: <marker>` list item
// (the item line plus its indented port/kind followers).
func dropListenEntry(content, marker string) string {
	lines := strings.Split(content, "\n")
	var kept []string
	skipping := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
		if strings.HasPrefix(trimmed, "- ") && strings.HasPrefix(item, marker) {
			skipping = true
			continue
		}
		if skipping {
			if !isListenFollowerLine(line) {
				skipping = false
			} else {
				continue
			}
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func processOwnedByUID(status []byte, uid int) bool {
	for _, line := range bytes.Split(status, []byte{'\n'}) {
		if !bytes.HasPrefix(line, []byte("Uid:")) {
			continue
		}
		fields := strings.Fields(string(line[len("Uid:"):]))
		if len(fields) == 0 {
			return false
		}
		realUID, err := strconv.Atoi(fields[0])
		return err == nil && realUID == uid
	}
	return false
}

func cleanupStaleKresdProcesses() error {
	return cleanupStaleKresdProcessesIn(
		"/proc", os.Getpid(), os.Getuid(),
		[]string{"/run/knot-resolver/knot-resolver.pid", "/run/knot-resolver/supervisord.sock"},
		syscall.Kill, reapStaleDNSChild, os.Remove, time.Sleep,
	)
}

func cleanupStaleKresdProcessesIn(procRoot string, self, uid int, runtimePaths []string, kill func(int, syscall.Signal) error, reap func(int) error, remove func(string) error, sleep func(time.Duration)) error {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return fmt.Errorf("read kresd process directory: %w", err)
	}
	var workerPIDs, supervisorPIDs []int
	for _, entry := range entries {
		pid, parseErr := strconv.Atoi(entry.Name())
		if parseErr != nil || pid == self {
			continue
		}
		procPath := filepath.Join(procRoot, entry.Name())
		cmdline, cmdlineErr := readProcFile(procPath, "cmdline")
		comm, commErr := readProcFile(procPath, "comm")
		if cmdlineErr != nil || commErr != nil || (!isStaleKresdCommand(cmdline) && !isStaleKresdComm(comm, cmdline)) {
			continue
		}
		status, statusErr := readProcFile(procPath, "status")
		if statusErr != nil || !processOwnedByUID(status, uid) {
			continue
		}
		if isStaleKresdSupervisor(cmdline) {
			supervisorPIDs = append(supervisorPIDs, pid)
		} else {
			workerPIDs = append(workerPIDs, pid)
		}
	}
	var errs []error
	killPID := func(pid int) {
		if killErr := kill(pid, syscall.SIGKILL); killErr != nil && !errors.Is(killErr, syscall.ESRCH) && !errors.Is(killErr, syscall.EPERM) {
			errs = append(errs, fmt.Errorf("kill stale Kresd pid %d: %w", pid, killErr))
		}
	}
	for _, pid := range workerPIDs {
		killPID(pid)
	}
	sleepBetweenStaleKresdStops(len(workerPIDs), len(supervisorPIDs), sleep)
	for _, pid := range supervisorPIDs {
		killPID(pid)
	}
	return staleKresdCleanupErrors(errs, append(workerPIDs, supervisorPIDs...), runtimePaths, reap, remove)
}

func staleKresdCleanupErrors(errs []error, workerPIDs []int, runtimePaths []string, reap func(int) error, remove func(string) error) error {
	for _, pid := range workerPIDs {
		if reapErr := reap(pid); reapErr != nil {
			errs = append(errs, reapErr)
		}
	}
	for _, path := range runtimePaths {
		if removeErr := remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove stale Kresd runtime file %q: %w", path, removeErr))
		}
	}
	return errors.Join(errs...)
}

func sleepBetweenStaleKresdStops(workerCount, supervisorCount int, sleep func(time.Duration)) {
	if workerCount > 0 && supervisorCount > 0 {
		sleep(50 * time.Millisecond)
	}
}

func reapStaleDNSChild(pid int) error {
	return reapStaleDNSProcess(pid, "DNS", syscall.Wait4)
}

func reapStaleKresdProcess(pid int, wait4 func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error)) error {
	return reapStaleDNSProcess(pid, "Kresd", wait4)
}

func reapStaleDNSProcess(pid int, name string, wait4 func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error)) error {
	for range 100 {
		var status syscall.WaitStatus
		reaped, err := wait4(pid, &status, syscall.WNOHANG, nil)
		if err != nil {
			if errors.Is(err, syscall.ECHILD) || errors.Is(err, syscall.ESRCH) {
				return nil
			}
			return fmt.Errorf("reap stale %s pid %d: %w", name, pid, err)
		}
		if reaped == pid {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("reap stale %s pid %d: timeout", name, pid)
}

func isStaleKresdCommand(cmdline []byte) bool {
	cmd := string(bytes.ReplaceAll(cmdline, []byte{0}, []byte{' '}))
	// The manager outlives a killed supervisord. Left running, its watchdog
	// reaches the next tree over the shared RPC socket and shuts it down.
	return strings.Contains(cmd, "/usr/bin/knot-resolver") ||
		strings.Contains(cmd, "-m knot_resolver.manager ") ||
		strings.Contains(cmd, "/usr/sbin/kresd") ||
		strings.Contains(cmd, "/usr/sbin/kres-cache-gc") ||
		isStaleKresdSupervisor(cmdline)
}

func isStaleKresdComm(comm, cmdline []byte) bool {
	switch strings.TrimSpace(string(comm)) {
	case "kresd", "kres-cache-gc", "supervisord":
		return true
	case "python3":
		// A zombie's cmdline is empty. Live Python health checks must not be
		// mistaken for the Kresd manager.
		return len(cmdline) == 0
	default:
		return false
	}
}

func isStaleKresdSupervisor(cmdline []byte) bool {
	cmd := string(bytes.ReplaceAll(cmdline, []byte{0}, []byte{' '}))
	return strings.Contains(cmd, "/usr/bin/supervisord") && strings.Contains(cmd, "/run/knot-resolver/supervisord.conf")
}
func (k *Kresd) Process() *supervisor.Process { return k.process }
func (k *Kresd) Done() <-chan struct{}        { return k.process.Done() }
func (k *Kresd) Exit() supervisor.Exit        { return k.process.Wait() }
func (k *Kresd) Stop(ctx context.Context) error {
	if k == nil || k.process == nil {
		return errKresdNotStarted
	}
	err := k.process.Stop(ctx, k.config.Grace)
	var cleanupErr error
	if supervisor.BoundaryDone(k.process.Done()) {
		cleanupErr = removeKresdRuntimeConfig(k.runtimeConfigPath)
	} else if err != nil {
		return fmt.Errorf("stop kresd: %w", err)
	}
	return errors.Join(err, cleanupErr)
}

// kresdEarlyExitError reports a Kresd exit before listener readiness with the
// facts that explain it. Exit.Err is nil for a plain non-zero exit, so wrapping
// it alone produced "%!w(<nil>)" and hid the cause. Process already bounds each
// stream to maxChildOutputTailBytes; a second, shorter tail can discard the
// policy-loader failure while retaining only the manager's shutdown summary.
func kresdEarlyExitError(exit supervisor.Exit) error {
	return newDNSEarlyExitError("Kresd", exit)
}

func (k *Kresd) Ready(ctx context.Context) error {
	if k == nil {
		return errKresdNotStarted
	}
	return waitDNSListenerReady(ctx, k.process, "Kresd", k.config.Address, k.config.Timeout, k.config.Poll, kresdEarlyExitError)
}

func waitDNSListenerReady(ctx context.Context, proc *supervisor.Process, name, address string, timeout, poll time.Duration, earlyExit func(supervisor.Exit) error) error {
	if proc == nil {
		return fmt.Errorf("%s is not started", name)
	}
	if ctx == nil {
		return fmt.Errorf("%s: %w", name, errNilDNSReadinessContext)
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	var lastErr error
	for {
		if supervisor.BoundaryDone(proc.Done()) {
			return earlyExit(proc.Wait())
		}
		if err := ProbeDNS(waitCtx, address, ".", 2, false); err == nil {
			if err := probeDNSTCP(waitCtx, address, "."); err == nil {
				return nil
			} else {
				lastErr = err
			}
		} else {
			lastErr = err
		}
		select {
		case <-waitCtx.Done():
			if strings.EqualFold(name, "kresd") {
				return fmt.Errorf("%w (%s): %w", errKresdListenerReadinessTimeout, name, errors.Join(waitCtx.Err(), fmt.Errorf("last probe: %w", lastErr)))
			}
			return fmt.Errorf("%s listener readiness timeout: %w", name, errors.Join(waitCtx.Err(), fmt.Errorf("last probe: %w", lastErr)))
		case <-proc.Done():
			return earlyExit(proc.Wait())
		case <-ticker.C:
		}
	}
}

func (k *Kresd) LocalDNS(ctx context.Context) error {
	if err := k.ensureAlive(); err != nil {
		return err
	}
	return probeDNSWithRetry(ctx, k.config.Address, ".", 2, false)
}

func (k *Kresd) ExternalDNS(ctx context.Context) error {
	if err := k.ensureAlive(); err != nil {
		return err
	}
	// Fresh names never hit the cache, so this probe always exercises the
	// full cold path (local listener + upstream). A single 2s attempt is
	// too fragile under host load, so retry briefly; the name is kept
	// stable across attempts so a retry can also benefit from a deferred
	// upstream response landing in cache.
	name := "wdns-fresh-" + strconv.FormatInt(time.Now().UnixNano(), 10) + ".example.com."
	return probeDNSWithRetry(ctx, k.config.Address, name, 1, true)
}

// probeDNSWithRetry retries probeDNS up to 3 attempts so transient 2s UDP
// stalls under heavy host load do not spuriously fail startup or external
// DNS checks.
func probeDNSWithRetry(ctx context.Context, address, name string, qtype uint16, allowNXDomain bool) error {
	var err error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			if err != nil {
				return fmt.Errorf("%w (%w)", err, ctxErr)
			}
			return fmt.Errorf("probe DNS context: %w", ctxErr)
		}
		if err = ProbeDNS(ctx, address, name, qtype, allowNXDomain); err == nil {
			return nil
		}
	}
	return err
}

func (k *Kresd) ensureAlive() error {
	if k == nil || k.process == nil {
		return errKresdNotStarted
	}
	if supervisor.BoundaryDone(k.process.Done()) {
		return fmt.Errorf("Kresd process is not alive: %w", k.process.Wait().Err)
	}
	return nil
}

type localDNSError struct {
	op  string
	err error
}

func wrapLocalDNSError(op string, err error) error {
	return &localDNSError{op: op, err: err}
}

// Error formats local DNS probe failures without exposing ephemeral socket
// tuples (e.g. 127.0.0.1:55377->127.0.0.1:53) while preserving Unwrap for
// errors.Is / errors.As and telemetry classification.
func (e *localDNSError) Error() string {
	var opErr *net.OpError
	if errors.As(e.err, &opErr) && opErr.Err != nil {
		return fmt.Sprintf("%s: %v", e.op, opErr.Err)
	}
	return fmt.Sprintf("%s: %v", e.op, e.err)
}

func (e *localDNSError) Unwrap() error { return e.err }

func ProbeDNS(ctx context.Context, address, name string, qtype uint16, allowNXDomain bool) error {
	return probeDNSWithPolicy(ctx, address, name, qtype, allowNXDomain, !allowNXDomain)
}

// ProbeLocalDNS queries a local DNS name and requires NOERROR (rcode=0),
// rejecting SERVFAIL (rcode=2) and NXDOMAIN (rcode=3) so local DNS outages
// cannot be masked as healthy.
func ProbeLocalDNS(ctx context.Context, address, name string, qtype uint16) error {
	return probeDNSWithPolicy(ctx, address, name, qtype, false, false)
}

func probeDNSWithPolicy(ctx context.Context, address, name string, qtype uint16, allowNXDomain, allowServFail bool) error {
	packet := dnsQuery(name, qtype)
	if len(packet) == 0 {
		return errInvalidDNSQueryName
	}
	dialer := net.Dialer{}
	udp, err := dialer.DialContext(ctx, "udp", address)
	if err != nil {
		return wrapLocalDNSError("dial local DNS UDP", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	return probeDNSConnContextWithPolicy(ctx, udp, packet, allowNXDomain, allowServFail, deadline)
}

func probeDNSConnContext(ctx context.Context, udp net.Conn, packet []byte, allowNXDomain bool, deadline time.Time) error {
	return probeDNSConnContextWithPolicy(ctx, udp, packet, allowNXDomain, !allowNXDomain, deadline)
}

func probeDNSConnContextWithPolicy(ctx context.Context, udp net.Conn, packet []byte, allowNXDomain, allowServFail bool, deadline time.Time) error {
	if ctx.Done() == nil {
		return probeDNSConnWithDeadlineAndPolicy(udp, packet, allowNXDomain, allowServFail, deadline)
	}
	cancelResult := make(chan error, 1)
	stopCancel := context.AfterFunc(ctx, func() {
		cancelResult <- udp.SetReadDeadline(time.Now())
	})
	probeErr := probeDNSConnWithDeadlineAndPolicy(udp, packet, allowNXDomain, allowServFail, deadline)
	if !stopCancel() {
		if err := <-cancelResult; err != nil && !errors.Is(err, net.ErrClosed) {
			return errors.Join(probeErr, wrapLocalDNSError("interrupt local DNS UDP read", err))
		}
	}
	return probeErr
}

func probeDNSConn(udp net.Conn, packet []byte, allowNXDomain bool) error {
	return probeDNSConnWithDeadline(udp, packet, allowNXDomain, time.Now().Add(2*time.Second))
}

func probeDNSConnWithDeadline(udp net.Conn, packet []byte, allowNXDomain bool, deadline time.Time) error {
	return probeDNSConnWithDeadlineAndPolicy(udp, packet, allowNXDomain, !allowNXDomain, deadline)
}

func probeDNSConnWithDeadlineAndPolicy(udp net.Conn, packet []byte, allowNXDomain, allowServFail bool, deadline time.Time) error {
	if _, err := udp.Write(packet); err != nil {
		if closeErr := udp.Close(); closeErr != nil {
			return errors.Join(wrapLocalDNSError("write local DNS UDP query", err), wrapLocalDNSError("close local DNS UDP after write failure", closeErr))
		}
		return wrapLocalDNSError("write local DNS UDP query", err)
	}
	response := make([]byte, 4096)
	if err := udp.SetReadDeadline(deadline); err != nil {
		if closeErr := udp.Close(); closeErr != nil {
			return errors.Join(wrapLocalDNSError("set local DNS UDP deadline", err), wrapLocalDNSError("close local DNS UDP after deadline failure", closeErr))
		}
		return wrapLocalDNSError("set local DNS UDP deadline", err)
	}
	n, readErr := udp.Read(response)
	closeErr := udp.Close()
	if readErr != nil || closeErr != nil {
		var errs []error
		if readErr != nil {
			errs = append(errs, wrapLocalDNSError("read local DNS UDP response", readErr))
		}
		if closeErr != nil {
			errs = append(errs, wrapLocalDNSError("close local DNS UDP", closeErr))
		}
		return errors.Join(errs...)
	}
	return validateDNSResponseWithPolicy(packet, response[:n], allowNXDomain, allowServFail)
}

func probeDNSTCP(ctx context.Context, address, name string) error {
	packet := dnsQuery(name, 2)
	if len(packet) == 0 {
		return errInvalidDNSQueryName
	}
	response, err := exchangeDNSTCP(ctx, address, packet, net.Conn.Close)
	if err != nil {
		return err
	}
	return validateDNSResponse(packet, response, false)
}

// exchangeDNSTCP sends one length-prefixed DNS query over TCP and
// returns the raw response. Shared by the kresd TCP probe and the
// ML-DSA proof leg so the framing (and its audit note) exists once;
// cancellation closes the connection so deadlines also bound framing reads.
func exchangeDNSTCP(ctx context.Context, address string, packet []byte, interrupt func(net.Conn) error) (response []byte, resultErr error) {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, wrapLocalDNSError("dial local DNS TCP", err)
	}
	if ctx.Done() != nil {
		cancelDone := make(chan error, 1)
		stopCancel := context.AfterFunc(ctx, func() {
			cancelDone <- interrupt(conn)
		})
		defer func() {
			if !stopCancel() {
				closeErr := <-cancelDone
				if errors.Is(closeErr, net.ErrClosed) {
					closeErr = nil
				}
				resultErr = errors.Join(resultErr, ctx.Err(), closeErr)
			}
		}()
	}
	return exchangeDNSTCPConn(conn, packet)
}

func exchangeDNSTCPConn(conn net.Conn, packet []byte) (response []byte, resultErr error) {
	if len(packet) > 65535 {
		if closeErr := conn.Close(); closeErr != nil {
			return nil, errors.Join(errDNSQueryTooLarge, fmt.Errorf("close local DNS TCP after size failure: %w", closeErr))
		}
		return nil, errDNSQueryTooLarge
	}
	frame := make([]byte, 2, len(packet)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(packet)&0xFFFF))
	frame = append(frame, packet...)
	if _, err := conn.Write(frame); err != nil {
		if closeErr := conn.Close(); closeErr != nil {
			return nil, errors.Join(wrapLocalDNSError("write local DNS TCP query", err), wrapLocalDNSError("close local DNS TCP after write failure", closeErr))
		}
		return nil, wrapLocalDNSError("write local DNS TCP query", err)
	}
	var lengthBytes [2]byte
	if _, err := io.ReadFull(conn, lengthBytes[:]); err != nil {
		if closeErr := conn.Close(); closeErr != nil {
			return nil, errors.Join(wrapLocalDNSError("read local DNS TCP length", err), wrapLocalDNSError("close local DNS TCP after length failure", closeErr))
		}
		return nil, wrapLocalDNSError("read local DNS TCP length", err)
	}
	response = make([]byte, int(binary.BigEndian.Uint16(lengthBytes[:])))
	if _, err := io.ReadFull(conn, response); err != nil {
		if closeErr := conn.Close(); closeErr != nil {
			return nil, errors.Join(wrapLocalDNSError("read local DNS TCP response", err), wrapLocalDNSError("close local DNS TCP after response failure", closeErr))
		}
		return nil, wrapLocalDNSError("read local DNS TCP response", err)
	}
	if err := conn.Close(); err != nil {
		return nil, wrapLocalDNSError("close local DNS TCP", err)
	}
	return response, nil
}

func dnsQuery(name string, qtype uint16) []byte {
	var idBytes [2]byte
	rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])
	packet := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x0100)
	binary.BigEndian.PutUint16(packet[4:6], 1)
	for _, label := range SplitDNSName(name) {
		labelLen := len(label)
		if labelLen > 63 {
			return nil
		}
		packet = append(packet, byte(labelLen&0x3F))
		packet = append(packet, label...)
	}
	packet = append(packet, 0)
	packet = binary.BigEndian.AppendUint16(packet, qtype)
	packet = binary.BigEndian.AppendUint16(packet, 1)
	return packet
}

func SplitDNSName(name string) []string {
	name = strings.TrimSuffix(name, ".")
	var labels []string
	for len(name) > 0 {
		label, rest, found := strings.Cut(name, ".")
		labels = append(labels, label)
		if !found {
			break
		}
		name = rest
	}
	return labels
}

func validateDNSResponse(query, response []byte, allowNXDomain bool) error {
	return validateDNSResponseWithPolicy(query, response, allowNXDomain, !allowNXDomain)
}

func validateDNSResponseWithPolicy(query, response []byte, allowNXDomain, allowServFail bool) error {
	if len(response) < 12 || len(query) < 2 || binary.BigEndian.Uint16(response[:2]) != binary.BigEndian.Uint16(query[:2]) {
		return errors.New("invalid local DNS response identity")
	}
	flags := binary.BigEndian.Uint16(response[2:4])
	if flags&0x8000 == 0 {
		return errors.New("local DNS response is not a response")
	}
	rcode := flags & 0x000f
	if rcode == 3 && allowNXDomain {
		return nil
	}
	if rcode == 2 && allowServFail {
		return nil
	}
	if rcode != 0 {
		return fmt.Errorf("local DNS response rcode %d", rcode)
	}
	return nil
}

func (k *Kresd) ListenerAddress() string { return k.config.Address }
func (k *Kresd) Health() health.Status {
	if k == nil || k.process == nil || supervisor.BoundaryDone(k.process.Done()) {
		return health.Unavailable
	}
	return health.Healthy
}
