//go:build linux

package dns

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	appconfig "github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

const (
	DefaultDnsproxyPath        = "/usr/local/bin/dnsproxy"
	DefaultDnsproxyConfigPath  = "/etc/dnsproxy/config.yaml"
	FallbackDnsproxyConfigPath = "/usr/share/brktun/defaults/dnsproxy/config.yaml"
	DefaultDnsproxyAddress     = "127.0.0.1:53"
	defaultDnsproxyRuntimeDir  = "/run/dnsproxy"
)

// DnsproxyConfig configures the embedded AdGuard dnsproxy supervisor.
type DnsproxyConfig struct {
	Executable       string
	ConfigPath       string
	Address          string
	Env              []string
	Dir              string
	Grace            time.Duration
	Timeout          time.Duration
	Poll             time.Duration
	Logger           *slog.Logger
	ListenInterfaces []string
	LocalDNS         []string
	LocalDomains     []string
	LocalCIDRs       []string
	// BlockedDomains (and their subdomains) are forwarded to the bootstrap
	// stub, which answers NXDOMAIN for them.
	BlockedDomains []string
	RuntimeDir     string
}

// Dnsproxy supervises an embedded AdGuard dnsproxy child process and satisfies
// KresdBoundary so the controller manages it identically to Knot Resolver.
type Dnsproxy struct {
	process           *supervisor.Process
	config            DnsproxyConfig
	runtimeConfigPath string
}

func (c DnsproxyConfig) normalized() DnsproxyConfig {
	if c.Executable == "" {
		c.Executable = DefaultDnsproxyPath
	}
	if c.ConfigPath == "" {
		c.ConfigPath = DefaultDnsproxyConfigPath
	}
	if c.Address == "" {
		c.Address = DefaultDnsproxyAddress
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
		c.Timeout = 10 * time.Second
	}
	if c.Poll <= 0 {
		c.Poll = 50 * time.Millisecond
	}
	if c.RuntimeDir == "" {
		c.RuntimeDir = defaultDnsproxyRuntimeDir
	}
	return c
}

func (c DnsproxyConfig) spec() supervisor.CommandSpec {
	c = c.normalized()
	return supervisor.CommandSpec{
		Path:      c.Executable,
		Args:      []string{"--config-path", c.ConfigPath},
		Env:       c.Env,
		Dir:       c.Dir,
		Component: "dnsproxy",
		Logger:    c.Logger,
	}
}

// StartDnsproxy cleans stale dnsproxy instances, adapts the read-only config
// for container interfaces (avoiding 0.0.0.0:53 collisions with the internal
// bootstrap stub on 10.53.0.1:53), launches dnsproxy, and waits for UDP+TCP
// readiness on loopback port 53.
func StartDnsproxy(ctx context.Context, cfg DnsproxyConfig) (*Dnsproxy, error) {
	return startDnsproxy(ctx, cfg, cleanupStaleDnsproxyProcesses)
}

func startDnsproxy(ctx context.Context, cfg DnsproxyConfig, cleanup func() error) (result *Dnsproxy, startErr error) {
	if ctx == nil {
		return nil, errors.New("nil dnsproxy context")
	}
	if err := cleanup(); err != nil {
		return nil, fmt.Errorf("clean stale dnsproxy processes: %w", err)
	}
	cfg = cfg.normalized()
	cfg.ConfigPath = ResolveDnsproxyConfigPath(cfg.ConfigPath)
	if _, err := os.Stat(filepath.Clean(cfg.ConfigPath)); err != nil {
		return nil, fmt.Errorf("inspect dnsproxy config %q: %w", cfg.ConfigPath, err)
	}
	sourcePath := cfg.ConfigPath
	renderedPath, err := adaptDnsproxyConfigForRuntime(sourcePath, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errAdaptDnsproxyConfig, err)
	}
	var runtimePath string
	if renderedPath != sourcePath {
		runtimePath = renderedPath
	}
	defer func() {
		if startErr != nil {
			startErr = errors.Join(startErr, removeDnsproxyRuntimeConfig(runtimePath))
		}
	}()
	cfg.ConfigPath = renderedPath
	process, err := supervisor.Start(ctx, cfg.spec(), cfg.Grace)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errStartDnsproxy, err)
	}
	d := &Dnsproxy{process: process, config: cfg, runtimeConfigPath: runtimePath}
	if err := d.Ready(ctx); err != nil {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.Grace)
		stopErr := process.StopWithClass(stopCtx, cfg.Grace, supervisor.ExitCanceled)
		cancel()
		return nil, dnsproxyReadinessFailure(err, stopErr)
	}
	return d, nil
}

func dnsproxyReadinessFailure(readinessErr, stopErr error) error {
	if stopErr != nil && !errors.Is(stopErr, supervisor.ErrAlreadyStopped) {
		return errors.Join(fmt.Errorf("%w: %w", errDnsproxyReadiness, readinessErr), fmt.Errorf("%w after readiness failure: %w", errStopDnsproxy, stopErr))
	}
	return fmt.Errorf("%w: %w", errDnsproxyReadiness, readinessErr)
}

func (d *Dnsproxy) Process() *supervisor.Process { return d.process }
func (d *Dnsproxy) Done() <-chan struct{}        { return d.process.Done() }
func (d *Dnsproxy) Exit() supervisor.Exit        { return d.process.Wait() }

func (d *Dnsproxy) Stop(ctx context.Context) error {
	if d == nil || d.process == nil {
		return errors.New("dnsproxy is not started")
	}
	err := d.process.Stop(ctx, d.config.Grace)
	var cleanupErr error
	if supervisor.BoundaryDone(d.process.Done()) {
		cleanupErr = removeDnsproxyRuntimeConfig(d.runtimeConfigPath)
	} else if err != nil {
		return fmt.Errorf("stop dnsproxy: %w", err)
	}
	return errors.Join(err, cleanupErr)
}

func (d *Dnsproxy) Ready(ctx context.Context) error {
	if d == nil {
		return errors.New("dnsproxy is not started")
	}
	return waitDNSListenerReady(ctx, d.process, "dnsproxy", d.config.Address, d.config.Timeout, d.config.Poll, dnsproxyEarlyExitError)
}

func (d *Dnsproxy) LocalDNS(ctx context.Context) error {
	if err := d.ensureAlive(); err != nil {
		return err
	}
	return probeDNSWithRetry(ctx, d.config.Address, ".", 2, false)
}

func (d *Dnsproxy) ExternalDNS(ctx context.Context) error {
	if err := d.ensureAlive(); err != nil {
		return err
	}
	name := "wdns-fresh-" + strconv.FormatInt(time.Now().UnixNano(), 10) + ".example.com."
	return probeDNSWithRetry(ctx, d.config.Address, name, 1, true)
}

func (d *Dnsproxy) ensureAlive() error {
	if d == nil || d.process == nil {
		return errors.New("dnsproxy is not started")
	}
	if supervisor.BoundaryDone(d.process.Done()) {
		return fmt.Errorf("%w: %w", errDnsproxyNotAlive, d.process.Wait().Err)
	}
	return nil
}

func dnsproxyEarlyExitError(exit supervisor.Exit) error {
	return newDNSEarlyExitError("dnsproxy", exit)
}

func adaptDnsproxyConfigForRuntime(configPath string, cfg DnsproxyConfig) (string, error) {
	return adaptDnsproxyConfigWithInterfaces(net.Interfaces, configPath, cfg)
}

// adaptDnsproxyConfigWithInterfaces is adaptDnsproxyConfigForRuntime reading
// the host's interfaces through interfaces.
func adaptDnsproxyConfigWithInterfaces(interfaces func() ([]net.Interface, error), configPath string, cfg DnsproxyConfig) (string, error) {
	ifaces, err := interfaces()
	if err != nil {
		return "", err
	}
	selected := selectKresdListenInterfaces(cfg.ListenInterfaces, externalInterfaceNames(ifaces))
	resolved := resolveKresdListenTargets(selected, interfaceGlobalUnicastAddrs)
	listenAddrs := buildDnsproxyListenAddrs(resolved)
	return adaptDnsproxyConfigFile(configPath, cfg.RuntimeDir, listenAddrs, cfg.LocalDomains, cfg.LocalCIDRs, cfg.LocalDNS, cfg.BlockedDomains)
}

func buildDnsproxyListenAddrs(resolved []string) []string {
	addrs := []string{"127.0.0.1"}
	seen := map[string]struct{}{
		"127.0.0.1":       {},
		DefaultStubIP:     {},
		"0.0.0.0":         {},
		"::":              {},
		"0:0:0:0:0:0:0:0": {},
	}
	for _, candidate := range resolved {
		ip := net.ParseIP(strings.TrimSpace(candidate))
		if ip == nil {
			continue
		}
		canonical := ip.String()
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		addrs = append(addrs, canonical)
	}
	return addrs
}

func adaptDnsproxyConfigFile(configPath, runtimeDir string, listenAddrs, localDomains, localCIDRs, localDNS, blockedDomains []string) (string, error) {
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		return "", fmt.Errorf("read dnsproxy configuration: %w", err)
	}
	adapted := appendDnsproxyBlockedDomains(adaptDnsproxyConfigContent(string(data), listenAddrs, localDomains, localCIDRs, localDNS), blockedDomains)
	if adapted == string(data) {
		return configPath, nil
	}
	dir := runtimeDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		dir = os.TempDir()
	}
	tmp, err := os.CreateTemp(dir, "dnsproxy-config-*.yaml")
	if err != nil {
		return "", fmt.Errorf("create dnsproxy runtime configuration: %w", err)
	}
	return writeDnsproxyRuntimeConfig(tmp, adapted)
}

func writeDnsproxyRuntimeConfig(tmp stagedResolverFile, adapted string) (string, error) {
	path := tmp.Name()
	if _, err := tmp.WriteString(adapted); err != nil {
		closeErr := tmp.Close()
		removeErr := os.Remove(path)
		return "", errors.Join(err, closeErr, removeErr)
	}
	if err := tmp.Chmod(0o600); err != nil {
		closeErr := tmp.Close()
		removeErr := os.Remove(path)
		return "", errors.Join(err, closeErr, removeErr)
	}
	if err := tmp.Close(); err != nil {
		removeErr := os.Remove(path)
		return "", errors.Join(err, removeErr)
	}
	return path, nil
}

// adaptDnsproxyConfigContent replaces wildcard listen-addrs (0.0.0.0 / ::) or
// inserts listen-addrs when absent so dnsproxy binds 127.0.0.1 plus concrete
// external interface IPs without colliding with the bootstrap stub (10.53.0.1:53).
// When local_network DNS/domains/CIDRs are configured, it also appends
// domain-scoped upstream rules ([/domain/]local_dns) for dnsproxy.
func adaptDnsproxyConfigContent(content string, listenAddrs, localDomains, localCIDRs, localDNS []string) string {
	updated := adaptDnsproxyListenAddrs(content, listenAddrs)
	updated = appendDnsproxyLocalUpstreams(updated, localDomains, localCIDRs, localDNS)
	return updated
}

func adaptDnsproxyListenAddrs(content string, listenAddrs []string) string {
	lines := strings.Split(content, "\n")
	start, end, hasWildcard := findYAMLListBlock(lines, "listen-addrs:")
	if start >= 0 && !hasWildcard {
		return content
	}
	replacement := []string{"listen-addrs:"}
	for _, addr := range listenAddrs {
		replacement = append(replacement, fmt.Sprintf("  - %q", addr))
	}
	if start < 0 {
		return strings.Join(replacement, "\n") + "\n" + content
	}
	return strings.Join(slices.Concat(lines[:start], replacement, lines[end:]), "\n")
}

// findYAMLListBlock locates a top-level YAML key (e.g. "listen-addrs:") and
// returns [start, end) line indices covering the key and its list items, plus
// whether any list item is a wildcard address ("0.0.0.0" or "::"). end is
// meaningful only when start >= 0.
func findYAMLListBlock(lines []string, key string) (start, end int, hasWildcard bool) {
	for i, line := range lines {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, key) {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(trimmed, key))
		hasWildcard = isWildcardInlineList(rest)
		end, blockWildcard := scanYAMLListBody(lines, i+1)
		return i, end, hasWildcard || blockWildcard
	}
	return -1, 0, false
}

func isWildcardInlineList(rest string) bool {
	return strings.Contains(rest, "0.0.0.0") || strings.Contains(rest, "\"::\"") || strings.Contains(rest, "'::'") || rest == "[::]"
}

func scanYAMLListBody(lines []string, from int) (end int, hasWildcard bool) {
	for i, next := range lines[from:] {
		nextTrim := strings.TrimSpace(next)
		if nextTrim == "" || strings.HasPrefix(nextTrim, "#") {
			continue
		}
		if !strings.HasPrefix(next, " ") && !strings.HasPrefix(next, "\t") && !strings.HasPrefix(nextTrim, "-") {
			return from + i, hasWildcard
		}
		val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(nextTrim, "-")), "\"'")
		if val == "0.0.0.0" || val == "::" {
			hasWildcard = true
		}
	}
	return len(lines), hasWildcard
}

func appendDnsproxyLocalUpstreams(content string, localDomains, localCIDRs, localDNS []string) string {
	if len(localDNS) == 0 || (len(localDomains) == 0 && len(localCIDRs) == 0) {
		return content
	}
	reverseZones, _ := appconfig.DeriveReverseZones(localCIDRs)
	domains := slices.Concat(localDomains, reverseZones)
	if len(domains) == 0 {
		return content
	}
	var extra []string
	for _, domain := range domains {
		for _, server := range localDNS {
			extra = append(extra, fmt.Sprintf("  - \"[/%s/]%s\"", domain, server))
		}
	}
	return appendDnsproxyUpstreamItems(content, extra)
}

func appendDnsproxyBlockedDomains(content string, domains []string) string {
	if len(domains) == 0 {
		return content
	}
	stub := net.JoinHostPort(DefaultStubIP, strconv.Itoa(DefaultStubPort))
	extra := make([]string, 0, len(domains))
	for _, domain := range domains {
		extra = append(extra, fmt.Sprintf("  - \"[/%s/]%s\"", domain, stub))
	}
	return appendDnsproxyUpstreamItems(content, extra)
}

// appendDnsproxyUpstreamItems appends rendered list items to the top-level
// "upstream:" list, creating it when absent.
func appendDnsproxyUpstreamItems(content string, extra []string) string {
	lines := strings.Split(content, "\n")
	start, end, _ := findYAMLListBlock(lines, "upstream:")
	if start < 0 {
		block := append([]string{"upstream:"}, extra...)
		if !strings.HasSuffix(content, "\n") && content != "" {
			content += "\n"
		}
		return content + strings.Join(block, "\n") + "\n"
	}
	if inlineItems, ok := parseInlineYAMLList(lines[start], "upstream:"); ok {
		expanded := make([]string, 0, 1+len(inlineItems)+len(extra))
		expanded = append(expanded, "upstream:")
		for _, item := range inlineItems {
			expanded = append(expanded, fmt.Sprintf("  - %q", item))
		}
		expanded = append(expanded, extra...)
		return strings.Join(slices.Concat(lines[:start], expanded, lines[end:]), "\n")
	}
	return strings.Join(slices.Concat(lines[:end], extra, lines[end:]), "\n")
}

func parseInlineYAMLList(line, key string) ([]string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, key) {
		return nil, false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(trimmed, key))
	if closeIdx := strings.LastIndex(rest, "]"); closeIdx >= 0 {
		if commentIdx := strings.Index(rest[closeIdx+1:], "#"); commentIdx >= 0 {
			rest = strings.TrimSpace(rest[:closeIdx+1])
		}
	}
	if !strings.HasPrefix(rest, "[") || !strings.HasSuffix(rest, "]") {
		return nil, false
	}
	inner := strings.TrimSpace(rest[1 : len(rest)-1])
	if inner == "" {
		return nil, true
	}
	parts := strings.Split(inner, ",")
	items := make([]string, 0, len(parts))
	for _, part := range parts {
		val := strings.Trim(strings.TrimSpace(part), "\"'")
		if val != "" {
			items = append(items, val)
		}
	}
	return items, true
}

func removeDnsproxyRuntimeConfig(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(filepath.Clean(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove dnsproxy runtime config %q: %w", path, err)
	}
	return nil
}

func cleanupStaleDnsproxyProcesses() error {
	return cleanupStaleDnsproxyProcessesIn("/proc", os.Getpid(), os.Getuid(), syscall.Kill, reapStaleDNSChild)
}

// readProcFile reads one file of a /proc/<pid> directory (a temporary fixture
// tree in tests). Join already cleans; the explicit Clean marks the path as
// normalized for gosec G304.
func readProcFile(procPath, name string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Clean(filepath.Join(procPath, name)))
	if err != nil {
		return nil, fmt.Errorf("read process %s: %w", name, err)
	}
	return data, nil
}

func cleanupStaleDnsproxyProcessesIn(procRoot string, self, uid int, kill func(int, syscall.Signal) error, reap func(int) error) error {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return fmt.Errorf("read dnsproxy process directory: %w", err)
	}
	var pids []int
	for _, entry := range entries {
		pid, parseErr := strconv.Atoi(entry.Name())
		if parseErr != nil || pid == self {
			continue
		}
		procPath := filepath.Join(procRoot, entry.Name())
		cmdline, cmdlineErr := readProcFile(procPath, "cmdline")
		comm, commErr := readProcFile(procPath, "comm")
		if cmdlineErr != nil || commErr != nil || !isStaleDnsproxyProcess(comm, cmdline) {
			continue
		}
		status, statusErr := readProcFile(procPath, "status")
		if statusErr != nil || !processOwnedByUID(status, uid) {
			continue
		}
		pids = append(pids, pid)
	}
	var errs []error
	for _, pid := range pids {
		if killErr := kill(pid, syscall.SIGKILL); killErr != nil &&
			!errors.Is(killErr, syscall.ESRCH) && !errors.Is(killErr, syscall.EPERM) {
			errs = append(errs, fmt.Errorf("kill stale dnsproxy pid %d: %w", pid, killErr))
		}
		if reapErr := reap(pid); reapErr != nil {
			errs = append(errs, reapErr)
		}
	}
	return errors.Join(errs...)
}

func isStaleDnsproxyProcess(comm, cmdline []byte) bool {
	if strings.TrimSpace(string(comm)) == "dnsproxy" {
		return true
	}
	cmd := string(bytes.ReplaceAll(cmdline, []byte{0}, []byte{' '}))
	return strings.Contains(cmd, DefaultDnsproxyPath)
}

const (
	dohContentType   = "application/dns-message"
	dohMaxBodyBytes  = 65535
	dohProbeTimeout  = 4 * time.Second
	healthStatusOK   = "healthy"
	healthStatusBad  = "unhealthy"
	healthStatusNone = "not_configured"
	healthStatusDeg  = "degraded"
)

// DnsproxyHealthReport captures component-level health for embedded dnsproxy,
// decoupling process liveness, RFC 8484 DoH (443) upstream reachability, and
// optional local listener status.
type DnsproxyHealthReport struct {
	Status          string `json:"status"`
	ProcessAlive    bool   `json:"process_alive"`
	UpstreamDoH     string `json:"upstream_doh"`
	UpstreamDetail  string `json:"upstream_detail,omitempty"`
	ListenerStatus  string `json:"listener_status"`
	ListenerAddress string `json:"listener_address,omitempty"`
	CacheBust       bool   `json:"cache_bust"`
}

// ParseDnsproxyDoHUpstreams extracts global https:// (RFC 8484 DoH) upstream
// URLs from a dnsproxy YAML configuration, ignoring domain-scoped [/domain/]
// forwarding entries.
func ParseDnsproxyDoHUpstreams(configPath string) ([]string, error) {
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		return nil, fmt.Errorf("read dnsproxy upstream configuration: %w", err)
	}
	return parseDnsproxyDoHUpstreamsContent(string(data)), nil
}

func parseDnsproxyDoHUpstreamsContent(content string) []string {
	lines := strings.Split(content, "\n")
	start, end, _ := findYAMLListBlock(lines, "upstream:")
	if start < 0 {
		return nil
	}
	var upstreams []string
	if inlineItems, ok := parseInlineYAMLList(lines[start], "upstream:"); ok {
		for _, val := range inlineItems {
			if strings.HasPrefix(val, "https://") {
				upstreams = append(upstreams, val)
			}
		}
	}
	for _, line := range lines[start+1 : end] {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "-") {
			continue
		}
		val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")), "\"'")
		if strings.HasPrefix(val, "https://") {
			upstreams = append(upstreams, val)
		}
	}
	return upstreams
}

// ProbeDoHUpstream executes a real RFC 8484 DNS-over-HTTPS wireformat POST
// (application/dns-message) against endpointURL with cache-bypass headers and
// validates the DNS wire response (matching TXID, QR=1, NOERROR or NXDOMAIN).
func ProbeDoHUpstream(ctx context.Context, client *http.Client, endpointURL, qname string, qtype uint16, allowNXDomain bool) (probeErr error) {
	if ctx == nil {
		return errors.New("nil DoH probe context")
	}
	packet := dnsQuery(qname, qtype)
	if len(packet) == 0 {
		return fmt.Errorf("invalid DNS query name %q", qname)
	}
	if client == nil {
		client = &http.Client{Timeout: dohProbeTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(packet))
	if err != nil {
		return fmt.Errorf("%w for %s: %w", errBuildDoHRequest, endpointURL, err)
	}
	req.Header.Set("Content-Type", dohContentType)
	req.Header.Set("Accept", dohContentType)
	req.Header.Set("Cache-Control", "no-cache, no-store")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("DoH POST %s: %w", endpointURL, err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			probeErr = errors.Join(probeErr, fmt.Errorf("close DoH response body from %s: %w", endpointURL, closeErr))
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("DoH POST %s returned HTTP %d", endpointURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dohMaxBodyBytes))
	if err != nil {
		return fmt.Errorf("read DoH response from %s: %w", endpointURL, err)
	}
	if err := validateDoHDNSResponse(packet, body, allowNXDomain); err != nil {
		return fmt.Errorf("%w from %s: %w", errInvalidDoHDNSResponse, endpointURL, err)
	}
	return nil
}

func validateDoHDNSResponse(query, response []byte, allowNXDomain bool) error {
	if len(response) < 12 || len(query) < 2 || response[0] != query[0] || response[1] != query[1] {
		return errors.New("invalid DoH DNS response identity")
	}
	flags := uint16(response[2])<<8 | uint16(response[3])
	if flags&0x8000 == 0 {
		return errors.New("DoH DNS response is not a response")
	}
	rcode := flags & 0x000f
	if rcode == 3 && allowNXDomain {
		return nil
	}
	if rcode != 0 {
		return fmt.Errorf("DoH DNS response rcode %d", rcode)
	}
	return nil
}

// ProbeDnsproxyUpstreams validates configured RFC 8484 DoH upstreams. When
// cacheBust is true it uses a fresh random subdomain (accepting NOERROR or
// NXDOMAIN) so RAM caches cannot mask a broken 443 upstream path. Succeeds if
// at least one configured DoH upstream responds validly.
func ProbeDnsproxyUpstreams(ctx context.Context, client *http.Client, upstreams []string, cacheBust bool) (string, error) {
	if len(upstreams) == 0 {
		return "", errors.New("no DoH upstreams configured")
	}
	qname := "."
	qtype := uint16(2) // NS
	allowNX := false
	if cacheBust {
		qname = freshDoHProbeName()
		qtype = 1 // A
		allowNX = true
	}
	var errs []error
	for _, u := range upstreams {
		if err := ProbeDoHUpstream(ctx, client, u, qname, qtype, allowNX); err == nil {
			return u, nil
		} else {
			errs = append(errs, err)
		}
	}
	return "", errors.Join(errs...)
}

func freshDoHProbeName() string {
	var nonce [6]byte
	rand.Read(nonce[:])
	return "wdns-doh-" + hex.EncodeToString(nonce[:]) + ".example.com."
}

// EvaluateDnsproxyHealth produces a structured component report for embedded
// dnsproxy without treating port 53 as the sole pass/fail criterion: primary
// readiness is proven by process liveness + RFC 8484 DoH (443) resolution.
func EvaluateDnsproxyHealth(ctx context.Context, client *http.Client, configPath string, processAlive, cacheBust bool) DnsproxyHealthReport {
	report := DnsproxyHealthReport{
		Status:         healthStatusBad,
		ProcessAlive:   processAlive,
		UpstreamDoH:    healthStatusNone,
		ListenerStatus: healthStatusNone,
		CacheBust:      cacheBust,
	}
	upstreams, err := ParseDnsproxyDoHUpstreams(configPath)
	if err != nil {
		report.UpstreamDoH = healthStatusBad
		report.UpstreamDetail = err.Error()
		return report
	}
	if len(upstreams) > 0 {
		if okUpstream, probeErr := ProbeDnsproxyUpstreams(ctx, client, upstreams, cacheBust); probeErr != nil {
			report.UpstreamDoH = healthStatusBad
			report.UpstreamDetail = probeErr.Error()
		} else {
			report.UpstreamDoH = healthStatusOK
			report.UpstreamDetail = okUpstream
		}
	}
	if !processAlive {
		report.Status = healthStatusBad
		return report
	}
	if report.UpstreamDoH == healthStatusOK || report.UpstreamDoH == healthStatusNone {
		report.Status = healthStatusOK
		return report
	}
	report.Status = healthStatusDeg
	return report
}
