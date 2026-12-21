//go:build linux

package wireguard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

// WireGuardBringer manages the wg0 interface lifecycle. nil = WG disabled.
// All methods must be safe to call from the controller goroutine.
type WireGuardBringer interface {
	// BringUp creates and configures the wg0 interface if it does not exist.
	// Idempotent: returns nil immediately if wg0 already exists.
	BringUp(ctx context.Context) error
	// TearDown removes the wg0 interface. Called during controller shutdown
	// after all supervised children have stopped.
	TearDown(ctx context.Context) error
	// Alive reports whether the wg0 interface currently exists in the kernel.
	Alive(ctx context.Context) (bool, error)
}

// wireGuardFwMark tags every packet WireGuard emits to the underlay
// (handshake, keepalive, transport data). The nftables policies match on
// this mark together with the underlay interface and the peer endpoint, so
// no other process can use the peer exception for its own traffic. Fixed
// value, pinned in sudoers and in both nft policy files; no ip rule ever
// selects on it, so it has no routing side effects.
const (
	wireGuardFwMark = "1001"
	wgInterfaceName = "wg0"
)

// WGIfaceBringer implements WireGuardBringer using ip(8) and wg(8).
// It does NOT use wg-quick; commands are issued individually via sudo
// with pinned arguments matching the sudoers alias (no wildcards).
type WGIfaceBringer struct {
	ConfPath string
	Env      []string
	Logger   *slog.Logger
	Runner   supervisor.CommandRunner // nil → ProcessRunner{}
	// Mode selects bootstrap (zero value, the WARP DNS crutch) or the
	// permanent transport behaviour; see wgtransport.go.
	Mode WGMode
	// ConfData holds an optional rendered wg-quick configuration sourced from
	// config.yaml instead of reading ConfPath from disk.
	ConfData []byte
	// StubOwnsDNS indicates the built-in stub resolver consumes WireGuard DNS
	// entries when kresd and dnsproxy are disabled, suppressing the ignored
	// directive warning.
	StubOwnsDNS bool
	// DNSOwnerName names the resolver owning DNS when StubOwnsDNS is false
	// (e.g. "kresd" or "dnsproxy"). Defaults to "kresd" (or "stub").
	DNSOwnerName string
	// RuntimeDir overrides where staged copies live ("" = /run/wg for
	// transport mode, the historical derivation otherwise). Tests only.
	RuntimeDir string
}

// wgSysfsNetClass is the sysfs directory Alive probes for the wg0 entry.
// A variable (not a const) so tests point it at a tempdir; production
// always uses the real /sys/class/net.
var wgSysfsNetClass = "/sys/class/net"

// SysfsNetClassPtr and HandshakePollPtr expose the package's test seams to
// controller-level tests that cannot reach the unexported variables.
func SysfsNetClassPtr() *string { return &wgSysfsNetClass }

// ProcNetRoutePtr and ProcNetIPv6RoutePtr return the routing-table path seams.
func ProcNetRoutePtr() *string { return &wgProcNetRoute }

// ProcNetIPv6RoutePtr returns the IPv6 routing-table path seam.
func ProcNetIPv6RoutePtr() *string { return &wgProcNetIPv6Route }

// HandshakePollPtr returns the handshake poll interval seam.
func HandshakePollPtr() *time.Duration { return &wgHandshakePoll }

// EndpointLookupPtr exposes the endpoint resolver seam to controller-level tests.
func EndpointLookupPtr() *func(context.Context, string) ([]netip.Addr, error) {
	return &lookupWGEndpoint
}

// WireGuardFwMark is the fwmark the bringer pins on wg0.
const WireGuardFwMark = wireGuardFwMark

// StageAppliedConfRecord writes the persisted applied-conf record for the
// configured conf as a previous controller process would have left it.
func (w WGIfaceBringer) StageAppliedConfRecord(ifindex string) error {
	conf, err := w.readResolvedTransportConf(context.Background())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(w.RuntimeDir, 0o700); err != nil {
		return fmt.Errorf("create WireGuard runtime directory: %w", err)
	}
	if err := os.WriteFile(w.runtimePath(wgAppliedHashName), formatAppliedConfRecord(sha256.Sum256(conf.setconf()), ifindex), 0o600); err != nil {
		return fmt.Errorf("write applied WireGuard configuration record: %w", err)
	}
	return nil
}

type wgQuickConf struct {
	Address          string
	PrivateKey       string
	ListenPort       string
	PeerEndpointIP   string
	PeerEndpointPort string
	AllowedIPs       []string
	cleaned          []byte
}

func (w WGIfaceBringer) runner() supervisor.CommandRunner {
	if w.Runner != nil {
		return w.Runner
	}
	return supervisor.ProcessRunner{}
}

// PeerEndpoint returns the configured peer endpoint for WG firewall rules.
func (w WGIfaceBringer) PeerEndpoint() (string, string, error) {
	conf, err := parseWGQuickConf(filepath.Clean(w.ConfPath))
	if err != nil {
		return "", "", err
	}
	return conf.PeerEndpointIP, conf.PeerEndpointPort, nil
}

// PeerEndpointIP parses the configured peer endpoint IP for WG firewall rules.
func (w WGIfaceBringer) PeerEndpointIP() (string, error) {
	ip, _, err := w.PeerEndpoint()
	return ip, err
}

func parseWGQuickConf(path string) (wgQuickConf, error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return wgQuickConf{}, fmt.Errorf("open WireGuard configuration %q: %w", path, err)
	}
	return parseWGQuickConfFile(file, path)
}

func parseWGQuickConfFile(file io.ReadCloser, path string) (conf wgQuickConf, err error) {
	defer func() {
		if cerr := file.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close WireGuard configuration %q: %w", path, cerr)
		}
	}()

	var cleaned strings.Builder
	section := ""
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if nextSection, ok := parseWGQuickSection(trimmed); ok {
			section = nextSection
			cleaned.WriteString(line)
			cleaned.WriteString("\n")
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			cleaned.WriteString(line)
			cleaned.WriteString("\n")
			continue
		}
		skip, err := parseWGQuickLine(&conf, section, line, trimmed)
		if err != nil {
			return wgQuickConf{}, err
		}
		if !skip {
			cleaned.WriteString(line)
			cleaned.WriteString("\n")
		}
	}
	if err := scanner.Err(); err != nil {
		return wgQuickConf{}, fmt.Errorf("%w %q: %w", errWGReadConf, path, err)
	}
	if conf.Address == "" {
		return wgQuickConf{}, fmt.Errorf("WireGuard configuration %q has no Interface Address", path)
	}
	if conf.PeerEndpointIP == "" {
		return wgQuickConf{}, fmt.Errorf("WireGuard configuration %q has no Peer Endpoint IP", path)
	}
	conf.cleaned = []byte(cleaned.String())
	return conf, nil
}

func parseWGQuickSection(line string) (string, bool) {
	if !strings.HasPrefix(line, "[") || !strings.HasSuffix(line, "]") {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(line[1 : len(line)-1])), true
}

func parseWGQuickLine(conf *wgQuickConf, section, line, trimmed string) (bool, error) {
	key, value, found := strings.Cut(trimmed, "=")
	if !found {
		return false, fmt.Errorf("%w %q", errWGInvalidLine, line)
	}
	key = strings.ToLower(strings.TrimSpace(key))
	value = strings.TrimSpace(value)
	switch section {
	case "interface":
		return parseWGQuickInterfaceLine(conf, key, value), nil
	case "peer":
		return false, parseWGQuickPeerLine(conf, key, value)
	default:
		return false, nil
	}
}

func parseWGQuickInterfaceLine(conf *wgQuickConf, key, value string) bool {
	switch key {
	case "address":
		conf.Address = value
		return true
	case wgKeyDNS, "postup", "predown", "table", "mtu", "preup", "postdown", "saveconfig":
		return true
	case "privatekey":
		conf.PrivateKey = value
	case "listenport":
		conf.ListenPort = value
	}
	return false
}

func parseWGQuickPeerLine(conf *wgQuickConf, key, value string) error {
	switch key {
	case "endpoint":
		host, port, err := extractWGEndpoint(value)
		if err != nil {
			return err
		}
		conf.PeerEndpointIP = host
		conf.PeerEndpointPort = port
	case "allowedips":
		for _, ip := range strings.Split(value, ",") {
			if ip = strings.TrimSpace(ip); ip != "" {
				conf.AllowedIPs = append(conf.AllowedIPs, ip)
			}
		}
	}
	return nil
}

func extractWGEndpoint(value string) (string, string, error) {
	host, port, err := net.SplitHostPort(value)
	if err != nil || net.ParseIP(host) == nil {
		return "", "", fmt.Errorf("%w %q", errWGInvalidPeerEndpoint, value)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", "", fmt.Errorf("%w port %q", errWGInvalidPeerEndpoint, port)
	}
	return host, port, nil
}

func (w WGIfaceBringer) runtimePath(name string) string {
	if w.RuntimeDir != "" {
		return filepath.Join(w.RuntimeDir, name)
	}
	if w.Mode == WGModeTransport || filepath.Clean(w.ConfPath) == "/run/wg/wg0.conf" {
		return filepath.Join(WGRuntimeDir, name)
	}
	return filepath.Join(filepath.Dir(filepath.Clean(w.ConfPath)), name)
}

// SyncConfTo inspects the conf path and converges the sandbox copy plus
// the live interface onto it. It returns the content hash of the inspected
// file and whether the staged copy changed. The previous hash decides
// freshness without reading the staged copy back (no staged reads
// anywhere: hash memory lives on the caller, the bringer stays
// stateless). A nil previous hash always restages. Missing/unparseable
// files fail closed. When up and changed, the staged copy is re-applied
// live via setconf; when down, the staged copy simply waits for the next
// build, which consumes it.
func (w WGIfaceBringer) SyncConfTo(ctx context.Context, prevHash []byte) (newHash []byte, changed bool, err error) {
	if w.Mode == WGModeTransport {
		return w.syncTransport(ctx, prevHash)
	}
	confPath := filepath.Clean(w.ConfPath)
	if _, err := os.Stat(confPath); err != nil {
		return nil, false, fmt.Errorf("WireGuard configuration %q: %w", confPath, err)
	}
	conf, err := parseWGQuickConf(confPath)
	if err != nil {
		return nil, false, err
	}
	sum := sha256.Sum256(conf.cleaned)
	newHash = sum[:]
	if !bytes.Equal(prevHash, newHash) {
		if err := w.WriteStagedConf(conf); err != nil {
			return nil, false, err
		}
		changed = true
	}
	alive, err := w.Alive(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("check WireGuard interface: %w", err)
	}
	if alive && changed {
		if err := w.ApplyLiveConf(ctx); err != nil {
			return nil, false, err
		}
	}
	return newHash, changed, nil
}

// WriteStagedConf refreshes the sandbox copies (cleaned setconf + peer
// nft defines) from a freshly parsed conf. Unconditional: callers decide
// freshness via hash compare before calling.
func (w WGIfaceBringer) WriteStagedConf(conf wgQuickConf) error {
	setconfPath := w.runtimePath("wg0-setconf.conf")
	peerPath := w.runtimePath("wg-peer.nft")
	if err := os.MkdirAll(filepath.Dir(setconfPath), 0o700); err != nil {
		return fmt.Errorf("create WireGuard runtime directory: %w", err)
	}
	if err := os.WriteFile(setconfPath, conf.cleaned, 0o600); err != nil {
		return fmt.Errorf("%w: %w", errWGWriteCleanedConf, err)
	}
	return w.writePeerDefFile(peerPath, conf)
}

// writePeerDefFile renders the peer nft defines, preserving an
// UNDERLAY_DEV line written earlier by assembleController: it resolves
// the device before bootstrap policy load, while BringUp runs after.
// Overwriting it here drops the define the strict load needs (observed
// live: transition abort on unknown identifier). Fresh directory (no
// preexisting file) keeps the two peer defines.
func (w WGIfaceBringer) writePeerDefFile(peerPath string, conf wgQuickConf) error {
	peerDef := fmt.Sprintf("define WG_PEER_IP = %s;\ndefine WG_PEER_PORT = %s;\n", conf.PeerEndpointIP, conf.PeerEndpointPort)
	if prev, err := os.ReadFile(filepath.Clean(peerPath)); err == nil {
		for line := range strings.Lines(string(prev)) {
			if trimmed, _, _ := strings.Cut(strings.TrimSpace(line), ";"); strings.HasPrefix(trimmed, "define UNDERLAY_DEV") {
				peerDef += strings.TrimSpace(line) + "\n"
			}
		}
	}
	if err := os.WriteFile(peerPath, []byte(peerDef), 0o600); err != nil {
		return fmt.Errorf("%w: %w", errWGWritePeerNFT, err)
	}
	return nil
}

// ApplyLiveConf re-applies the staged copy onto a live wg0 without
// tearing the interface down. Callers ensure the staged copy is current
// first (SyncConfTo does); peers re-handshake on the new config.
func (w WGIfaceBringer) ApplyLiveConf(ctx context.Context) error {
	if err := w.runWGCommand(ctx, "/usr/bin/wg", "setconf", "wg0", w.runtimePath("wg0-setconf.conf")); err != nil {
		return fmt.Errorf("apply updated WireGuard configuration: %w", err)
	}
	if err := w.runWGCommand(ctx, "/usr/bin/wg", "set", "wg0", "fwmark", wireGuardFwMark); err != nil {
		return fmt.Errorf("apply WireGuard fwmark after live configuration: %w", err)
	}
	return nil
}

func (w WGIfaceBringer) BringUp(ctx context.Context) error {
	if w.Mode == WGModeTransport {
		return w.bringUpTransport(ctx)
	}
	// Every build inspects the conf path first: the user may swap
	// wg0.conf at any moment, and the sandbox copy plus the live
	// interface must follow the file, never a stale cache. A nil
	// previous hash always restages (today's unconditional write) and
	// re-applies live when up.
	if _, _, err := w.SyncConfTo(ctx, nil); err != nil {
		return err
	}
	alive, err := w.Alive(ctx)
	if err != nil {
		return fmt.Errorf("check WireGuard interface: %w", err)
	}
	if alive {
		return nil
	}
	setconfPath := w.runtimePath("wg0-setconf.conf")
	if err := w.runWGCommand(ctx, "/usr/sbin/ip", "link", "add", "wg0", "type", "wireguard"); err != nil {
		return err
	}
	if err := w.runWGCommand(ctx, "/usr/bin/wg", "setconf", "wg0", setconfPath); err != nil {
		return w.cleanupAfterBringUpFailure(ctx, err)
	}
	// Tag WireGuard-emitted underlay packets AFTER setconf (a setconf
	// without an FwMark line would clear it): the nft peer exception
	// admits only marked packets, so the mark must be in place before
	// the interface carries anything. Its exact argv is pinned in sudoers.
	if err := w.runWGCommand(ctx, "/usr/bin/wg", "set", "wg0", "fwmark", wireGuardFwMark); err != nil {
		return w.cleanupAfterBringUpFailure(ctx, err)
	}
	if err := w.runWGCommand(ctx, "/usr/sbin/ip", "link", "set", "wg0", "up"); err != nil {
		return w.cleanupAfterBringUpFailure(ctx, err)
	}
	// The root-owned helper applies the parsed interface address, the
	// peer host route through the underlay, the DNS-only resolver routes
	// via wg0, and the 127.0.0.2/127.0.0.3 shim to the elected resolver.
	// It NEVER installs a default route: warp data stays direct, wg0 is a
	// bootstrap-DNS crutch. Exact argv is pinned in sudoers and in the
	// ephemeral contract test.
	if err := w.runWGCommand(ctx, "/usr/local/bin/wdns-wg-setup", "--dns-only"); err != nil {
		return w.cleanupAfterBringUpFailure(ctx, err)
	}
	// Queue one datagram into wg0 so the first handshake starts: WireGuard
	// initiates only once data is queued, and nothing has sent anything yet
	// this early in startup. The peer answers the initiation regardless of
	// the inner packet, which targets TEST-NET-1 and dies silently upstream.
	// Best effort only (a stimulus failure is logged, never fatal):
	// the --verify gate decides success.
	logWireGuardHandshakeStimulus(ctx, w.Logger, triggerWireGuardHandshake)
	// The helper's verify mode checks for an established WireGuard handshake
	// before WARP is allowed to start.
	if err := w.runWGCommand(ctx, "/usr/local/bin/wdns-wg-setup", "--verify"); err != nil {
		return w.cleanupAfterBringUpFailure(ctx, err)
	}
	return nil
}

func logWireGuardHandshakeStimulus(ctx context.Context, logger *slog.Logger, send func() error) {
	if err := send(); err != nil && logger != nil {
		logging.Emit(ctx, logger, slog.LevelDebug, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardStimulusFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "WireGuard handshake stimulus failed",
			Err:       err,
			Attrs:     []slog.Attr{slog.Group("interface", slog.String("name", wgInterfaceName))},
		})
	}
}

func dialWireGuardHandshake() (net.Conn, error) {
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 53})
	if err != nil {
		return nil, fmt.Errorf("dial WireGuard handshake stimulus: %w", err)
	}
	return conn, nil
}

// triggerWireGuardHandshake queues one datagram into wg0 so the first
// handshake starts. Best effort only; the --verify gate decides success.
func triggerWireGuardHandshake() error {
	return triggerWireGuardHandshakeWithDial(dialWireGuardHandshake)
}

func triggerWireGuardHandshakeWithDial(dial func() (net.Conn, error)) error {
	conn, err := dial()
	if err != nil {
		return err
	}
	return triggerWireGuardHandshakeConn(conn)
}

func triggerWireGuardHandshakeConn(conn net.Conn) (err error) {
	defer func() {
		if cerr := conn.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("set WireGuard handshake deadline: %w", err)
	}
	if _, err := conn.Write([]byte{0}); err != nil {
		return fmt.Errorf("send WireGuard handshake stimulus: %w", err)
	}
	return nil
}

func (w WGIfaceBringer) cleanupAfterBringUpFailure(ctx context.Context, original error) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	teardownArg := "--teardown"
	stage := "routes"
	if w.Mode == WGModeTransport {
		teardownArg = "--transport-teardown"
		stage = "endpoint_routes"
	}
	if teardownErr := w.runWGCommand(cleanupCtx, wgSetupHelperPath, teardownArg); teardownErr != nil && w.Logger != nil {
		logging.Emit(cleanupCtx, w.Logger, slog.LevelError, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "WireGuard route cleanup failed",
			Err:       teardownErr,
			ErrorCode: contracts.CodeWireGuard,
			Attrs: []slog.Attr{
				slog.Group("interface", slog.String("name", wgInterfaceName)),
				slog.String("stage", stage),
			},
		})
	}
	if cleanupErr := w.runWGCommand(cleanupCtx, "/usr/sbin/ip", "link", "del", "wg0"); cleanupErr != nil && w.Logger != nil {
		logging.Emit(cleanupCtx, w.Logger, slog.LevelError, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "WireGuard interface cleanup failed",
			Err:       cleanupErr,
			ErrorCode: contracts.CodeWireGuard,
			Attrs: []slog.Attr{
				slog.Group("interface", slog.String("name", wgInterfaceName)),
				slog.String("stage", "interface"),
			},
		})
	}
	return original
}

func (w WGIfaceBringer) TearDown(ctx context.Context) error {
	if w.Mode == WGModeTransport {
		return w.tearDownTransport(ctx)
	}
	alive, err := w.Alive(ctx)
	if err != nil {
		return fmt.Errorf("check WireGuard interface: %w", err)
	}
	if !alive {
		return nil
	}
	if err := w.runWGCommand(ctx, "/usr/local/bin/wdns-wg-setup", "--teardown"); err != nil && w.Logger != nil {
		logging.Emit(ctx, w.Logger, slog.LevelError, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "WireGuard route cleanup failed",
			Err:       err,
			ErrorCode: contracts.CodeWireGuard,
			Attrs: []slog.Attr{
				slog.Group("interface", slog.String("name", wgInterfaceName)),
				slog.String("stage", "routes"),
			},
		})
	}
	return w.runWGCommand(ctx, "/usr/sbin/ip", "link", "del", "wg0")
}

func (w WGIfaceBringer) Alive(ctx context.Context) (bool, error) {
	// Existence probe via sysfs, never via child: the converge loop calls
	// Alive every tick, and in retired steady state wg0 is down BY DESIGN.
	// Spawning `ip link show` for that answer streamed
	// `Device "wg0" does not exist.` to the logs at 1Hz forever (plus a
	// sudo fork per tick). Existence in sysfs is exactly what the old
	// probe tested (exit 0), minus noise and fork.
	if _, err := os.Stat(filepath.Join(wgSysfsNetClass, "wg0")); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("inspect WireGuard interface: %w", err)
	}
	return true, nil
}

// ReadTransferCounters reads wg0 RX/TX byte counters directly from sysfs
// without spawning a subprocess.
func (w WGIfaceBringer) ReadTransferCounters(context.Context) (rxBytes, txBytes int64, err error) {
	rxBytes, err = readSysfsInt64(filepath.Join(wgSysfsNetClass, "wg0", "statistics", "rx_bytes"))
	if err != nil {
		return 0, 0, err
	}
	txBytes, err = readSysfsInt64(filepath.Join(wgSysfsNetClass, "wg0", "statistics", "tx_bytes"))
	if err != nil {
		return 0, 0, err
	}
	return rxBytes, txBytes, nil
}

func readSysfsInt64(path string) (int64, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return 0, fmt.Errorf("read WireGuard counter: %w", err)
	}
	value, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse WireGuard counter: %w", err)
	}
	return value, nil
}

// WGStatus is the read-only `wdns-wg-setup --status` snapshot for the
// startup dossier: presence, addresses, peer endpoint, latest-handshake
// epoch and transfer counters. Absence is data (retired-by-design), never
// an error; only tool failures and malformed output error.
type WGStatus struct {
	Interface            string   `json:"interface"`
	Present              bool     `json:"present"`
	Up                   bool     `json:"up"`
	PeerConfigured       bool     `json:"peer_configured"`
	Addresses            []string `json:"addresses"`
	PeerEndpoint         string   `json:"peer_endpoint"`
	LatestHandshakeEpoch int64    `json:"latest_handshake_epoch"`
	TransferRxBytes      int64    `json:"transfer_rx_bytes"`
	TransferTxBytes      int64    `json:"transfer_tx_bytes"`
}

// ParseWGStatus decodes helper output strictly: the helper and the
// gateway ship in one image, so drift fails loudly instead of silently
// misreading a reshaped snapshot.
func ParseWGStatus(data []byte) (WGStatus, error) {
	var status WGStatus
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&status); err != nil {
		return WGStatus{}, fmt.Errorf("decode wg0 status: %w", err)
	}
	if status.Interface != "wg0" {
		return WGStatus{}, fmt.Errorf("decode wg0 status: interface %q", status.Interface)
	}
	if status.Addresses == nil {
		status.Addresses = []string{}
	}
	return status, nil
}

// Status runs the pinned read-only helper verb and parses its snapshot.
// A nonzero helper exit is a tool failure (loud); interface absence
// arrives as Present=false with nil error.
func (w WGIfaceBringer) Status(ctx context.Context) (WGStatus, error) {
	result, err := w.runner().RunCommand(ctx, supervisor.CommandSpec{
		Path:      "/usr/bin/sudo",
		Args:      []string{"/usr/local/bin/wdns-wg-setup", "--status"},
		Env:       w.Env,
		Component: "wireguard",
		Logger:    w.Logger,
	}, 10*time.Second)
	if err != nil {
		return WGStatus{}, fmt.Errorf("inspect WireGuard status: %w", err)
	}
	if result.Exit.Code != 0 {
		return WGStatus{}, fmt.Errorf("wg0 status inspection failed: %s", result.Exit.Stderr)
	}
	return ParseWGStatus([]byte(result.Exit.Stdout))
}

// FormatHandshakeAgo renders a handshake epoch for the dossier ("12s
// ago", "never" for epoch 0). Future epochs clamp to "0s ago": clock
// skew must not print negative durations.
func FormatHandshakeAgo(epoch int64, now time.Time) string {
	if epoch <= 0 {
		return "never"
	}
	ago := max(now.Unix()-epoch, 0)
	if ago < 60 {
		return fmt.Sprintf("%ds ago", ago)
	}
	if ago < 3600 {
		return fmt.Sprintf("%dm ago", ago/60)
	}
	return fmt.Sprintf("%dh ago", ago/3600)
}

func (w WGIfaceBringer) runWGCommand(ctx context.Context, args ...string) error {
	result, err := w.runner().RunCommand(ctx, supervisor.CommandSpec{
		Path:      "/usr/bin/sudo",
		Args:      args,
		Env:       w.Env,
		Component: "wireguard",
		Logger:    w.Logger,
	}, 10*time.Second)
	if err != nil {
		return fmt.Errorf("run WireGuard command: %w", err)
	}
	if result.Exit.Code != 0 {
		return fmt.Errorf("WireGuard command %q failed: %s", args, result.Exit.Stderr)
	}
	return nil
}
