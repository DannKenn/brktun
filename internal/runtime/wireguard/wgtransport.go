//go:build linux

package wireguard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

// WireGuard transport mode (WIREGUARD_ENABLED=true, WARP_ENABLED=false):
// wg0 is the permanent and ONLY egress. The nft policy (egress-wgonly.nft)
// is the enforcement; this file is the plumbing that makes the tunnel
// carry the traffic and proves nothing here can widen the policy.
const (
	// WGTransportConfPath is the only accepted transport conf location:
	// a read-only mount, pinned in the helper (root reads it independently).
	WGTransportConfPath = "/etc/wireguard/wg0.conf"
	// WGRuntimeDir holds the staged setconf copy and the policy fragment.
	WGRuntimeDir = "/run/wg"
	// WGTransportPeerRulePath is the single-writer nft fragment included by
	// egress-wgonly.nft inside its output chain.
	WGTransportPeerRulePath = "/run/wg/wg-transport-peer.nft"
	// WGTransportPeerIngressRulePath is the single-writer nft fragment
	// included by egress-wgonly.nft inside its input chain: the peer's own
	// unsolicited datagrams (and, for an IPv6 endpoint, on-link neighbour
	// discovery) on the underlay device are the only unsolicited underlay
	// ingress the policy admits besides the published services.
	WGTransportPeerIngressRulePath = "/run/wg/wg-transport-peer-in.nft"

	wgSetupHelperPath           = "/usr/local/bin/wdns-wg-setup"
	wgSetconfName               = "wg0-setconf.conf"
	wgTransportRenderedConfName = "wg0-transport.conf"
	wgAppliedHashName           = "wg0-setconf.sha256"
	wgPeerRuleName              = "wg-transport-peer.nft"
	wgPeerInRuleName            = "wg-transport-peer-in.nft"
	wgUnderlayAttempts          = 3
	wgUnderlayRetry             = 200 * time.Millisecond
	wgStimulusPort              = 9
	wgStimulusDeadline          = 2 * time.Second
	wgRouteFlagUp               = 0x1
	wgRouteFlagReject           = 0x200
)

// WGMode selects the WGIfaceBringer behaviour. The zero value is the
// existing WARP-bootstrap DNS crutch, so every pre-existing caller keeps
// its behaviour without naming a mode.
type WGMode int

const (
	// WGModeBootstrap is the ephemeral WARP bootstrap crutch (unchanged).
	WGModeBootstrap WGMode = iota
	// WGModeTransport is the permanent full-tunnel transport.
	WGModeTransport
)

// WGTransportPlan is the secret-free summary of a validated transport conf.
type WGTransportPlan struct {
	PeerIP      string
	PeerPort    string
	UnderlayDev string
	Addresses   []string
	AllowedIPs  []string
	MTU         int
	Warnings    []string
}

// WGTransportBringer is the narrow controller-facing contract of the
// transport mode.
type WGTransportBringer interface {
	WireGuardBringer
	PrepareTransport(ctx context.Context) (WGTransportPlan, error)
	Status(ctx context.Context) (WGStatus, error)
	WaitHandshake(ctx context.Context, timeout time.Duration) error
}

// Procfs route tables and poll interval: variables only so tests point
// them at fixtures; production always reads the real kernel views.
var (
	wgProcNetRoute     = "/proc/net/route"
	wgProcNetIPv6Route = "/proc/net/ipv6_route"
	wgHandshakePoll    = time.Second
	// wgDNSWarned makes the "DNS ignored" WARN fire once per process.
	wgDNSWarned atomic.Bool
	// wgTransportMu serializes transport staging, applied-hash lifecycle,
	// and kernel helper commands across concurrent lifecycle callers.
	wgTransportMu sync.Mutex
)

var wgDeviceName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func (w WGIfaceBringer) transportDir() string {
	if w.RuntimeDir != "" {
		return w.RuntimeDir
	}
	return WGRuntimeDir
}

func (w WGIfaceBringer) readTransportConf() (wgTransportConf, error) {
	if len(w.ConfData) > 0 {
		return parseWGTransportConf(w.ConfData)
	}
	return readWGTransportConf(w.ConfPath)
}

func (w WGIfaceBringer) readResolvedTransportConf(ctx context.Context) (wgTransportConf, error) {
	conf, err := w.readTransportConf()
	if err != nil {
		return wgTransportConf{}, err
	}
	return conf.resolveEndpoint(ctx)
}

// writeRenderedTransportConf stages the config the privileged helper reads.
// File-backed literal endpoints keep using the mounted file directly; inline
// configs and resolved hostname endpoints are copied as canonical config so
// the helper and policy always see the same pinned IP literal.
func (w WGIfaceBringer) writeRenderedTransportConf(conf wgTransportConf) error {
	path := w.runtimePath(wgTransportRenderedConfName)
	if len(w.ConfData) == 0 && conf.endpointHost == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %w", errWGStageConf, err)
		}
		return nil
	}
	data := w.ConfData
	if conf.endpointHost != "" {
		data = conf.quickConf()
	}
	if err := writeWGAtomic(path, data); err != nil {
		return fmt.Errorf("%w: %w", errWGStageConf, err)
	}
	return nil
}

// PrepareTransport validates the conf and stages everything the policy load
// and BringUp need. It runs no command and needs no privilege.
func (w WGIfaceBringer) PrepareTransport(ctx context.Context) (WGTransportPlan, error) {
	wgTransportMu.Lock()
	defer wgTransportMu.Unlock()

	conf, err := w.readResolvedTransportConf(ctx)
	if err != nil {
		return WGTransportPlan{}, err
	}
	dev, err := resolveWGUnderlay(ctx, conf.endpoint.Addr())
	if err != nil {
		return WGTransportPlan{}, err
	}
	if err := os.MkdirAll(w.transportDir(), 0o700); err != nil {
		return WGTransportPlan{}, fmt.Errorf("%w: %w", errWGCreateRuntimeDir, err)
	}
	if err := w.writeRenderedTransportConf(conf); err != nil {
		return WGTransportPlan{}, err
	}
	if err := writeWGAtomic(w.runtimePath(wgSetconfName), conf.setconf()); err != nil {
		return WGTransportPlan{}, fmt.Errorf("%w: %w", errWGStageConf, err)
	}
	if err := writeWGAtomic(w.runtimePath(wgPeerRuleName), []byte(conf.peerRule(dev))); err != nil {
		return WGTransportPlan{}, fmt.Errorf("%w: %w", errWGStagePeerRule, err)
	}
	if err := writeWGAtomic(w.runtimePath(wgPeerInRuleName), []byte(conf.peerIngressRule(dev))); err != nil {
		return WGTransportPlan{}, fmt.Errorf("%w: %w", errWGStagePeerInRule, err)
	}
	plan := conf.plan(dev)
	if conf.dnsIgnored && (!w.StubOwnsDNS || len(conf.dnsServers) == 0) {
		owner := w.effectiveDNSOwner()
		plan.Warnings = append(plan.Warnings, "DNS directive ignored: "+owner+" owns DNS resolution")
		if w.Logger != nil && wgDNSWarned.CompareAndSwap(false, true) {
			logging.Emit(ctx, w.Logger, slog.LevelWarn, logging.Record{
				Component: logging.ComponentWireGuard,
				Action:    logging.EventWireGuardDNSIgnored,
				Message:   "WireGuard DNS directive ignored; " + owner + " owns DNS resolution",
				Attrs:     []slog.Attr{slog.Group("interface", slog.String("name", wgInterfaceName))},
			})
		}
	}
	return plan, nil
}

func (w WGIfaceBringer) effectiveDNSOwner() string {
	if w.DNSOwnerName != "" {
		return w.DNSOwnerName
	}
	if w.StubOwnsDNS {
		return "stub"
	}
	return "kresd"
}

func (c wgTransportConf) plan(dev string) WGTransportPlan {
	plan := WGTransportPlan{
		PeerIP:      c.endpoint.Addr().String(),
		PeerPort:    strconv.Itoa(int(c.endpoint.Port())),
		UnderlayDev: dev,
		MTU:         c.mtu,
	}
	for _, prefix := range c.addresses {
		plan.Addresses = append(plan.Addresses, prefix.String())
	}
	for _, prefix := range c.allowedIPs {
		plan.AllowedIPs = append(plan.AllowedIPs, prefix.String())
	}
	return plan
}

// peerRule renders the policy fragment: the ONLY underlay exception.
// Marked packets (fwmark 1001 is set by the kernel WireGuard socket only)
// to the one endpoint on the one underlay device. For an IPv6 endpoint the
// link's neighbour discovery must also pass, or the underlay next hop could
// never be resolved; hop limit 255 keeps it strictly on-link.
// WGSetupHelperPath is the privileged helper the bringer invokes via sudo.
const WGSetupHelperPath = wgSetupHelperPath

// PeerRuleForConf renders the nft peer-rule fragment for a transport conf.
func PeerRuleForConf(ctx context.Context, data []byte, dev string) (string, error) {
	conf, err := parseWGTransportConf(data)
	if err != nil {
		return "", err
	}
	conf, err = conf.resolveEndpoint(ctx)
	if err != nil {
		return "", err
	}
	return conf.peerRule(dev), nil
}

// PeerIngressRuleForConf renders the nft peer-ingress fragment (input chain)
// for a transport conf.
func PeerIngressRuleForConf(ctx context.Context, data []byte, dev string) (string, error) {
	conf, err := parseWGTransportConf(data)
	if err != nil {
		return "", err
	}
	conf, err = conf.resolveEndpoint(ctx)
	if err != nil {
		return "", err
	}
	return conf.peerIngressRule(dev), nil
}

// peerIngressRule renders the input-chain counterpart of peerRule: the only
// unsolicited underlay ingress besides the published services. It admits the
// peer's own datagrams (source = endpoint address and port, on the underlay
// device, and the configured ListenPort when one is pinned) so a handshake,
// keepalive or data packet the peer initiates still arrives once conntrack
// has forgotten the flow; replies to the gateway's own packets are covered
// by the established/related accept. For an IPv6 endpoint on-link neighbour
// discovery (hop limit 255) is admitted for the same device.
func (c wgTransportConf) peerIngressRule(dev string) string {
	addr, port := c.endpoint.Addr(), c.endpoint.Port()
	family := "ip"
	if addr.Is6() {
		family = "ip6"
	}
	rule := fmt.Sprintf("iifname %q %s saddr %s udp sport %d", dev, family, addr, port)
	if c.listenPort != "" && c.listenPort != "0" {
		rule += " udp dport " + c.listenPort
	}
	rule += " accept\n"
	if addr.Is6() {
		rule += fmt.Sprintf("iifname %q ip6 nexthdr icmpv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept\n", dev)
	}
	return rule
}

func (c wgTransportConf) peerRule(dev string) string {
	addr, port := c.endpoint.Addr(), c.endpoint.Port()
	family := "ip"
	if addr.Is6() {
		family = "ip6"
	}
	rule := fmt.Sprintf("%s daddr %s udp dport %d oifname %q meta mark %s accept\n", family, addr, port, dev, wireGuardFwMark)
	if addr.Is6() {
		rule += fmt.Sprintf("ip6 nexthdr icmpv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 oifname %q accept\n", dev)
	}
	return rule
}

// resolveWGUnderlay returns the device of the longest-prefix, lowest-metric
// route covering the endpoint, never wg0, lo or the endpoint's own host
// route (the helper recomputes the same selection when it installs that
// route, so policy device and route device cannot diverge).
func resolveWGUnderlay(ctx context.Context, endpoint netip.Addr) (string, error) {
	return resolveWGUnderlayWith(ctx, endpoint, lookupWGUnderlay, WaitWGUnderlay)
}

func resolveWGUnderlayWith(ctx context.Context, endpoint netip.Addr, lookup func(netip.Addr) (string, error), wait func(context.Context, time.Duration) error) (string, error) {
	var err error
	for range wgUnderlayAttempts {
		var dev string
		if dev, err = lookup(endpoint); err == nil {
			return dev, nil
		}
		if err := wait(ctx, wgUnderlayRetry); err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("resolve underlay device for the WireGuard endpoint: %w", err)
}

func WaitWGUnderlay(ctx context.Context, delay time.Duration) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("wait for WireGuard underlay: %w", ctx.Err())
	case <-time.After(delay):
		return nil
	}
}

type wgRouteEntry struct {
	dest   netip.Addr
	plen   int
	metric uint64
	dev    string
}

func lookupWGUnderlay(endpoint netip.Addr) (string, error) {
	path, parse := wgProcNetRoute, parseProcNetRoute
	if endpoint.Is6() {
		path, parse = wgProcNetIPv6Route, parseProcNetIPv6Route
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read WireGuard route table: %w", err)
	}
	var best *wgRouteEntry
	for _, route := range parse(data) {
		if route.dev == "wg0" || route.dev == "lo" || !wgDeviceName.MatchString(route.dev) {
			continue
		}
		prefix, err := route.dest.Prefix(route.plen)
		if err != nil || !prefix.Contains(endpoint) {
			continue
		}
		if route.plen == endpoint.BitLen() && route.dest == endpoint {
			continue
		}
		if best == nil || route.plen > best.plen || (route.plen == best.plen && route.metric < best.metric) {
			chosen := route
			best = &chosen
		}
	}
	if best == nil {
		return "", errors.New("no underlay route covers the endpoint")
	}
	return best.dev, nil
}

func parseProcNetRoute(data []byte) []wgRouteEntry {
	var routes []wgRouteEntry
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[0] == "Iface" {
			continue
		}
		dest, destErr := parseHexU32(fields[1])
		flags, flagsErr := strconv.ParseUint(fields[3], 16, 32)
		metric, metricErr := strconv.ParseUint(fields[6], 10, 32)
		mask, maskErr := parseHexU32(fields[7])
		if destErr != nil || flagsErr != nil || metricErr != nil || maskErr != nil ||
			flags&wgRouteFlagUp == 0 || flags&wgRouteFlagReject != 0 {
			continue
		}
		var raw [4]byte
		binary.NativeEndian.PutUint32(raw[:], dest)
		routes = append(routes, wgRouteEntry{
			dest: netip.AddrFrom4(raw), plen: bits.OnesCount32(mask), metric: metric, dev: fields[0],
		})
	}
	return routes
}

func parseHexU32(text string) (uint32, error) {
	value, err := strconv.ParseUint(text, 16, 32)
	return uint32(value), err
}

func parseProcNetIPv6Route(data []byte) []wgRouteEntry {
	var routes []wgRouteEntry
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) < 10 || len(fields[0]) != 32 {
			continue
		}
		plen, plenErr := strconv.ParseUint(fields[1], 16, 8)
		metric, metricErr := strconv.ParseUint(fields[5], 16, 32)
		flags, flagsErr := strconv.ParseUint(fields[8], 16, 32)
		var raw [16]byte
		decoded, hexErr := hex.DecodeString(fields[0])
		if hexErr != nil || copy(raw[:], decoded) != len(raw) || plenErr != nil || metricErr != nil || flagsErr != nil ||
			plen > 128 || flags&wgRouteFlagUp == 0 || flags&wgRouteFlagReject != 0 {
			continue
		}
		routes = append(routes, wgRouteEntry{dest: netip.AddrFrom16(raw), plen: int(plen), metric: metric, dev: fields[9]})
	}
	return routes
}

// writeWGAtomic writes via a sibling temp file and rename: nft (root) must
// never read a half-written fragment.
func writeWGAtomic(path string, data []byte) error {
	return writeWGAtomicWithOps(path, data, os.Rename, os.Remove)
}

func writeWGAtomicWithOps(path string, data []byte, rename func(string, string) error, remove func(string) error) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open WireGuard configuration directory: %w", err)
	}
	tmp := path + ".tmp"
	writeErr := root.WriteFile(filepath.Base(tmp), data, 0o600)
	if closeErr := root.Close(); writeErr != nil || closeErr != nil {
		return errors.Join(writeErr, closeErr)
	}
	if err := rename(tmp, path); err != nil {
		if rmErr := remove(tmp); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			return errors.Join(err, rmErr)
		}
		return err
	}
	return nil
}

// stageTransport re-reads the conf, proves the loaded policy still matches
// it, and refreshes the staged setconf. The policy fragment is NEVER
// rewritten here: only PrepareTransport (followed by a policy load) may
// change what the firewall admits.
func (w WGIfaceBringer) stageTransport(ctx context.Context) (wgTransportConf, error) {
	conf, err := w.readResolvedTransportConf(ctx)
	if err != nil {
		return wgTransportConf{}, err
	}
	dev, err := resolveWGUnderlay(ctx, conf.endpoint.Addr())
	if err != nil {
		return wgTransportConf{}, err
	}
	staged, err := os.ReadFile(w.runtimePath(wgPeerRuleName))
	stagedIn, errIn := os.ReadFile(w.runtimePath(wgPeerInRuleName))
	if err != nil || !bytes.Equal(staged, []byte(conf.peerRule(dev))) ||
		errIn != nil || !bytes.Equal(stagedIn, []byte(conf.peerIngressRule(dev))) {
		return wgTransportConf{}, errWGMissingOrStalePolicy
	}
	if err := w.writeRenderedTransportConf(conf); err != nil {
		return wgTransportConf{}, err
	}
	if err := writeWGAtomic(w.runtimePath(wgSetconfName), conf.setconf()); err != nil {
		return wgTransportConf{}, fmt.Errorf("%w: %w", errWGStageConf, err)
	}
	return conf, nil
}

func readWGIfIndex() (string, bool) {
	ifacePath := filepath.Join(wgSysfsNetClass, "wg0")
	info, err := os.Stat(ifacePath)
	if err != nil {
		return "", false
	}
	if !info.IsDir() {
		// Existing hermetic unit tests create sysfs/wg0 as a stub file without an ifindex entry.
		return "", true
	}
	data, err := os.ReadFile(filepath.Clean(filepath.Join(ifacePath, "ifindex")))
	if err != nil {
		return "", false
	}
	raw := strings.TrimSpace(string(data))
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return "", false
	}
	return strconv.FormatInt(n, 10), true
}

func formatAppliedConfRecord(sum [sha256.Size]byte, ifindex string) []byte {
	hexSum := hex.EncodeToString(sum[:])
	if ifindex == "" {
		return []byte(hexSum + "\n")
	}
	return []byte(hexSum + " ifindex=" + ifindex + "\n")
}

func (w WGIfaceBringer) appliedConfMatches(sum [sha256.Size]byte) bool {
	ifindex, ok := readWGIfIndex()
	if !ok {
		return false
	}
	data, err := os.ReadFile(w.runtimePath(wgAppliedHashName))
	if err != nil {
		return false
	}
	got := strings.TrimSpace(string(data))
	want := strings.TrimSpace(string(formatAppliedConfRecord(sum, ifindex)))
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (w WGIfaceBringer) writeAppliedConfHash(sum [sha256.Size]byte) error {
	ifindex, ok := readWGIfIndex()
	if !ok {
		// In hermetic fake-runner tests sysfs/wg0 may not exist yet during initial BringUp;
		// if sysfs/wg0 exists as a directory without a valid ifindex, do not persist.
		if info, err := os.Stat(filepath.Join(wgSysfsNetClass, "wg0")); err == nil && info.IsDir() {
			return errors.New("WireGuard sysfs directory missing valid ifindex")
		}
		ifindex = ""
	}
	return writeWGAtomic(w.runtimePath(wgAppliedHashName), formatAppliedConfRecord(sum, ifindex))
}

// recordAppliedConfHash persists the applied-configuration hash; a failure
// only costs the next sync a redundant setconf, so it is logged, not returned.
func (w WGIfaceBringer) recordAppliedConfHash(ctx context.Context, sum [sha256.Size]byte) {
	if err := w.writeAppliedConfHash(sum); err != nil && w.Logger != nil {
		logging.Emit(ctx, w.Logger, slog.LevelDebug, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardHashFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to write WireGuard applied configuration hash",
			Err:       err,
			Attrs: []slog.Attr{
				slog.Group("interface", slog.String("name", wgInterfaceName)),
				slog.String("operation", "write"),
			},
		})
	}
}

func (w WGIfaceBringer) clearAppliedConfHash(ctx context.Context) {
	if err := os.Remove(w.runtimePath(wgAppliedHashName)); err != nil && !errors.Is(err, fs.ErrNotExist) && w.Logger != nil {
		logging.Emit(ctx, w.Logger, slog.LevelDebug, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardHashFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "Failed to remove WireGuard applied configuration hash",
			Err:       err,
			Attrs: []slog.Attr{
				slog.Group("interface", slog.String("name", wgInterfaceName)),
				slog.String("operation", "remove"),
			},
		})
	}
}

// ResetAppliedConfHash removes any persisted applied-configuration hash so the
// next BringUp unconditionally applies wg setconf (used at controller startup).
func (w WGIfaceBringer) ResetAppliedConfHash() {
	wgTransportMu.Lock()
	defer wgTransportMu.Unlock()
	w.clearAppliedConfHash(context.Background())
}

// ForceBringUp re-applies WireGuard configuration unconditionally via `wg setconf`
// even if `wg0` is already alive with an unchanged configuration hash (e.g., when
// recovering from a stale handshake).
func (w WGIfaceBringer) ForceBringUp(ctx context.Context) error {
	if w.Mode == WGModeTransport {
		return w.bringUpTransportWithForce(ctx, true)
	}
	return w.BringUp(ctx)
}

func (w WGIfaceBringer) bringUpTransport(ctx context.Context) error {
	return w.bringUpTransportWithForce(ctx, false)
}

func (w WGIfaceBringer) bringUpTransportWithForce(ctx context.Context, forceSetconf bool) error {
	wgTransportMu.Lock()
	defer wgTransportMu.Unlock()

	conf, err := w.stageTransport(ctx)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(conf.setconf())
	alive, err := w.Alive(ctx)
	if err != nil {
		return fmt.Errorf("check WireGuard interface: %w", err)
	}
	created := false
	if !alive {
		if err := w.runWGCommand(ctx, "/usr/sbin/ip", "link", "add", "wg0", "type", "wireguard"); err != nil {
			return err
		}
		created = true
	}
	fail := func(err error) error {
		w.clearAppliedConfHash(ctx)
		if created {
			return w.cleanupAfterBringUpFailure(ctx, err)
		}
		return err
	}
	needSetconf := created || forceSetconf || !w.appliedConfMatches(sum)
	if needSetconf {
		// Invalidate any prior applied hash before mutating kernel state so a
		// failed or partial wg setconf can never leave an older hash on disk.
		w.clearAppliedConfHash(ctx)
		// setconf errors are withheld: wg echoes the offending line, which is
		// key material. The staged file is rendered from validated values, so
		// this path never fires on user text anyway.
		if err := w.runWGCommandQuiet(ctx, "/usr/bin/wg", "setconf", "wg0", w.runtimePath(wgSetconfName)); err != nil {
			return fail(err)
		}
	}
	if err := w.runWGCommand(ctx, wgSetupHelperPath, "--transport-up"); err != nil {
		return fail(err)
	}
	if needSetconf {
		w.recordAppliedConfHash(ctx, sum)
	}
	return nil
}

func (w WGIfaceBringer) tearDownTransport(ctx context.Context) error {
	wgTransportMu.Lock()
	defer wgTransportMu.Unlock()

	w.clearAppliedConfHash(ctx)
	alive, err := w.Alive(ctx)
	if err != nil {
		return fmt.Errorf("check WireGuard interface: %w", err)
	}
	if err := w.runWGCommand(ctx, wgSetupHelperPath, "--transport-teardown"); err != nil && w.Logger != nil {
		logging.Emit(ctx, w.Logger, slog.LevelError, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "WireGuard endpoint route cleanup failed",
			Err:       err,
			ErrorCode: contracts.CodeWireGuard,
			Attrs: []slog.Attr{
				slog.Group("interface", slog.String("name", wgInterfaceName)),
				slog.String("stage", "endpoint_routes"),
			},
		})
	}
	if !alive {
		return nil
	}
	return w.runWGCommand(ctx, "/usr/sbin/ip", "link", "del", "wg0")
}

// syncTransport is the transport-mode SyncConfTo: converge the staged copy
// and the live interface onto a changed conf. An endpoint or underlay
// change needs a policy reload and is refused loudly by stageTransport.
func (w WGIfaceBringer) syncTransport(ctx context.Context, prevHash []byte) ([]byte, bool, error) {
	wgTransportMu.Lock()
	defer wgTransportMu.Unlock()

	conf, err := w.stageTransport(ctx)
	if err != nil {
		return nil, false, err
	}
	sum := sha256.Sum256(conf.setconf())
	newHash := sum[:]
	changed := !bytes.Equal(prevHash, newHash)
	alive, err := w.Alive(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("check WireGuard interface: %w", err)
	}
	if alive && (changed || !w.appliedConfMatches(sum)) {
		w.clearAppliedConfHash(ctx)
		if err := w.runWGCommandQuiet(ctx, "/usr/bin/wg", "setconf", "wg0", w.runtimePath(wgSetconfName)); err != nil {
			return nil, false, err
		}
		if err := w.runWGCommand(ctx, wgSetupHelperPath, "--transport-up"); err != nil {
			return nil, false, err
		}
		w.recordAppliedConfHash(ctx, sum)
	}
	return newHash, changed, nil
}

// runWGCommandQuiet runs a pinned command and reports only its exit code.
func (w WGIfaceBringer) runWGCommandQuiet(ctx context.Context, args ...string) error {
	result, err := w.runner().RunCommand(ctx, supervisor.CommandSpec{
		Path:      "/usr/bin/sudo",
		Args:      args,
		Env:       w.Env,
		Component: "wireguard",
	}, 10*time.Second)
	if err != nil {
		return fmt.Errorf("run WireGuard command: %w", err)
	}
	if result.Exit.Code != 0 {
		return fmt.Errorf("WireGuard command %q failed with exit code %d (%w)", args[:min(len(args), 2)], result.Exit.Code, errWGOutputWithheld)
	}
	return nil
}

// HandshakeFresh reports a present interface whose newest handshake is at
// most maxAge old. A future epoch (clock skew) counts as fresh.
func (s WGStatus) HandshakeFresh(now time.Time, maxAge time.Duration) bool {
	if !s.Present || s.LatestHandshakeEpoch <= 0 {
		return false
	}
	return now.Sub(time.Unix(s.LatestHandshakeEpoch, 0)) <= maxAge
}

// WaitHandshake queues a datagram into the tunnel (WireGuard initiates only
// once data is queued) and polls the status until a handshake exists. Errors
// never carry conf contents.
func (w WGIfaceBringer) WaitHandshake(ctx context.Context, timeout time.Duration) error {
	if timeout <= 0 {
		return errWGHandshakeTimeout
	}
	conf, err := w.readTransportConf()
	if err != nil {
		return err
	}
	target := wgStimulusTarget(conf.allowedIPs)
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		if target.IsValid() {
			logWGHandshakeStimulus(ctx, w.Logger, target, sendWGStimulus)
		}
		status, err := w.Status(ctx)
		if err != nil {
			return fmt.Errorf("read WireGuard status: %w", err)
		}
		if status.Present && status.LatestHandshakeEpoch > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for WireGuard handshake: %w", ctx.Err())
		case <-deadline.C:
			return errors.New("no WireGuard peer handshake within the timeout")
		case <-time.After(wgHandshakePoll):
		}
	}
}

func logWGHandshakeStimulus(ctx context.Context, logger *slog.Logger, target netip.Addr, send func(netip.Addr) error) {
	if err := send(target); err != nil && logger != nil {
		logging.Emit(ctx, logger, slog.LevelDebug, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardStimulusFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "WireGuard handshake stimulus failed",
			Err:       err,
			Attrs: []slog.Attr{
				slog.Group("interface", slog.String("name", wgInterfaceName)),
				slog.String("target_address", target.String()),
			},
		})
	}
}

// wgStimulusTarget picks an address the tunnel routes (first AllowedIPs
// entry that yields a sane unicast host). A /0 maps to documentation space:
// the packet enters wg0 by routing and dies at the peer.
func wgStimulusTarget(allowed []netip.Prefix) netip.Addr {
	for _, prefix := range allowed {
		addr := prefix.Addr()
		if prefix.Bits() == 0 && addr.Is4() {
			return netip.MustParseAddr("192.0.2.1")
		}
		if prefix.Bits() == 0 {
			return netip.MustParseAddr("2001:db8::1")
		}
		if prefix.Bits() < addr.BitLen() {
			addr = addr.Next()
		}
		if prefix.Contains(addr) && !addr.IsUnspecified() && !addr.IsLoopback() && !addr.IsMulticast() &&
			(addr.Is6() || addr.As4()[0] != 0) {
			return addr
		}
	}
	return netip.Addr{}
}

func sendWGStimulus(target netip.Addr) error {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(target, wgStimulusPort)))
	if err != nil {
		return fmt.Errorf("dial WireGuard stimulus: %w", err)
	}
	return sendWGStimulusConn(conn)
}

func sendWGStimulusConn(conn net.Conn) (err error) {
	defer func() {
		if cerr := conn.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	if err := conn.SetWriteDeadline(time.Now().Add(wgStimulusDeadline)); err != nil {
		return fmt.Errorf("set WireGuard stimulus deadline: %w", err)
	}
	if _, err := conn.Write([]byte{0}); err != nil {
		return fmt.Errorf("send WireGuard stimulus: %w", err)
	}
	return nil
}
