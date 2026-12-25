//go:build linux

package netpath

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	appconfig "github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

const (
	DefaultEgressPolicyPath    = "/etc/wdns/egress.nft"
	DefaultNftPath             = "/usr/sbin/nft"
	DefaultEgressInstallerPath = "/usr/local/bin/wdns-install-egress"
	// EgressTableName is the wdns-owned nftables table both policies manage.
	// Bootstrap and strict replace each other's content under this name, so
	// verifying the loaded table distinguishes the active scope.
	EgressTableName = "wdns_egress"
)

// EgressPolicyConfig configures loading of the wdns-owned fail-closed egress
// table. It is deliberately independent of Cloudflare WARP's own nftables
// state: see nft/egress.nft for the enforced rules and rationale.
type EgressPolicyConfig struct {
	NftPath            string
	PolicyPath         string
	EgressInstaller    string
	StagedDir          string
	LocalCIDRs         []string
	LocalDNS           []string
	Env                []string
	Dir                string
	Grace              time.Duration
	Sudo               bool
	AllowTunnelStubDNS bool
	// HevUDPPorts opens Hev's SOCKS5 UDP relay ("port" or "first-last").
	HevUDPPorts string
	// UnderlayGateway pins root's off-tunnel traffic to this IPv4 next hop.
	UnderlayGateway string
	// DefaultGateway and ExtraRoutes pin off-tunnel egress to the configured
	// next hops.
	DefaultGateway string
	ExtraRoutes    []appconfig.ExtraRoute
	Logger         *slog.Logger
	// Runner executes nft invocations. Nil selects ProcessRunner (real
	// execution); tests inject a stateful fake to prove table-state
	// behavior without privilege.
	Runner supervisor.CommandRunner
}

func (c EgressPolicyConfig) normalized() EgressPolicyConfig {
	if c.NftPath == "" {
		c.NftPath = DefaultNftPath
	}
	if c.PolicyPath == "" {
		c.PolicyPath = DefaultEgressPolicyPath
	}
	if c.EgressInstaller == "" {
		c.EgressInstaller = DefaultEgressInstallerPath
	}
	if c.StagedDir == "" {
		c.StagedDir = "/tmp"
	}
	if c.Grace <= 0 {
		c.Grace = supervisor.DefaultGrace
	}
	return c
}

// ApplyEgressPolicy loads the wdns_egress table in a single atomic nft
// transaction. Policy files start with create-if-missing plus flush-first,
// so a failed load keeps the old table (verified at kernel level) and no
// separate delete step exists anywhere in this path: there is never a
// window with no enforcement.
func ApplyEgressPolicy(ctx context.Context, config EgressPolicyConfig) error {
	if ctx == nil {
		return errNilContext
	}
	// Fail before spawning anything on a dead context: no pointless sudo
	// nft may run during shutdown races, and the old table is untouched by
	// construction. (The runner re-checks at spawn; this is the layer's
	// own admission, tested without privilege.)
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", errLoadEgressPolicy, err)
	}
	config = config.normalized()
	canonical, err := ResolvePolicyPath(config.PolicyPath, config.Sudo)
	if err != nil {
		return err
	}
	if len(config.LocalCIDRs) > 0 || len(config.LocalDNS) > 0 || config.AllowTunnelStubDNS ||
		config.HevUDPPorts != "" || config.UnderlayGateway != "" ||
		config.DefaultGateway != "" || len(config.ExtraRoutes) > 0 || policyFileHasManagedRules(canonical) {
		return applyLocalEgressPolicy(ctx, config, canonical)
	}
	if err := runNftOneShot(ctx, config, []string{"-f", config.PolicyPath}, "egress-policy-load"); err != nil {
		return fmt.Errorf("%w: %w", errLoadEgressPolicy, err)
	}
	return nil
}

func applyLocalEgressPolicy(ctx context.Context, config EgressPolicyConfig, canonicalPath string) error {
	baseBytes, err := os.ReadFile(filepath.Clean(canonicalPath))
	if err != nil {
		return fmt.Errorf("%w %q: %w", errReadBaseEgressPolicy, canonicalPath, err)
	}
	rendered, err := RenderEgressPolicyWithOptions(string(baseBytes), config.LocalCIDRs, config.LocalDNS, config.AllowTunnelStubDNS)
	if err == nil {
		var pins []string
		if pins, err = routePinRules(config.DefaultGateway, config.ExtraRoutes); err == nil {
			rendered, err = renderManagedRules(rendered, config.HevUDPPorts, config.UnderlayGateway, pins)
		}
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errRenderLocalEgressPolicy, err)
	}
	staged, err := os.CreateTemp(config.StagedDir, "wdns-egress-*")
	if err != nil {
		return fmt.Errorf("%w: %w", errStageLocalEgressPolicy, err)
	}
	stagedPath := staged.Name()
	defer func() {
		if rmErr := os.Remove(stagedPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) && config.Logger != nil {
			logging.Emit(ctx, config.Logger, slog.LevelWarn, logging.Record{
				Component: logging.ComponentEgress,
				Action:    logging.EventEgressStageCleanupError,
				Outcome:   logging.OutcomeFailure,
				Message:   "Failed to remove staged egress policy file",
				Err:       rmErr,
				ErrorCode: contracts.CodeEgressApply,
				Attrs:     []slog.Attr{slog.String("path", stagedPath)},
			})
		}
	}()
	_, writeErr := staged.WriteString(rendered)
	closeErr := staged.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return fmt.Errorf("write staged local egress policy: %w", err)
	}
	args := []string{stagedPath, config.PolicyPath}
	path := config.EgressInstaller
	if config.Sudo {
		args = append([]string{config.EgressInstaller}, args...)
		path = supervisor.DefaultSudoPath
	}
	spec := supervisor.CommandSpec{Path: path, Args: args, Env: config.Env, Dir: config.Dir, Component: "egress-policy-install", Logger: config.Logger}
	runner := config.Runner
	if runner == nil {
		runner = supervisor.ProcessRunner{}
	}
	result, err := runner.RunCommand(ctx, spec, config.Grace)
	if err != nil {
		return fmt.Errorf("%w: %w", errLoadEgressPolicy, err)
	}
	if result.Exit.Class != supervisor.ExitCode || result.Exit.Code != 0 {
		detail := strings.TrimSpace(result.Exit.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(result.Exit.Stdout)
		}
		return fmt.Errorf("%w: %w", errLoadEgressPolicy, &nftExitError{
			component: "egress-policy-install",
			class:     result.Exit.Class,
			code:      result.Exit.Code,
			detail:    detail,
		})
	}
	return nil
}

// RenderEgressPolicy renders an egress policy from basePolicy with optional
// operator-declared local CIDRs and local DNS servers. When both slices are
// empty, basePolicy is returned byte-for-byte unchanged (Security Invariant 1).
func RenderEgressPolicy(basePolicy string, localCIDRs, localDNS []string) (string, error) {
	return RenderEgressPolicyWithOptions(basePolicy, localCIDRs, localDNS, false)
}

// RenderEgressPolicyWithOptions renders an egress policy from basePolicy with
// optional local CIDRs/DNS and, when allowTunnelStubDNS is true (KRESD_ENABLED=false),
// adapts the 1.1.1.1/1.0.0.1 port-53 drop rules so bootstrap StubServer can still
// query Cloudflare DNS over CloudflareWARP while still dropping non-tunnel port 53.
func RenderEgressPolicyWithOptions(basePolicy string, localCIDRs, localDNS []string, allowTunnelStubDNS bool) (string, error) {
	rendered := basePolicy
	cidrs, err := appconfig.ParseLocalCIDRs(strings.Join(localCIDRs, ","))
	if err != nil {
		return "", fmt.Errorf("parse egress local CIDRs: %w", err)
	}
	dnsServers, err := appconfig.ParseLocalDNS(strings.Join(localDNS, ","))
	if err != nil {
		return "", fmt.Errorf("parse egress local DNS: %w", err)
	}
	if len(cidrs) > 0 || len(dnsServers) > 0 {
		cidrsV4, cidrsV6 := splitLocalPrefixesByFamily(cidrs)
		dnsV4, dnsV6 := splitLocalAddrsByFamily(dnsServers)
		setsBlock := buildLocalNftSets(dnsV4, dnsV6, cidrsV4, cidrsV6)
		dnsRules := buildLocalDNSNftRules(len(dnsV4) > 0, len(dnsV6) > 0)
		netRules := buildLocalNetNftRules(len(cidrsV4) > 0, len(cidrsV6) > 0)
		rendered, err = injectLocalNftPolicy(rendered, setsBlock, dnsRules, netRules)
		if err != nil {
			return "", err
		}
	}
	if allowTunnelStubDNS {
		var adaptErr error
		rendered, adaptErr = adaptPolicyForTunnelStubDNS(rendered)
		if adaptErr != nil {
			return "", adaptErr
		}
	}
	return rendered, nil
}

func adaptPolicyForTunnelStubDNS(policy string) (string, error) {
	const (
		udpTarget      = "udp dport 53 ip daddr { 1.1.1.1, 1.0.0.1 } drop"
		udpReplacement = "udp dport 53 ip daddr { 1.1.1.1, 1.0.0.1 } oifname != \"CloudflareWARP\" drop"
		tcpTarget      = "tcp dport 53 ip daddr { 1.1.1.1, 1.0.0.1 } drop"
		tcpReplacement = "tcp dport 53 ip daddr { 1.1.1.1, 1.0.0.1 } oifname != \"CloudflareWARP\" drop"
	)
	hasUDPTarget := strings.Contains(policy, udpTarget)
	hasTCPTarget := strings.Contains(policy, tcpTarget)
	hasUDPAdapted := strings.Contains(policy, udpReplacement)
	hasTCPAdapted := strings.Contains(policy, tcpReplacement)
	if (!hasUDPTarget && !hasUDPAdapted) || (!hasTCPTarget && !hasTCPAdapted) {
		return "", errors.New("base egress policy lacks expected Cloudflare DNS drop rules")
	}
	if hasUDPTarget {
		policy = strings.Replace(policy, udpTarget, udpReplacement, 1)
	}
	if hasTCPTarget {
		policy = strings.Replace(policy, tcpTarget, tcpReplacement, 1)
	}
	return policy, nil
}

func splitLocalPrefixesByFamily(cidrs []string) (v4, v6 []string) {
	for _, raw := range cidrs {
		p := netip.MustParsePrefix(raw)
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return v4, v6
}

func splitLocalAddrsByFamily(addrs []string) (v4, v6 []string) {
	for _, raw := range addrs {
		a := netip.MustParseAddr(raw)
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	return v4, v6
}

func buildLocalNftSets(dnsV4, dnsV6, cidrsV4, cidrsV6 []string) []string {
	var lines []string
	if len(dnsV4) > 0 {
		lines = append(lines,
			"\tset wdns_local_dns {",
			"\t\ttype ipv4_addr",
			"\t\telements = { "+strings.Join(dnsV4, ", ")+" }",
			"\t}",
		)
	}
	if len(dnsV6) > 0 {
		lines = append(lines,
			"\tset wdns_local_dns6 {",
			"\t\ttype ipv6_addr",
			"\t\telements = { "+strings.Join(dnsV6, ", ")+" }",
			"\t}",
		)
	}
	if len(cidrsV4) > 0 {
		lines = append(lines,
			"\tset wdns_local_nets {",
			"\t\ttype ipv4_addr",
			"\t\tflags interval",
			"\t\telements = { "+strings.Join(cidrsV4, ", ")+" }",
			"\t}",
		)
	}
	if len(cidrsV6) > 0 {
		lines = append(lines,
			"\tset wdns_local_nets6 {",
			"\t\ttype ipv6_addr",
			"\t\tflags interval",
			"\t\telements = { "+strings.Join(cidrsV6, ", ")+" }",
			"\t}",
		)
	}
	return lines
}

func buildLocalDNSNftRules(hasV4, hasV6 bool) []string {
	var rules []string
	if hasV4 {
		rules = append(rules,
			"\t\tskuid \"warp\" ip daddr @wdns_local_dns udp dport 53 oifname != \"CloudflareWARP\" accept",
			"\t\tskuid \"warp\" ip daddr @wdns_local_dns tcp dport 53 oifname != \"CloudflareWARP\" accept",
		)
	}
	if hasV6 {
		rules = append(rules,
			"\t\tskuid \"warp\" ip6 daddr @wdns_local_dns6 udp dport 53 oifname != \"CloudflareWARP\" accept",
			"\t\tskuid \"warp\" ip6 daddr @wdns_local_dns6 tcp dport 53 oifname != \"CloudflareWARP\" accept",
		)
	}
	return rules
}

func buildLocalNetNftRules(hasV4, hasV6 bool) []string {
	var rules []string
	if hasV4 {
		rules = append(rules,
			"\t\tskuid \"warp\" ip daddr @wdns_local_nets oifname != \"CloudflareWARP\" accept",
		)
	}
	if hasV6 {
		rules = append(rules,
			"\t\tskuid \"warp\" ip6 daddr @wdns_local_nets6 oifname != \"CloudflareWARP\" accept",
		)
	}
	return rules
}

func isInjectedLocalNftSetHeader(trimmed string) bool {
	switch trimmed {
	case "set wdns_local_dns {", "set wdns_local_dns6 {", "set wdns_local_nets {", "set wdns_local_nets6 {":
		return true
	default:
		return false
	}
}

func isInjectedLocalNftRule(trimmed string) bool {
	return strings.Contains(trimmed, "@wdns_local_dns") || strings.Contains(trimmed, "@wdns_local_nets")
}

func stripLocalNftPolicy(basePolicy string) string {
	lines := strings.Split(basePolicy, "\n")
	out := make([]string, 0, len(lines))
	inLocalSet := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if inLocalSet {
			if trimmed == "}" {
				inLocalSet = false
			}
			continue
		}
		if isInjectedLocalNftSetHeader(trimmed) {
			inLocalSet = true
			continue
		}
		if isInjectedLocalNftRule(trimmed) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func injectLocalNftPolicy(basePolicy string, setsBlock, dnsRules, netRules []string) (string, error) {
	const (
		tableAnchor = "table inet " + EgressTableName + " {"
		dnsAnchor   = "udp dport 53 oifname != { \"lo\", \"CloudflareWARP\" } drop"
		dropAnchor  = "skuid \"warp\" drop"
	)
	lines := strings.Split(stripLocalNftPolicy(basePolicy), "\n")
	var out []string
	var sawTable, sawDNS, sawDrop bool
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !sawTable && trimmed == tableAnchor {
			out = append(out, line)
			out = append(out, setsBlock...)
			sawTable = true
			continue
		}
		if !sawDNS && trimmed == dnsAnchor {
			out = append(out, dnsRules...)
			out = append(out, line)
			sawDNS = true
			continue
		}
		if !sawDrop && trimmed == dropAnchor {
			out = append(out, netRules...)
			out = append(out, line)
			sawDrop = true
			continue
		}
		out = append(out, line)
	}
	if !sawTable || !sawDNS || !sawDrop {
		return "", errors.New("base egress policy is missing required table, port-53 drop, or terminal drop anchors")
	}
	return strings.Join(out, "\n"), nil
}

// resolvePolicyPath settles policy-file provenance before any privileged
// load: symlinks resolve to their target (a link-swap between check and
// load would otherwise bless attacker content), and an existing file must
// be operator-owned (no group/other-write bits — anyone able to rewrite
// the policy would control the firewall through our sudo nft). When the
// load escalates privilege (privileged), the resolved file must
// additionally be root-owned with a root-owned, non-writable-or-sticky
// parent chain: a warp-writable file (even mode 0644 — owner write) or a
// warp-writable parent (inode swap by rename) would let the invoking UID
// change what sudo nft -f opens between this check and the exec (Q4
// TOCTOU). A missing file passes through untouched: existence is the
// loader's (and nft's) decision, and tests address bare paths. The returned
// canonical path is for errors and audit trails.
func ResolvePolicyPath(path string, privileged bool) (string, error) {
	return resolvePolicyPathWithStat(path, privileged, os.Stat)
}

func resolvePolicyPathWithStat(path string, privileged bool, stat func(string) (os.FileInfo, error)) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return path, nil
		}
		return "", fmt.Errorf("%w %q: %w", errInspectPolicyFile, path, err)
	}
	canonical := path
	if info.Mode()&os.ModeSymlink != 0 {
		canonical, err = filepath.EvalSymlinks(path)
		if err != nil {
			return "", fmt.Errorf("%w %q: %w", ErrResolvePolicySymlink, path, err)
		}
	}
	st, err := stat(canonical)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return canonical, nil
		}
		return "", fmt.Errorf("%w %q: %w", errInspectPolicyFile, canonical, err)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return "", &PolicyProvenanceError{
			Path:    canonical,
			err:     errPolicyFileWritable,
			message: fmt.Sprintf("refusing policy file %q (resolved %q, mode %s): group/other-writable files are not operator-owned provenance", path, canonical, st.Mode().Perm()),
		}
	}
	if privileged {
		if err := assertRootOwnedChain(canonical); err != nil {
			return "", err
		}
	}
	return canonical, nil
}

// assertRootOwnedChain verifies the resolved file and every parent directory
// up to / are owned by uid 0 and carry no group/other-write bits (sticky
// directories excepted: rename there is restricted to owners, so a
// root-owned entry cannot be swapped by the invoking UID). Symlinked path
// components are refused outright — resolution already settled the leaf,
// and a link mid-chain could re-target the walk itself. The check runs at
// most over a dozen Lstats; failure names the offending component.
func assertRootOwnedChain(canonical string) error {
	return checkRootOwnedChain(canonical, os.Stat, os.Lstat)
}

func checkRootOwnedChain(canonical string, stat, lstat func(string) (os.FileInfo, error)) error {
	uidOf := func(info os.FileInfo) (uint32, bool) {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, false
		}
		return st.Uid, true
	}
	st, err := stat(canonical)
	if err != nil {
		return fmt.Errorf("%w %q: %w", errInspectPolicyFile, canonical, err)
	}
	uid, ok := uidOf(st)
	if !ok {
		return fmt.Errorf("%w %q: %w", errInspectPolicyFile, canonical, errPolicyOwnerUnavailable)
	}
	if uid != 0 {
		return &PolicyProvenanceError{
			Path:    canonical,
			err:     errPolicyFileNotRootOwned,
			message: fmt.Sprintf("refusing policy file %q: owned by uid %d, want root-owned (the invoking UID must not be able to rewrite it before sudo nft -f opens it)", canonical, uid),
		}
	}
	dir := filepath.Dir(canonical)
	for {
		di, err := lstat(dir)
		if err != nil {
			return fmt.Errorf("%w %q: %w", errInspectPolicyParent, dir, err)
		}
		if di.Mode()&os.ModeSymlink != 0 {
			return &PolicyProvenanceError{
				Path:    dir,
				err:     errPolicyParentSymlink,
				message: fmt.Sprintf("refusing policy path %q: parent %q is a symlink", canonical, dir),
			}
		}
		duid, ok := uidOf(di)
		if !ok {
			return fmt.Errorf("%w %q: %w", errInspectPolicyParent, dir, errPolicyOwnerUnavailable)
		}
		if duid != 0 {
			return &PolicyProvenanceError{
				Path:    dir,
				err:     errPolicyParentNotRootOwned,
				message: fmt.Sprintf("refusing policy path %q: parent %q owned by uid %d, want root-owned (inode swap by rename)", canonical, dir, duid),
			}
		}
		if di.Mode().Perm()&0o022 != 0 && di.Mode()&os.ModeSticky == 0 {
			return &PolicyProvenanceError{
				Path:    dir,
				err:     errPolicyParentWritable,
				message: fmt.Sprintf("refusing policy path %q: parent %q is group/other-writable without sticky bit", canonical, dir),
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

func runNftOneShot(ctx context.Context, config EgressPolicyConfig, nftArgs []string, component string) error {
	args := nftArgs
	path := config.NftPath
	if config.Sudo {
		args = append([]string{config.NftPath}, args...)
		path = supervisor.DefaultSudoPath
	}
	spec := supervisor.CommandSpec{Path: path, Args: args, Env: config.Env, Dir: config.Dir, Component: component, Logger: config.Logger}
	runner := config.Runner
	if runner == nil {
		runner = supervisor.ProcessRunner{}
	}
	result, err := runner.RunCommand(ctx, spec, config.Grace)
	if err != nil {
		return fmt.Errorf("run nftables command %s: %w", component, err)
	}
	if result.Exit.Class != supervisor.ExitCode || result.Exit.Code != 0 {
		detail := strings.TrimSpace(result.Exit.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(result.Exit.Stdout)
		}
		return &nftExitError{
			component: component,
			class:     result.Exit.Class,
			code:      result.Exit.Code,
			detail:    detail,
		}
	}
	return nil
}

// ListEgressPolicyTable returns the live definition of the wdns-owned
// table. It shares the sudo/path/env plumbing of the loader so verification
// observes exactly what enforcement loaded.
func ListEgressPolicyTable(ctx context.Context, config EgressPolicyConfig) (string, error) {
	if ctx == nil {
		return "", errNilContext
	}
	stdout, _, exit, err := runNftCommand(ctx, config, "egress-policy-verify", "list", "table", "inet", EgressTableName)
	if err != nil {
		return "", err
	}
	if exit.Class != supervisor.ExitCode || exit.Code != 0 {
		return "", fmt.Errorf("%w: %s", errListEgressPolicyTable, exit.Class)
	}
	return stdout, nil
}

func runNftCommand(ctx context.Context, config EgressPolicyConfig, component string, nftArgs ...string) (stdout, stderr string, exit supervisor.Exit, err error) {
	config = config.normalized()
	args := make([]string, 0, len(nftArgs)+1)
	path := config.NftPath
	if config.Sudo {
		args = append(args, config.NftPath)
		path = supervisor.DefaultSudoPath
	}
	args = append(args, nftArgs...)
	spec := supervisor.CommandSpec{Path: path, Args: args, Env: config.Env, Dir: config.Dir, Component: component, Logger: config.Logger}
	process, err := supervisor.Start(ctx, spec, config.Grace)
	if err != nil {
		return "", "", supervisor.Exit{}, fmt.Errorf("start nftables command %s: %w", component, err)
	}
	exit = process.Wait()
	stdout, stderr = process.Output()
	return stdout, stderr, exit, nil
}

// VerifyStrictPolicyContent accepts only the strict table: it must name
// the wdns-owned table with tunnel scoping and drop enforcement, must
// carry explicit drops for the Cloudflare public resolver VIPs (the
// post-bootstrap ban), and allow those VIPs only for the NET-03 TCP probe.
// Comment lines are stripped first so prose can never pass or fail the gate;
// enforced rules count. Pure function for deterministic testing; pair
// with ListEgressPolicyTable for live verification.
func VerifyStrictPolicyContent(ruleset string) error {
	return verifyStrictPolicyContent(ruleset, false)
}

// VerifyStrictPolicyContentNoKresd validates the post-transition WARP egress
// policy when KRESD_ENABLED=false. Bootstrap StubServer still queries 1.1.1.1/1.0.0.1
// over CloudflareWARP, while non-tunnel port 53 traffic to those VIPs remains dropped.
func VerifyStrictPolicyContentNoKresd(ruleset string) error {
	return verifyStrictPolicyContent(ruleset, true)
}

func verifyStrictPolicyContent(ruleset string, allowTunnelStubDNS bool) error {
	var rules strings.Builder
	var lines []string
	warpAcceptLine := -1
	for line := range strings.Lines(ruleset) {
		if index := strings.Index(line, "#"); index >= 0 {
			line = line[:index]
		}
		rules.WriteString(line)
		rules.WriteString("\n")
		lineIdx := len(lines)
		lines = append(lines, line)
		if warpAcceptLine < 0 && strings.Contains(line, `oifname "CloudflareWARP"`) && strings.Contains(line, "accept") {
			warpAcceptLine = lineIdx
		}
	}
	active := rules.String()
	for _, marker := range []string{"table inet " + EgressTableName, "CloudflareWARP", nftPolicyDrop} {
		if !strings.Contains(active, marker) {
			return fmt.Errorf("%w: missing %q", errStrictPolicyMissingMarker, marker)
		}
	}
	for _, vip := range []string{"1.1.1.1", "1.0.0.1"} {
		if err := verifyVIPPort53Rules(lines, vip, warpAcceptLine, allowTunnelStubDNS); err != nil {
			return err
		}
	}
	return nil
}

func verifyVIPPort53Rules(lines []string, vip string, warpAcceptLine int, allowTunnelStubDNS bool) error {
	udpDropLine, tcpDropLine := -1, -1
	for idx, line := range lines {
		if !strings.Contains(line, vip) {
			continue
		}
		if strings.Contains(line, "accept") && !IsAllowedWANProbeRule(line) {
			return fmt.Errorf("%w: %q", errStrictPolicyBootstrapAllowed, vip)
		}
		if !strings.Contains(line, "drop") || !strings.Contains(line, "dport 53") {
			continue
		}
		if strings.Contains(line, "oifname") && (!allowTunnelStubDNS || !strings.Contains(line, `oifname != "CloudflareWARP"`)) {
			continue
		}
		if strings.Contains(line, "udp") && udpDropLine < 0 {
			udpDropLine = idx
		}
		if strings.Contains(line, "tcp") && tcpDropLine < 0 {
			tcpDropLine = idx
		}
	}
	if udpDropLine < 0 || tcpDropLine < 0 {
		return fmt.Errorf("%w for %q", errStrictPolicyNoDropEnforcement, vip)
	}
	if warpAcceptLine >= 0 && cmp.Less(warpAcceptLine, max(udpDropLine, tcpDropLine)) {
		return fmt.Errorf("%w for %q: port-53 drop appears after CloudflareWARP accept", errStrictPolicyWrongRuleOrder, vip)
	}
	return nil
}

// Match the complete expression, including the proxy-group exclusion and the
// destination set. nft may canonicalize the UID and GID and reorder sets when
// listing the loaded table.
var wanProbeRule = regexp.MustCompile(`^\s*(?:meta )?skuid (?:"warp"|[0-9]+) (?:meta )?skgid != (?:"wdns-proxy"|10800) oifname != \{ (?:"lo", "CloudflareWARP"|"CloudflareWARP", "lo") \} ip6? daddr \{ ([0-9a-f.:, ]+) \} tcp dport 443 accept(?: comment "wdns-wan-probe")?\s*$`)

// IsAllowedWANProbeRule reports whether line is the WAN probe exception for
// the complete set of one address family's default probe targets, denied to
// proxy children.
func IsAllowedWANProbeRule(line string) bool {
	matches := wanProbeRule.FindStringSubmatch(line)
	if len(matches) != 2 {
		return false
	}
	targets := DefaultUnderlayProbeTargets()
	seen := make(map[netip.Addr]bool, 3)
	for raw := range strings.SplitSeq(matches[1], ",") {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || seen[ip] || !slices.Contains(targets, netip.AddrPortFrom(ip, 443).String()) {
			return false
		}
		seen[ip] = true
	}
	return len(seen) == 3
}
