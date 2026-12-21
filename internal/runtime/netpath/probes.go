//go:build linux

package netpath

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dannkenn/brktun/internal/health"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/warp"
)

const probeNetworkTCP = contracts.ProbeNetworkTCP

const (
	defaultUnderlayTargetTimeout time.Duration = 3_000_000_000
	defaultUnderlayRoundTimeout  time.Duration = 4_000_000_000
	defaultUnderlayQuorum                      = 2
	defaultWarpInterfaceName                   = "CloudflareWARP"
	// DefaultWarpDegradedLatency marks a working WARP tunnel as PathDegraded
	// once end-to-end trace latency crosses 1.5s without declaring it down.
	DefaultWarpDegradedLatency time.Duration = 1_500_000_000
)

var (
	errEmptyProbeAddress     = errors.New("empty WAN probe address")
	errUnderlayNotObservable = errors.New("underlay path not observable")
	errInvalidUnderlayTarget = errors.New("invalid underlay probe target")
	errInvalidUnderlayQuorum = errors.New("invalid underlay probe quorum")
	errUnderlayQuorumMissed  = errors.New("underlay quorum not met")
	errWarpTunnelDown        = errors.New("WARP tunnel interface unavailable")
	errWarpPathBypassed      = errors.New("WARP tunnel probe bypassed tunnel interface")
)

// DefaultUnderlayProbeTargets returns independent-AS IPv4 and IPv6 IP-literal
// TCP/443 endpoints used for underlay quorum probing.
func DefaultUnderlayProbeTargets() []string {
	return []string{
		"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443",
		"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443", "[2620:fe::fe]:443",
	}
}

// PathHealth classifies the observed health of a single network path without
// conflating physical underlay reachability with WARP tunnel health.
type PathHealth string

const (
	PathHealthy       PathHealth = "healthy"
	PathDegraded      PathHealth = "degraded"
	PathUnavailable   PathHealth = "unavailable"
	PathNotObservable PathHealth = "not_observable"
	PathNotApplicable PathHealth = "not_applicable"
	PathUnknown       PathHealth = "unknown"
)

// NetworkHealth captures independent physical underlay, WARP, and WireGuard
// path health states without conflating disabled paths with failures.
type NetworkHealth struct {
	Underlay  PathHealth `json:"underlay"`
	Warp      PathHealth `json:"warp"`
	WireGuard PathHealth `json:"wireguard,omitempty"`
}

func (p PathHealth) normalizeOr(fallback PathHealth) PathHealth {
	if p == "" {
		return fallback
	}
	return p
}

// NormalizeWith replaces empty PathHealth fields with explicit defaults so no
// zero-value empty string can escape into logs or JSON telemetry.
func (h NetworkHealth) NormalizeWith(defaultUnderlay, defaultWarp PathHealth) NetworkHealth {
	if defaultUnderlay == "" {
		defaultUnderlay = PathUnknown
	}
	if defaultWarp == "" {
		defaultWarp = PathUnknown
	}
	return NetworkHealth{
		Underlay:  h.Underlay.normalizeOr(defaultUnderlay),
		Warp:      h.Warp.normalizeOr(defaultWarp),
		WireGuard: h.WireGuard,
	}
}

// Normalized replaces any empty required path field with PathUnknown.
func (h NetworkHealth) Normalized() NetworkHealth {
	return h.NormalizeWith(PathUnknown, PathUnknown)
}

// MarshalJSON guarantees serialized NetworkHealth never emits empty strings.
func (h NetworkHealth) MarshalJSON() ([]byte, error) {
	return marshalRawHealth(h.Normalized(), func(raw rawNetworkHealth) ([]byte, error) { return json.Marshal(raw) })
}

// rawNetworkHealth drops the custom MarshalJSON method to avoid recursion.
type rawNetworkHealth NetworkHealth

func marshalRawHealth(h NetworkHealth, marshal func(rawNetworkHealth) ([]byte, error)) ([]byte, error) {
	data, err := marshal(rawNetworkHealth(h))
	if err != nil {
		return nil, fmt.Errorf("encode network health: %w", err)
	}
	return data, nil
}

// TargetProbeResult records one target endpoint attempt inside an underlay round.
type TargetProbeResult struct {
	Target   string
	Success  bool
	Duration time.Duration
	Err      error
}

// UnderlayProbeOutcome describes one completed underlay probe round.
type UnderlayProbeOutcome struct {
	RoundID    uint64
	ObservedAt time.Time
	Health     PathHealth
	Policy     DirectEgressPolicy
	Results    []TargetProbeResult
	Detail     string
	Err        error
}

// WarpProbeOutcome describes one WARP tunnel probe observation.
type WarpProbeOutcome struct {
	ObservedAt time.Time
	Health     PathHealth
	Duration   time.Duration
	Detail     string
	Err        error
}

var globalRoundSeq atomic.Uint64

// NextUnderlayRoundID returns a strictly increasing round identifier shared
// across probe observations so hysteresis trackers ignore duplicate rounds.
func NextUnderlayRoundID() uint64 {
	return globalRoundSeq.Add(1)
}

// UnderlayWANProbe proves whether the physical underlay interface can establish
// TCP/443 connections to an independent-AS IP-literal quorum.
//
// It strictly binds to the resolved physical interface (SO_BINDTODEVICE) and
// NEVER falls back to an unbound dial or the WARP tunnel. When WARP policy
// blocks direct egress on physical interfaces, ProbeUnderlay returns
// PathNotObservable instead of failing closed into wan.unavailable.
type UnderlayWANProbe struct {
	Targets         []string
	SuccessQuorum   int
	Timeout         time.Duration
	RoundTimeout    time.Duration
	DisableIPv6     bool
	DisableIPv4     bool
	UnderlayDevice  string
	ResolveUnderlay func(context.Context) (string, error)
	PolicyInspector DirectEgressInspector
	VerifyInterface func(string) error
	Clock           Clock
	NextRoundID     func() uint64
	lookupIface     func(string) (net.Flags, error)
	dial            func(ctx context.Context, network, address, iface string) error
}

func (p UnderlayWANProbe) now() time.Time {
	if p.Clock != nil {
		return p.Clock.Now()
	}
	return time.Now()
}

func (p UnderlayWANProbe) nextRound() uint64 {
	if p.NextRoundID != nil {
		return p.NextRoundID()
	}
	return globalRoundSeq.Add(1)
}

func (p UnderlayWANProbe) effectiveTargets() []string {
	if len(p.Targets) > 0 {
		return p.Targets
	}
	return DefaultUnderlayProbeTargets()
}

func (p UnderlayWANProbe) resolveQuorum(targetCount int) (int, error) {
	if p.SuccessQuorum < 0 {
		return 0, fmt.Errorf("%w: negative quorum %d", errInvalidUnderlayQuorum, p.SuccessQuorum)
	}
	if p.SuccessQuorum > targetCount {
		return 0, fmt.Errorf("%w: quorum %d exceeds target count %d", errInvalidUnderlayQuorum, p.SuccessQuorum, targetCount)
	}
	if p.SuccessQuorum == 0 {
		return min(defaultUnderlayQuorum, targetCount), nil
	}
	return p.SuccessQuorum, nil
}

func (p UnderlayWANProbe) effectiveTimeouts() (targetTimeout, roundTimeout time.Duration) {
	targetTimeout = p.Timeout
	if targetTimeout <= 0 {
		targetTimeout = defaultUnderlayTargetTimeout
	}
	roundTimeout = p.RoundTimeout
	if roundTimeout <= 0 {
		roundTimeout = max(defaultUnderlayRoundTimeout, targetTimeout)
	}
	return targetTimeout, roundTimeout
}

// Probe implements contracts.Probe for callers needing a single health status.
func (p UnderlayWANProbe) Probe(ctx context.Context) (contracts.ProbeResult, error) {
	outcome := p.ProbeUnderlay(ctx)
	status, err := health.Unavailable, outcome.Err
	switch outcome.Health {
	case PathHealthy:
		status, err = health.Healthy, nil
	case PathNotObservable, PathNotApplicable, PathUnknown:
		status = health.Unknown
	case PathDegraded, PathUnavailable:
	}
	return contracts.ProbeResult{Status: status, Detail: outcome.Detail}, err
}

// ProbeUnderlay executes one bounded parallel quorum round across all configured
// independent-AS targets strictly over the physical underlay interface.
func (p UnderlayWANProbe) ProbeUnderlay(ctx context.Context) UnderlayProbeOutcome {
	targets, targetErr := validateUnderlayTargets(p.effectiveTargets())
	if ctx == nil {
		return UnderlayProbeOutcome{
			RoundID: p.nextRound(), ObservedAt: p.now(), Health: PathUnknown,
			Detail: errNilContext.Error(), Err: errNilContext,
		}
	}
	if targetErr != nil {
		return UnderlayProbeOutcome{
			RoundID: p.nextRound(), ObservedAt: p.now(), Health: PathNotObservable,
			Detail: targetErr.Error(), Err: errors.Join(errUnderlayNotObservable, targetErr),
		}
	}
	targets = filterUnderlayTargetsByFamily(targets, p.DisableIPv4, p.DisableIPv6)
	if len(targets) == 0 {
		err := fmt.Errorf("%w: no underlay targets match enabled IP family", errUnderlayNotObservable)
		return UnderlayProbeOutcome{
			RoundID: p.nextRound(), ObservedAt: p.now(), Health: PathNotObservable,
			Detail: err.Error(), Err: err,
		}
	}
	quorum, quorumErr := p.resolveQuorum(len(targets))
	if quorumErr != nil {
		return UnderlayProbeOutcome{
			RoundID: p.nextRound(), ObservedAt: p.now(), Health: PathUnknown,
			Detail: quorumErr.Error(), Err: quorumErr,
		}
	}
	if p.PolicyInspector != nil {
		if outcome, ok := InspectDirectEgressOutcome(ctx, p.PolicyInspector, targets, quorum, p.nextRound, p.now()); !ok {
			return outcome
		}
	}
	targetTimeout, roundTimeout := p.effectiveTimeouts()
	iface, resolveOutcome, ok := p.resolveRoundInterface(ctx, targetTimeout)
	if !ok {
		return resolveOutcome
	}
	network := contracts.ProbeNetworkFor(p.DisableIPv4, p.DisableIPv6)
	roundCtx, cancel := context.WithTimeout(ctx, roundTimeout)
	defer cancel()
	results := p.dialTargetsParallel(roundCtx, network, targets, iface, targetTimeout)
	successes, firstSuccessTarget, firstErr := summarizeTargetResults(results)
	roundID := p.nextRound()
	if successes >= quorum {
		return UnderlayProbeOutcome{
			RoundID: roundID, ObservedAt: p.now(), Health: PathHealthy, Policy: DirectEgressAllowed,
			Results: results, Detail: fmt.Sprintf("underlay quorum %d/%d met (%s)", successes, len(targets), firstSuccessTarget),
		}
	}
	if obsErr := findNotObservableResultError(results); obsErr != nil {
		return UnderlayProbeOutcome{
			RoundID: roundID, ObservedAt: p.now(), Health: PathNotObservable, Policy: DirectEgressAllowed,
			Results: results, Detail: fmt.Sprintf("underlay dial unobservable: %v", obsErr),
			Err: obsErr,
		}
	}
	firstErr = fmt.Errorf("%w: %w", errUnderlayQuorumMissed, firstErr)
	return UnderlayProbeOutcome{
		RoundID: roundID, ObservedAt: p.now(), Health: PathUnavailable, Policy: DirectEgressAllowed,
		Results: results, Detail: fmt.Sprintf("underlay quorum %d/%d missed: %v", successes, len(targets), firstErr),
		Err: firstErr,
	}
}

func filterUnderlayTargetsByFamily(targets []string, disableIPv4, disableIPv6 bool) []string {
	if !disableIPv4 && !disableIPv6 {
		return targets
	}
	filtered := make([]string, 0, len(targets))
	for _, entry := range targets {
		ap, err := netip.ParseAddrPort(entry)
		if err != nil {
			continue
		}
		is4 := ap.Addr().Is4()
		if is4 && disableIPv4 {
			continue
		}
		if !is4 && disableIPv6 {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered
}

func validateUnderlayTargets(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty target list", errInvalidUnderlayTarget)
	}
	allowed := DefaultUnderlayProbeTargets()
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		ap, err := netip.ParseAddrPort(strings.TrimSpace(entry))
		if err != nil {
			return nil, fmt.Errorf("%w: %q", errInvalidUnderlayTarget, entry)
		}
		addr := ap.Addr()
		if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() || ap.Port() != 443 {
			return nil, fmt.Errorf("%w: target %q must be a public IPv4/IPv6 TCP/443 endpoint", errInvalidUnderlayTarget, entry)
		}
		canonical := ap.String()
		isV1 := false
		for _, a := range allowed {
			if canonical == a {
				isV1 = true
				break
			}
		}
		if !isV1 {
			return nil, fmt.Errorf("%w: target %q not in V1 underlay allowlist", errInvalidUnderlayTarget, entry)
		}
		if _, dup := seen[canonical]; dup {
			return nil, fmt.Errorf("%w: duplicate target %q", errInvalidUnderlayTarget, canonical)
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

func (p UnderlayWANProbe) resolveRoundInterface(ctx context.Context, timeout time.Duration) (string, UnderlayProbeOutcome, bool) {
	iface := strings.TrimSpace(p.UnderlayDevice)
	if iface == "" {
		if p.ResolveUnderlay == nil {
			return "", UnderlayProbeOutcome{
				RoundID: p.nextRound(), ObservedAt: p.now(), Health: PathNotObservable,
				Detail: "missing underlay interface resolver", Err: errUnderlayNotObservable,
			}, false
		}
		resolveCtx, cancel := context.WithTimeout(ctx, timeout)
		resolved, err := p.ResolveUnderlay(resolveCtx)
		cancel()
		iface = strings.TrimSpace(resolved)
		if err != nil {
			return "", UnderlayProbeOutcome{
				RoundID: p.nextRound(), ObservedAt: p.now(), Health: PathNotObservable,
				Detail: "physical underlay unavailable for observation", Err: errors.Join(errUnderlayNotObservable, err),
			}, false
		}
	}
	if err := p.verifyRoundInterface(iface); err != nil {
		return "", UnderlayProbeOutcome{
			RoundID: p.nextRound(), ObservedAt: p.now(), Health: PathNotObservable,
			Detail: err.Error(), Err: errors.Join(errUnderlayNotObservable, err),
		}, false
	}
	return iface, UnderlayProbeOutcome{}, true
}

func (p UnderlayWANProbe) verifyRoundInterface(iface string) error {
	lookup := p.lookupIface
	if lookup == nil {
		lookup = kernelInterfaceFlags
	}
	if err := verifyInterfaceWithLookup(iface, lookup); err != nil {
		return err
	}
	if p.VerifyInterface != nil {
		return p.VerifyInterface(iface)
	}
	return nil
}

func validatePhysicalInterfaceName(iface string) error {
	trimmed := strings.TrimSpace(iface)
	if trimmed == "" || trimmed == "lo" || trimmed == defaultWarpInterfaceName {
		return fmt.Errorf("%w: invalid underlay interface %q", errUnderlayNotObservable, trimmed)
	}
	return nil
}

func verifyInterfaceFlags(iface string, flags net.Flags) error {
	if flags&net.FlagLoopback != 0 {
		return fmt.Errorf("%w: interface %q has loopback flag", errUnderlayNotObservable, iface)
	}
	if flags&net.FlagUp == 0 {
		return fmt.Errorf("%w: interface %q is not up", errUnderlayNotObservable, iface)
	}
	return nil
}

func kernelInterfaceFlags(iface string) (net.Flags, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return 0, fmt.Errorf("find underlay interface %s: %w", iface, err)
	}
	return ifc.Flags, nil
}

func verifyInterfaceWithLookup(iface string, lookup func(string) (net.Flags, error)) error {
	trimmed := strings.TrimSpace(iface)
	if err := validatePhysicalInterfaceName(trimmed); err != nil {
		return err
	}
	flags, err := lookup(trimmed)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnderlayNotObservable, err)
	}
	return verifyInterfaceFlags(trimmed, flags)
}

func verifyPhysicalInterfaceKernel(iface string) error {
	return verifyInterfaceWithLookup(iface, kernelInterfaceFlags)
}

func findNotObservableResultError(results []TargetProbeResult) error {
	for _, r := range results {
		if r.Err != nil && errors.Is(r.Err, errUnderlayNotObservable) {
			return r.Err
		}
	}
	return nil
}

func (p UnderlayWANProbe) dialTargetsParallel(ctx context.Context, network string, targets []string, iface string, timeout time.Duration) []TargetProbeResult {
	results := make([]TargetProbeResult, len(targets))
	var wg sync.WaitGroup
	dialFn := p.dial
	if dialFn == nil {
		dialFn = dialBoundUnderlayOnce
	}
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, addr string) {
			defer wg.Done()
			start := p.now()
			callCtx, cancel := context.WithTimeout(ctx, timeout)
			err := dialFn(callCtx, network, addr, iface)
			cancel()
			results[idx] = TargetProbeResult{
				Target:   addr,
				Success:  err == nil,
				Duration: max(p.now().Sub(start), 0),
				Err:      err,
			}
		}(i, target)
	}
	wg.Wait()
	return results
}

func summarizeTargetResults(results []TargetProbeResult) (successes int, firstSuccessTarget string, firstErr error) {
	for _, r := range results {
		if r.Success {
			successes++
			if firstSuccessTarget == "" {
				firstSuccessTarget = r.Target
			}
			continue
		}
		if firstErr == nil {
			firstErr = r.Err
		}
	}
	return successes, firstSuccessTarget, firstErr
}

func dialNetContext(ctx context.Context, network, address string, control func(network, address string, c syscall.RawConn) error) (io.Closer, error) {
	conn, err := (&net.Dialer{Control: control}).DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("dial bound underlay: %w", err)
	}
	return conn, nil
}

func dialBoundUnderlayWith(
	ctx context.Context,
	network, address, iface string,
	verify func(string) error,
	dial func(context.Context, string, string, func(string, string, syscall.RawConn) error) (io.Closer, error),
) error {
	trimmed := strings.TrimSpace(iface)
	if err := verify(trimmed); err != nil {
		return err
	}
	conn, err := dial(ctx, network, address, bindToDeviceControl(trimmed))
	if err != nil {
		return err
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("close bound underlay probe: %w", err)
	}
	return nil
}

func dialBoundUnderlayOnce(ctx context.Context, network, address, iface string) error {
	return dialBoundUnderlayWith(ctx, network, address, iface, verifyPhysicalInterfaceKernel, dialNetContext)
}

func dialUnderlayOnce(ctx context.Context, network, address, iface string) error {
	dialer := &net.Dialer{}
	if iface != "" {
		dialer.Control = bindToDeviceControl(iface)
	}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return fmt.Errorf("dial underlay: %w", err)
	}
	return closeUnderlayProbe(conn)
}

func closeUnderlayProbe(conn io.Closer) error {
	if err := conn.Close(); err != nil {
		return fmt.Errorf("close underlay probe: %w", err)
	}
	return nil
}

// TCPWANProbe proves that a configured TCP endpoint can be reached strictly via
// its configured underlay interface (when non-loopback and ResolveUnderlay or
// UnderlayDevice is supplied) without racing against or falling back to an
// unbound tunnel path.
type TCPWANProbe struct {
	Address         string
	FallbackAddress string
	Timeout         time.Duration
	DisableIPv6     bool
	DisableIPv4     bool
	UnderlayDevice  string
	ResolveUnderlay func(context.Context) (string, error)
	dial            func(ctx context.Context, network, address, iface string, fallback bool) (contracts.ProbeResult, error)
}

func (p TCPWANProbe) Probe(ctx context.Context) (contracts.ProbeResult, error) {
	if p.Address == "" {
		return contracts.ProbeResult{Status: health.Unknown}, errEmptyProbeAddress
	}
	if ctx == nil {
		return contracts.ProbeResult{Status: health.Unknown}, errNilContext
	}
	if p.Timeout <= 0 {
		p.Timeout = 3 * time.Second
	}
	if p.FallbackAddress == "" || p.FallbackAddress == p.Address {
		return p.dialTarget(ctx, p.Address, false)
	}
	return dialTargetsAnySuccess(ctx,
		func(callCtx context.Context) (contracts.ProbeResult, error) {
			return p.dialTarget(callCtx, p.Address, false)
		},
		func(callCtx context.Context) (contracts.ProbeResult, error) {
			return p.dialTarget(callCtx, p.FallbackAddress, true)
		},
	)
}

func (p TCPWANProbe) dialTarget(ctx context.Context, address string, fallback bool) (contracts.ProbeResult, error) {
	network := contracts.ProbeNetworkFor(p.DisableIPv4, p.DisableIPv6)
	resolveCtx, resolveCancel := context.WithTimeout(ctx, p.Timeout)
	iface, err := p.underlayForTarget(resolveCtx, address)
	resolveCancel()
	if err != nil {
		return contracts.ProbeResult{Status: health.Unavailable, Detail: err.Error()}, err
	}
	dial := p.dial
	if dial == nil {
		dial = p.dialOnce
	}
	return dial(ctx, network, address, iface, fallback)
}

func dialTargetsAnySuccess(ctx context.Context, first, second func(context.Context) (contracts.ProbeResult, error)) (contracts.ProbeResult, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		idx    int
		result contracts.ProbeResult
		err    error
	}
	ch := make(chan outcome, 2)
	run := func(idx int, fn func(context.Context) (contracts.ProbeResult, error)) {
		res, err := fn(raceCtx)
		ch <- outcome{idx: idx, result: res, err: err}
	}
	go run(0, first)
	go run(1, second)

	var firstErr error
	var firstResult contracts.ProbeResult
	for range 2 {
		out := <-ch
		if out.err == nil && out.result.Status == health.Healthy {
			cancel()
			return out.result, nil
		}
		if out.idx == 0 || firstErr == nil {
			firstResult = out.result
			firstErr = out.err
		}
	}
	return firstResult, firstErr
}

func (p TCPWANProbe) dialOnce(ctx context.Context, network, address, iface string, fallback bool) (contracts.ProbeResult, error) {
	probeCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	if err := dialUnderlayOnce(probeCtx, network, address, iface); err != nil {
		return contracts.ProbeResult{Status: health.Unavailable, Detail: err.Error()}, err
	}
	detail := "independent WAN endpoint reachable"
	if fallback {
		detail += " (fallback)"
	}
	return contracts.ProbeResult{Status: health.Healthy, Detail: detail}, nil
}

func (p TCPWANProbe) underlayForTarget(ctx context.Context, address string) (string, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("parse underlay target: %w", err)
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return "", nil
	}
	if p.UnderlayDevice != "" {
		return p.UnderlayDevice, nil
	}
	if p.ResolveUnderlay == nil {
		return "", nil
	}
	iface, err := p.ResolveUnderlay(ctx)
	if err != nil {
		return "", fmt.Errorf("resolve physical WAN interface: %w", err)
	}
	return iface, nil
}

func bindToDeviceControl(iface string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, rawConn syscall.RawConn) error {
		var sockErr error
		ctrlErr := rawConn.Control(func(fd uintptr) {
			// Kernel descriptors are small non-negative ints; the mask only
			// states that to the integer-conversion check.
			sockErr = syscall.SetsockoptString(int(fd&math.MaxInt), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
		})
		if ctrlErr != nil {
			return fmt.Errorf("%w: SO_BINDTODEVICE control: %w", errUnderlayNotObservable, ctrlErr)
		}
		if sockErr != nil {
			return fmt.Errorf("%w: SO_BINDTODEVICE: %w", errUnderlayNotObservable, sockErr)
		}
		return nil
	}
}

// WarpTunnelProbe verifies that outbound probes traverse the active WARP
// tunnel interface (CloudflareWARP) and never silently fall back to the
// physical underlay interface.
type WarpTunnelProbe struct {
	DataPlane         HTTPTraceProbe
	TunnelInterface   string
	DegradedLatency   time.Duration
	Clock             Clock
	VerifyTunnelRoute func(ctx context.Context, iface string) ([]netip.Addr, error)
}

func (p WarpTunnelProbe) now() time.Time {
	if p.Clock != nil {
		return p.Clock.Now()
	}
	return time.Now()
}

func (p WarpTunnelProbe) tunnelIface() string {
	if p.TunnelInterface != "" {
		return p.TunnelInterface
	}
	return defaultWarpInterfaceName
}

// Probe implements contracts.Probe using strict WARP tunnel verification.
// PathDegraded surfaces directly as health.Degraded (slow but operational)
// instead of collapsing tunnel latency degradation into health.Healthy.
func (p WarpTunnelProbe) Probe(ctx context.Context) (contracts.ProbeResult, error) {
	outcome, err := p.ProbeTunnel(ctx)
	status, resErr := health.Unavailable, err
	switch outcome.Health {
	case PathHealthy:
		status, resErr = health.Healthy, nil
	case PathDegraded:
		status, resErr = health.Degraded, nil
	case PathUnknown, PathNotApplicable:
		status = health.Unknown
	case PathUnavailable, PathNotObservable:
	}
	return contracts.ProbeResult{Status: status, Detail: outcome.Detail}, resErr
}

// ProbeTunnel verifies the WARP tunnel interface, enforces that DataPlane
// traffic sources from a tunnel address (when no custom Client transport was
// supplied), and runs the HTTP trace check.
//
// Source-IP binding confirms the kernel selected the WARP tunnel address under
// policy routing; it does not apply SO_BINDTODEVICE(CloudflareWARP) directly,
// so if custom routing rewrites oif independently of source IP, that difference
// would require an interface-bound dialer.
func (p WarpTunnelProbe) ProbeTunnel(ctx context.Context) (WarpProbeOutcome, error) {
	if ctx == nil {
		return WarpProbeOutcome{ObservedAt: p.now(), Health: PathUnknown, Detail: errNilContext.Error()}, errNilContext
	}
	verifier := p.VerifyTunnelRoute
	if verifier == nil {
		verifier = resolveTunnelInterfaceAddrs
	}
	tunAddrs, err := verifier(ctx, p.tunnelIface())
	if err != nil {
		return WarpProbeOutcome{
			ObservedAt: p.now(), Health: PathUnavailable, Detail: err.Error(), Err: err,
		}, err
	}
	traceProbe := p.DataPlane
	if traceProbe.Client == nil {
		network := contracts.ProbeNetworkFor(traceProbe.DisableIPv4, traceProbe.DisableIPv6)
		client, closeTransport, clientErr := tunnelVerifiedHTTPClient(network, tunAddrs)
		if clientErr != nil {
			return WarpProbeOutcome{
				ObservedAt: p.now(), Health: PathUnknown, Detail: clientErr.Error(), Err: clientErr,
			}, clientErr
		}
		defer closeTransport()
		traceProbe.Client = client
		// tunnelVerifiedHTTPClient already applied the family network; clear both
		// flags so probeHTTPClient preserves the tunnel-address-enforcing DialContext.
		traceProbe.DisableIPv6 = false
		traceProbe.DisableIPv4 = false
	}
	start := p.now()
	res, probeErr := traceProbe.Probe(ctx)
	elapsed := max(p.now().Sub(start), 0)
	if probeErr != nil || res.Status != health.Healthy {
		return WarpProbeOutcome{
			ObservedAt: p.now(), Health: PathUnavailable, Duration: elapsed, Detail: res.Detail, Err: probeErr,
		}, probeErr
	}
	h := PathHealthy
	if p.DegradedLatency > 0 && elapsed > p.DegradedLatency {
		h = PathDegraded
	}
	return WarpProbeOutcome{
		ObservedAt: p.now(), Health: h, Duration: elapsed, Detail: res.Detail,
	}, nil
}

func resolveTunnelInterfaceAddrs(_ context.Context, ifaceName string) ([]netip.Addr, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errWarpTunnelDown, err)
	}
	return resolveAddrsFromInterface(ifaceName, iface, (*net.Interface).Addrs)
}

func resolveAddrsFromInterface(ifaceName string, iface *net.Interface, getAddrs func(*net.Interface) ([]net.Addr, error)) ([]netip.Addr, error) {
	if iface.Flags&net.FlagUp == 0 {
		return nil, fmt.Errorf("%w: interface %s is down", errWarpTunnelDown, ifaceName)
	}
	rawAddrs, err := getAddrs(iface)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errWarpTunnelDown, err)
	}
	addrs := make([]netip.Addr, 0, len(rawAddrs))
	for _, a := range rawAddrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if addr, parsedOK := netip.AddrFromSlice(ipNet.IP); parsedOK {
			addrs = append(addrs, addr.Unmap())
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: interface %s has no addresses", errWarpTunnelDown, ifaceName)
	}
	return addrs, nil
}

func tunnelVerifiedHTTPClient(network string, allowedAddrs []netip.Addr) (*http.Client, func(), error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, nil, fmt.Errorf("tunnel probe requires *http.Transport, got %T", http.DefaultTransport)
	}
	transport := base.Clone()
	transport.DisableKeepAlives = true
	dialer := &net.Dialer{}
	transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, fmt.Errorf("dial WARP probe: %w", err)
		}
		if !localAddrMatchesSet(conn.LocalAddr(), allowedAddrs) {
			return nil, errors.Join(fmt.Errorf("%w: local addr %v", errWarpPathBypassed, conn.LocalAddr()), conn.Close())
		}
		return conn, nil
	}
	return &http.Client{Transport: transport}, transport.CloseIdleConnections, nil
}

func localAddrMatchesSet(addr net.Addr, allowed []netip.Addr) bool {
	if len(allowed) == 0 {
		return true
	}
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	local, ok := netip.AddrFromSlice(tcpAddr.IP)
	if !ok {
		return false
	}
	local = local.Unmap()
	for _, a := range allowed {
		if a == local {
			return true
		}
	}
	return false
}

// probeHTTPClient returns a client whose outbound dials use network when it
// constrains the address family ("tcp4" or "tcp6"). A caller-supplied client
// is shallow-copied and its transport cloned so the probe never mutates shared
// state. When no caller client is supplied, keep-alives are disabled so a
// tunnel switch (e.g. WARP key rotation) cannot leave a pooled socket
// blackholed across ticks.
func probeHTTPClient(client *http.Client, network string) (*http.Client, func(), error) {
	if client != nil && network == probeNetworkTCP {
		return client, nil, nil
	}
	if client == nil {
		client = http.DefaultClient
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	transport, ok := base.(*http.Transport)
	if !ok {
		return nil, nil, fmt.Errorf("family-constrained probe requires an *http.Transport, got %T", base)
	}
	transport = transport.Clone()
	transport.DisableKeepAlives = true
	if network != probeNetworkTCP {
		dialer := &net.Dialer{}
		transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		}
	}
	clone := *client
	clone.Transport = transport
	return &clone, transport.CloseIdleConnections, nil
}

type HTTPTraceProbe struct {
	Client      *http.Client
	URL         string
	Timeout     time.Duration
	MaxBodySize int64
	// DisableIPv6 restricts the probe's outbound socket to IPv4 for
	// networks without working IPv6 egress (WARP_IPV6_DISABLE). It must
	// match the WAN probe and healthcheck family so an IPv6 blackhole
	// cannot mark an otherwise working IPv4 data plane unhealthy.
	DisableIPv6 bool
	// DisableIPv4 restricts the probe's outbound socket to IPv6 for
	// networks without working IPv4 egress (WARP_IPV4_DISABLE).
	DisableIPv4 bool
	// StatusOnly accepts any HTTP 2xx without parsing a Cloudflare trace
	// body: the WireGuard transport probes an operator-chosen URL, so
	// warp=on/plus cannot be required. Transport errors then drop the URL
	// (it is operator input and may carry a token). Default false keeps
	// the WARP probe exactly as it was.
	StatusOnly bool
}

func (p HTTPTraceProbe) Probe(ctx context.Context) (contracts.ProbeResult, error) {
	if ctx == nil {
		return contracts.ProbeResult{Status: health.Unknown}, errNilContext
	}
	if p.URL == "" {
		p.URL = "https://cloudflare.com/cdn-cgi/trace"
	}
	if p.Timeout <= 0 {
		p.Timeout = 5 * time.Second
	}
	if p.MaxBodySize <= 0 {
		p.MaxBodySize = 64 * 1024
	}
	network := contracts.ProbeNetworkFor(p.DisableIPv4, p.DisableIPv6)
	client, closeTransport, err := probeHTTPClient(p.Client, network)
	if err != nil {
		return contracts.ProbeResult{Status: health.Unknown, Detail: err.Error()}, err
	}
	if closeTransport != nil {
		defer closeTransport()
	}
	probeCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, p.URL, nil)
	if err != nil {
		label := "WARP"
		if p.StatusOnly {
			label = "HTTP"
		}
		return contracts.ProbeResult{Status: health.Unknown}, fmt.Errorf("create %s probe request: %w", label, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		err = probeRequestError(err, p.StatusOnly)
		return contracts.ProbeResult{Status: health.Unavailable, Detail: err.Error()}, err
	}
	closeBody := func() error { return resp.Body.Close() }
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		label := "trace"
		if p.StatusOnly {
			label = "data-plane probe"
		}
		statusErr := fmt.Errorf("%s HTTP status %d", label, resp.StatusCode)
		return contracts.ProbeResult{Status: health.Unavailable, Detail: statusErr.Error()}, errors.Join(statusErr, closeBody())
	}
	if p.StatusOnly {
		// Healthy on 2xx alone: the body is irrelevant, so it is not read.
		if closeErr := closeBody(); closeErr != nil {
			return contracts.ProbeResult{Status: health.Unavailable, Detail: closeErr.Error()}, closeErr
		}
		return contracts.ProbeResult{Status: health.Healthy, Detail: fmt.Sprintf("http status %d", resp.StatusCode)}, nil
	}
	limited := io.LimitReader(resp.Body, p.MaxBodySize+1)
	body, readErr := io.ReadAll(limited)
	closeErr := closeBody()
	if readErr != nil {
		return contracts.ProbeResult{Status: health.Unavailable, Detail: readErr.Error()}, errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return contracts.ProbeResult{Status: health.Unavailable, Detail: closeErr.Error()}, closeErr
	}
	if int64(len(body)) > p.MaxBodySize {
		return contracts.ProbeResult{Status: health.Degraded, Detail: "trace response exceeds size limit"}, errors.New("trace response exceeds size limit")
	}
	trace, err := warp.ParseTrace(string(body))
	if err != nil {
		return contracts.ProbeResult{Status: health.Degraded, Detail: err.Error()}, fmt.Errorf("parse WARP probe trace: %w", err)
	}
	return contracts.ProbeResult{Status: health.Healthy, Detail: "warp=" + trace.String()}, nil
}

func probeRequestError(err error, statusOnly bool) error {
	if err == nil {
		return nil
	}
	label := "WARP"
	if statusOnly {
		label = "HTTP"
	}
	return fmt.Errorf("%s probe request: %w", label, contracts.ProbeRequestError(err, statusOnly))
}

type ReadinessLayers struct {
	DBusUsable     bool
	WarpProcessUp  bool
	Status         warp.ConnectionState
	TunnelReady    bool
	DataPlaneReady bool
}

func (l ReadinessLayers) Evaluate() contracts.ProbeResult {
	if !l.DBusUsable {
		return contracts.ProbeResult{Status: health.Unavailable, Detail: "system bus unavailable"}
	}
	if !l.WarpProcessUp {
		return contracts.ProbeResult{Status: health.Unavailable, Detail: "warp daemon unavailable"}
	}
	if l.Status == warp.StatusUnknown {
		return contracts.ProbeResult{Status: health.Degraded, Detail: "warp status unknown"}
	}
	if l.Status != warp.StatusConnected || !l.TunnelReady {
		return contracts.ProbeResult{Status: health.Degraded, Detail: "warp control or tunnel not ready"}
	}
	if !l.DataPlaneReady {
		return contracts.ProbeResult{Status: health.Degraded, Detail: "warp data-plane not ready"}
	}
	return contracts.ProbeResult{Status: health.Healthy, Detail: "process, control, status, tunnel, and data-plane ready"}
}
