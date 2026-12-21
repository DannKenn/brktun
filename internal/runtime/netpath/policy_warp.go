//go:build linux

package netpath

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

// DirectEgressPolicy classifies whether Cloudflare WARP's own nftables table
// (inet cloudflare-warp) allows this service's specific underlay WAN probe
// traffic on physical interfaces.
//
// DirectEgressAllowed means ONLY that the WARP firewall policy does not block
// the configured underlay probe targets/port; it does NOT mean general
// internet egress is allowed or reachable.
type DirectEgressPolicy uint8

const (
	// DirectEgressUnknown indicates policy inspection failed (command error,
	// permission failure, parse failure, or unrecognized nft rule structure).
	// Unknown must NEVER be treated as Allowed.
	DirectEgressUnknown DirectEgressPolicy = iota
	// DirectEgressAllowed means ONLY that the WARP firewall policy explicitly
	// permits the configured underlay probe targets/port; it does NOT mean
	// general internet egress is allowed or reachable. Missing/uninitialized
	// table fails closed to DirectEgressUnknown.
	DirectEgressAllowed
	// DirectEgressBlocked indicates inet cloudflare-warp denies direct egress
	// for the underlay probe (for example output/input policy drop).
	DirectEgressBlocked
)

func (p DirectEgressPolicy) String() string {
	switch p {
	case DirectEgressAllowed:
		return "allowed"
	case DirectEgressBlocked:
		return "blocked"
	case DirectEgressUnknown:
		return unknownText
	default:
		return unknownText
	}
}

const (
	cloudflareWarpTableFamily = "inet"
	cloudflareWarpTableName   = "cloudflare-warp"
	nftChainTypeFilter        = "filter"
	nftChainTypeRoute         = "route"
	nftHookIngress            = "ingress"
	nftPolicyAccept           = "accept"
	nftPolicyDrop             = "drop"
	nftVerdictReject          = "reject"
)

// DirectEgressInspector checks whether inet cloudflare-warp permits underlay
// probe packets for the supplied IP:port targets.
type DirectEgressInspector interface {
	InspectDirectEgress(ctx context.Context, targets []string) (DirectEgressPolicy, string, error)
}

// DirectEgressQuorumInspector evaluates whether inet cloudflare-warp permits
// at least quorum underlay probe targets.
type DirectEgressQuorumInspector interface {
	DirectEgressInspector
	InspectDirectEgressWithQuorum(ctx context.Context, targets []string, quorum int) (DirectEgressPolicy, string, error)
}

// DirectEgressInspectorFunc adapts a function to DirectEgressInspector.
type DirectEgressInspectorFunc func(ctx context.Context, targets []string) (DirectEgressPolicy, string, error)

func (f DirectEgressInspectorFunc) InspectDirectEgress(ctx context.Context, targets []string) (DirectEgressPolicy, string, error) {
	return f(ctx, targets)
}

// NftDirectEgressInspector executes read-only `nft -j list table inet cloudflare-warp`
// using EgressPolicyConfig's sudo/path/env settings.
type NftDirectEgressInspector struct {
	Config EgressPolicyConfig
}

func (n NftDirectEgressInspector) InspectDirectEgress(ctx context.Context, targets []string) (DirectEgressPolicy, string, error) {
	return InspectCloudflareWarpPolicy(ctx, n.Config, targets)
}

// InspectDirectEgressWithQuorum queries `nft -j list table inet cloudflare-warp`
// and requires at least quorum targets to pass all input/output base chains.
func (n NftDirectEgressInspector) InspectDirectEgressWithQuorum(ctx context.Context, targets []string, quorum int) (DirectEgressPolicy, string, error) {
	return InspectCloudflareWarpPolicyWithQuorum(ctx, n.Config, targets, quorum)
}

// InspectDirectEgressOutcome runs inspector against targets/quorum and enforces
// fail-closed semantics: any error or unrecognized policy becomes PathUnknown,
// blocked policy becomes PathNotObservable, and only explicit DirectEgressAllowed
// with nil error allows probing to continue.
func InspectDirectEgressOutcome(
	ctx context.Context,
	inspector DirectEgressInspector,
	targets []string,
	quorum int,
	nextRound func() uint64,
	observedAt time.Time,
) (UnderlayProbeOutcome, bool) {
	var (
		policy DirectEgressPolicy
		detail string
		err    error
	)
	if qInspector, ok := inspector.(DirectEgressQuorumInspector); ok {
		policy, detail, err = qInspector.InspectDirectEgressWithQuorum(ctx, targets, quorum)
	} else {
		policy, detail, err = inspector.InspectDirectEgress(ctx, targets)
	}
	if err != nil {
		return UnderlayProbeOutcome{
			RoundID: nextRound(), ObservedAt: observedAt, Health: PathUnknown,
			Policy: DirectEgressUnknown, Detail: "direct underlay probe policy error: " + detail, Err: err,
		}, false
	}
	if policy == DirectEgressBlocked {
		return UnderlayProbeOutcome{
			RoundID: nextRound(), ObservedAt: observedAt, Health: PathNotObservable,
			Policy: policy, Detail: "direct underlay probes blocked by WARP policy: " + detail,
			Err: errUnderlayNotObservable,
		}, false
	}
	if policy != DirectEgressAllowed {
		return UnderlayProbeOutcome{
			RoundID: nextRound(), ObservedAt: observedAt, Health: PathUnknown,
			Policy: DirectEgressUnknown, Detail: fmt.Sprintf("invalid/unknown direct underlay probe policy %q: %s", policy.String(), detail),
		}, false
	}
	return UnderlayProbeOutcome{}, true
}

// InspectCloudflareWarpPolicy queries `nft -j list table inet cloudflare-warp`
// and structurally evaluates whether the underlay probe targets meet default
// quorum. Errors, permission denials, malformed JSON, or unrecognized rules
// return DirectEgressUnknown rather than Allowed or Blocked.
func InspectCloudflareWarpPolicy(ctx context.Context, cfg EgressPolicyConfig, targets []string) (DirectEgressPolicy, string, error) {
	return InspectCloudflareWarpPolicyWithQuorum(ctx, cfg, targets, min(defaultUnderlayQuorum, len(targets)))
}

// InspectCloudflareWarpPolicyWithQuorum evaluates whether at least quorum
// underlay probe targets are allowed across all inet cloudflare-warp hook chains.
func InspectCloudflareWarpPolicyWithQuorum(ctx context.Context, cfg EgressPolicyConfig, targets []string, quorum int) (DirectEgressPolicy, string, error) {
	if ctx == nil {
		return DirectEgressUnknown, "nil context", errNilContext
	}
	inspectCfg := cfg
	// Inspect absence cleanly in Go instead of streaming `nft`'s expected boot
	// "No such file or directory" stderr as WARN before warp-svc initializes.
	inspectCfg.Logger = nil
	stdout, stderr, exit, err := runNftCommand(ctx, inspectCfg, "warp-policy-inspect", "-j", "list", "table", cloudflareWarpTableFamily, cloudflareWarpTableName)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) {
			return DirectEgressUnknown, "nft inspect canceled", err
		}
		emitWarpPolicyInspectLog(ctx, cfg.Logger, logging.LevelWarn, logging.OutcomeFailure, "WARP policy inspection command failed", DirectEgressUnknown, false, quorum, "nft command failed", err)
		return DirectEgressUnknown, "nft command failed", err
	}
	if exit.Class != supervisor.ExitCode || exit.Code != 0 {
		if ctx.Err() != nil || exit.Class == supervisor.ExitCanceled || errors.Is(exit.Err, context.Canceled) {
			return DirectEgressUnknown, "nft inspect canceled", context.Canceled
		}
		combined := stderr + "\n" + stdout
		if exit.Class == supervisor.ExitCode && isNftTableMissingError(combined) {
			const absentDetail = "inet cloudflare-warp table absent"
			return DirectEgressUnknown, absentDetail, nil
		}
		inspectErr := fmtNftInspectError(exit.Code, stderr)
		emitWarpPolicyInspectLog(ctx, cfg.Logger, logging.LevelWarn, logging.OutcomeFailure, "WARP policy inspection failed", DirectEgressUnknown, false, quorum, "nft inspect exited non-zero", inspectErr)
		return DirectEgressUnknown, "nft inspect exited non-zero", inspectErr
	}
	policy, detail := EvaluateCloudflareWarpJSONWithQuorum([]byte(stdout), targets, quorum)
	// Successful per-tick inspections are not state changes. The controller
	// emits the policy/path transition once when its observed state changes.
	return policy, detail, nil
}

func emitWarpPolicyInspectLog(
	ctx context.Context,
	logger *slog.Logger,
	level logging.Level,
	outcome logging.Outcome,
	msg string,
	policy DirectEgressPolicy,
	tablePresent bool,
	quorum int,
	detail string,
	err error,
) {
	logging.Emit(ctx, logger, level, logging.Record{
		Component: logging.ComponentEgress,
		Action:    logging.EventRecoveryObserved,
		Outcome:   outcome,
		Message:   msg,
		Err:       err,
		Attrs: []slog.Attr{
			slog.Group("policy",
				slog.String("decision", policy.String()),
				slog.Bool("table_present", tablePresent),
				slog.Int("quorum", quorum),
				slog.String("detail", detail),
			),
		},
	})
}

func isNftTableMissingError(output string) bool {
	return strings.Contains(output, "No such file or directory") &&
		!strings.Contains(output, "Operation not permitted") &&
		!strings.Contains(output, "Permission denied")
}

func fmtNftInspectError(code int, stderr string) error {
	return errors.New("nft inspect failed (" + strconv.Itoa(code) + "): " + strings.TrimSpace(stderr))
}

// Typed nft -j structures (strictly typed: no `any`).
type nftDocument struct {
	Nftables []nftEntry `json:"nftables"`
}

type nftEntry struct {
	Table *nftTableInfo `json:"table,omitempty"`
	Chain *nftChainInfo `json:"chain,omitempty"`
	Rule  *nftRuleInfo  `json:"rule,omitempty"`
}

type nftTableInfo struct {
	Family string `json:"family"`
	Name   string `json:"name"`
}

type nftChainInfo struct {
	Family string          `json:"family"`
	Table  string          `json:"table"`
	Name   string          `json:"name"`
	Handle int64           `json:"handle"`
	Type   string          `json:"type"`
	Hook   string          `json:"hook"`
	Dev    json.RawMessage `json:"dev,omitempty"`
	Prio   int             `json:"prio"`
	Policy string          `json:"policy"`
}

type nftRuleInfo struct {
	Family string          `json:"family"`
	Table  string          `json:"table"`
	Chain  string          `json:"chain"`
	Expr   json.RawMessage `json:"expr"`
}

type nftVerb struct {
	Present bool
}

func (v *nftVerb) UnmarshalJSON([]byte) error {
	v.Present = true
	return nil
}

type nftExprItem struct {
	Match   *nftMatchExpr   `json:"match,omitempty"`
	Accept  nftVerb         `json:"accept"`
	Drop    nftVerb         `json:"drop"`
	Reject  nftVerb         `json:"reject"`
	Return  nftVerb         `json:"return"`
	Counter json.RawMessage `json:"counter,omitempty"`
	Goto    *nftTargetChain `json:"goto,omitempty"`
	Jump    *nftTargetChain `json:"jump,omitempty"`
}

type nftTargetChain struct {
	Target string `json:"target"`
}

type nftMatchExpr struct {
	Op    string          `json:"op"`
	Left  nftMatchLeft    `json:"left"`
	Right json.RawMessage `json:"right"`
}

type nftMatchLeft struct {
	Meta    *nftMetaKey    `json:"meta,omitempty"`
	Payload *nftPayloadKey `json:"payload,omitempty"`
	Ct      *nftCtKey      `json:"ct,omitempty"`
}

type nftMetaKey struct {
	Key string `json:"key"`
}

type nftPayloadKey struct {
	Protocol string `json:"protocol"`
	Field    string `json:"field"`
}

type nftCtKey struct {
	Key string `json:"key"`
}

const maxNftChainDepth = 16

type matchOutcome uint8

const (
	matchNo matchOutcome = iota
	matchYes
	matchUnknown
)

type chainEvalResult uint8

const (
	chainVerdictReturn chainEvalResult = iota
	chainVerdictAccept
	chainVerdictDrop
	chainVerdictUnknown
)

// EvaluateCloudflareWarpJSON structurally parses `nft -j list table inet cloudflare-warp`
// output using the default quorum and classifies whether direct underlay probes
// are blocked or permitted across all matching base chains on output and input hooks.
func EvaluateCloudflareWarpJSON(raw []byte, targets []string) (DirectEgressPolicy, string) {
	return EvaluateCloudflareWarpJSONWithQuorum(raw, targets, min(defaultUnderlayQuorum, len(targets)))
}

// EvaluateCloudflareWarpJSONWithQuorum structurally parses `nft -j list table inet cloudflare-warp`
// output and verifies whether at least quorum targets pass every base chain attached to
// the output and input hooks in ascending priority order. Unrecognized chain types or rule
// uncertainty that can affect the quorum outcome fail closed to DirectEgressUnknown.
func EvaluateCloudflareWarpJSONWithQuorum(raw []byte, targets []string, quorum int) (DirectEgressPolicy, string) {
	targetIPs, ok := parseTargetIPs(targets)
	if !ok {
		return DirectEgressUnknown, "invalid underlay probe targets"
	}
	if quorum < 0 {
		return DirectEgressUnknown, "invalid negative underlay quorum"
	}
	if quorum > len(targetIPs) {
		return DirectEgressUnknown, "underlay quorum exceeds target count"
	}
	if quorum == 0 {
		quorum = min(defaultUnderlayQuorum, len(targetIPs))
	}
	doc, err := decodeNftJSONStrict(raw)
	if err != nil {
		return DirectEgressUnknown, "malformed nft json"
	}
	hasTable := false
	chains := make(map[string]nftChainInfo)
	var allChains []nftChainInfo
	rules := make(map[string][]nftRuleInfo)
	for _, entry := range doc.Nftables {
		if entry.Table != nil && entry.Table.Family == cloudflareWarpTableFamily && entry.Table.Name == cloudflareWarpTableName {
			hasTable = true
		}
		if entry.Chain != nil && entry.Chain.Family == cloudflareWarpTableFamily && entry.Chain.Table == cloudflareWarpTableName {
			chains[entry.Chain.Name] = *entry.Chain
			allChains = append(allChains, *entry.Chain)
		}
		if entry.Rule != nil && entry.Rule.Family == cloudflareWarpTableFamily && entry.Rule.Table == cloudflareWarpTableName {
			rules[entry.Rule.Chain] = append(rules[entry.Rule.Chain], *entry.Rule)
		}
	}
	if !hasTable {
		return DirectEgressUnknown, "cloudflare-warp table entry missing in json"
	}
	outChains, outErr := collectHookBaseChains(allChains, "output", true)
	if outErr != "" {
		return DirectEgressUnknown, outErr
	}
	postChains, postErr := collectHookBaseChains(allChains, "postrouting", false)
	if postErr != "" {
		return DirectEgressUnknown, postErr
	}
	ingChains, ingErr := collectHookBaseChains(allChains, nftHookIngress, false)
	if ingErr != "" {
		return DirectEgressUnknown, ingErr
	}
	preChains, preErr := collectHookBaseChains(allChains, "prerouting", false)
	if preErr != "" {
		return DirectEgressUnknown, preErr
	}
	inChains, inErr := collectHookBaseChains(allChains, "input", true)
	if inErr != "" {
		return DirectEgressUnknown, inErr
	}
	return evalAllTargets(outChains, postChains, ingChains, preChains, inChains, chains, rules, targetIPs, quorum)
}

func evalAllTargets(
	outChains, postChains, ingChains, preChains, inChains []nftChainInfo,
	chains map[string]nftChainInfo,
	rules map[string][]nftRuleInfo,
	targetIPs []string,
	quorum int,
) (DirectEgressPolicy, string) {
	allowedCount := 0
	unknownCount := 0
	unknownDetail := ""
	blockedDetail := ""
	for _, targetIP := range targetIPs {
		verdict, detail := evalSingleTarget(outChains, postChains, ingChains, preChains, inChains, chains, rules, targetIP)
		switch verdict {
		case DirectEgressAllowed:
			allowedCount++
		case DirectEgressUnknown:
			unknownCount++
			if unknownDetail == "" {
				unknownDetail = detail
			}
		case DirectEgressBlocked:
			if blockedDetail == "" {
				blockedDetail = detail
			}
		}
	}
	if allowedCount >= quorum {
		return DirectEgressAllowed, "inet cloudflare-warp permits underlay quorum"
	}
	if allowedCount+unknownCount >= quorum {
		return DirectEgressUnknown, unknownDetail
	}
	return DirectEgressBlocked, blockedDetail
}

func evalSingleTarget(
	outChains, postChains, ingChains, preChains, inChains []nftChainInfo,
	chains map[string]nftChainInfo,
	rules map[string][]nftRuleInfo,
	targetIP string,
) (DirectEgressPolicy, string) {
	stages := []struct {
		name     string
		chains   []nftChainInfo
		isOutput bool
	}{
		{"output", outChains, true},
		{"postrouting", postChains, true},
		{nftHookIngress, ingChains, false},
		{"prerouting", preChains, false},
		{"input", inChains, false},
	}
	for _, st := range stages {
		verdict, detail := evalHookBaseChains(st.chains, chains, rules, targetIP, st.isOutput)
		if verdict != DirectEgressAllowed {
			return verdict, st.name + ": " + detail
		}
	}
	return DirectEgressAllowed, ""
}

func decodeNftJSONStrict(raw []byte) (nftDocument, error) {
	var doc nftDocument
	err := decodeJSONStrict(raw, func(dec *json.Decoder) error { return dec.Decode(&doc) })
	return doc, err
}

func decodeJSONStrict(raw []byte, fn func(*json.Decoder) error) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if err := fn(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing json token")
	}
	return nil
}

func parseTargetIPs(targets []string) ([]string, bool) {
	if len(targets) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(targets))
	for _, target := range targets {
		ap, err := netip.ParseAddrPort(target)
		if err != nil {
			return nil, false
		}
		out = append(out, ap.Addr().Unmap().String())
	}
	return out, true
}

func isSupportedHookChainType(hook, chainType string) bool {
	if chainType == nftChainTypeFilter {
		return true
	}
	return hook == "output" && chainType == nftChainTypeRoute
}

func evalIngressChainScope(ch nftChainInfo) (appliesPhysical bool, errMsg string) {
	if len(ch.Dev) == 0 {
		return false, "ingress chain missing device scope"
	}
	devs, ok := decodeStringOrSet(ch.Dev)
	if !ok || len(devs) == 0 {
		return false, "unrecognized ingress device scope"
	}
	for _, d := range devs {
		if d == "" || strings.ContainsAny(d, "*?") {
			return false, "indeterminate ingress device scope " + d
		}
		if d != "lo" && d != defaultWarpInterfaceName {
			return true, ""
		}
	}
	// Static policy inspection does not bind to a single runtime physical NIC name
	// yet, so any non-lo / non-CloudflareWARP ingress chain is treated as applying
	// to the physical underlay path. Scoping to the resolved NIC is a follow-up.
	return false, ""
}

func collectHookBaseChains(allChains []nftChainInfo, hook string, required bool) ([]nftChainInfo, string) {
	var matched []nftChainInfo
	for _, ch := range allChains {
		if ch.Hook != hook {
			continue
		}
		if !isSupportedHookChainType(hook, ch.Type) {
			return nil, "unsupported chain type " + ch.Type + " on hook " + hook
		}
		if ch.Policy != nftPolicyAccept && ch.Policy != nftPolicyDrop {
			return nil, "invalid chain policy on hook " + hook
		}
		if hook == nftHookIngress {
			applies, errMsg := evalIngressChainScope(ch)
			if errMsg != "" {
				return nil, errMsg
			}
			if !applies {
				continue
			}
		}
		matched = append(matched, ch)
	}
	if len(matched) == 0 {
		if required {
			return nil, "missing base chain for hook " + hook
		}
		return nil, ""
	}
	slices.SortFunc(matched, func(a, b nftChainInfo) int {
		return cmp.Or(cmp.Compare(a.Prio, b.Prio), cmp.Compare(a.Handle, b.Handle), cmp.Compare(a.Name, b.Name))
	})
	return matched, ""
}

func evalHookBaseChains(
	hookChains []nftChainInfo,
	chains map[string]nftChainInfo,
	rules map[string][]nftRuleInfo,
	targetIP string,
	isOutput bool,
) (DirectEgressPolicy, string) {
	sawUnknown := false
	unknownDetail := ""
	for _, ch := range hookChains {
		res, detail := evalChainForTarget(ch.Name, targetIP, isOutput, rules, chains, make(map[string]bool), 0)
		switch res {
		case chainVerdictDrop:
			return DirectEgressBlocked, detail
		case chainVerdictUnknown:
			sawUnknown = true
			if unknownDetail == "" {
				unknownDetail = detail
			}
		case chainVerdictReturn:
			if ch.Policy == nftPolicyDrop {
				if sawUnknown {
					return DirectEgressUnknown, unknownDetail
				}
				return DirectEgressBlocked, "policy drop with no underlay probe exception"
			}
		case chainVerdictAccept:
			// Must continue checking later priority base chains on the same hook.
		}
	}
	if sawUnknown {
		return DirectEgressUnknown, unknownDetail
	}
	return DirectEgressAllowed, "hook chains permit underlay probe"
}

func evalChainForTarget(
	chainName, targetIP string,
	isOutput bool,
	rules map[string][]nftRuleInfo,
	chains map[string]nftChainInfo,
	active map[string]bool,
	depth int,
) (chainEvalResult, string) {
	if depth > maxNftChainDepth || active[chainName] {
		return chainVerdictUnknown, "chain jump cycle or depth exceeded"
	}
	if _, exists := chains[chainName]; !exists {
		return chainVerdictUnknown, "missing target chain " + chainName
	}
	active[chainName] = true
	defer delete(active, chainName)
	for _, r := range rules[chainName] {
		var items []nftExprItem
		err := decodeJSONStrict(r.Expr, func(dec *json.Decoder) error { return dec.Decode(&items) })
		if err != nil {
			return chainVerdictUnknown, "malformed nft rule expr"
		}
		res, detail, terminal := evalRuleForTarget(items, targetIP, isOutput, rules, chains, active, depth)
		if terminal {
			return res, detail
		}
	}
	return chainVerdictReturn, ""
}

func evalRuleForTarget(
	items []nftExprItem,
	targetIP string,
	isOutput bool,
	rules map[string][]nftRuleInfo,
	chains map[string]nftChainInfo,
	active map[string]bool,
	depth int,
) (chainEvalResult, string, bool) {
	if len(items) == 0 {
		return chainVerdictUnknown, "empty nft rule expr", true
	}
	for _, it := range items {
		if it.Match != nil {
			state, reason := evalMatchForUnderlay(*it.Match, targetIP, isOutput)
			if state == matchNo {
				return chainVerdictReturn, "", false
			}
			if state == matchUnknown {
				return chainVerdictUnknown, reason, true
			}
			continue
		}
		if it.Accept.Present {
			return chainVerdictAccept, "explicit accept rule", true
		}
		if it.Drop.Present || it.Reject.Present {
			return chainVerdictDrop, "explicit drop/reject rule", true
		}
		if it.Return.Present {
			return chainVerdictReturn, "explicit return", true
		}
		if it.Jump != nil {
			res, detail := evalChainForTarget(it.Jump.Target, targetIP, isOutput, rules, chains, active, depth+1)
			if res != chainVerdictReturn {
				return res, detail, true
			}
			continue
		}
		if it.Goto != nil {
			res, detail := evalChainForTarget(it.Goto.Target, targetIP, isOutput, rules, chains, active, depth+1)
			return res, detail, true
		}
		if len(it.Counter) > 0 {
			// Accounting-only counters never alter packet verdicts.
			continue
		}
		return chainVerdictUnknown, "unrecognized nft rule statement", true
	}
	return chainVerdictReturn, "", false
}

func evalMatchForUnderlay(m nftMatchExpr, targetIP string, isOutput bool) (matchOutcome, string) {
	op := m.Op
	if op == "" {
		op = "=="
	}
	if op != "==" && op != "!=" && op != "in" {
		return matchUnknown, "unsupported match operator " + op
	}
	negate := op == "!="
	if m.Left.Meta != nil {
		return evalMetaMatch(m.Left.Meta.Key, m.Right, targetIP, negate)
	}
	if m.Left.Ct != nil {
		return evalCtMatch(m.Left.Ct.Key, m.Right, isOutput, negate)
	}
	if m.Left.Payload != nil {
		return evalPayloadMatch(*m.Left.Payload, m.Right, targetIP, isOutput, op, negate)
	}
	return matchUnknown, "unrecognized match operand"
}

func applyNegation(pos, negate bool) matchOutcome {
	if negate {
		pos = !pos
	}
	if pos {
		return matchYes
	}
	return matchNo
}

func evalMetaMatch(key string, right json.RawMessage, targetIP string, negate bool) (matchOutcome, string) {
	values, ok := decodeStringOrSet(right)
	if !ok {
		return matchUnknown, "unparseable meta match value"
	}
	switch key {
	case "iif", "iifname", "oif", "oifname":
		for _, iface := range values {
			if iface != "lo" && iface != defaultWarpInterfaceName {
				return matchUnknown, "specific interface match cannot be proven static"
			}
		}
		return applyNegation(false, negate), ""
	case "nfproto":
		targetFamily, otherFamily := "ipv4", "ipv6"
		if addr, err := netip.ParseAddr(targetIP); err == nil && addr.Unmap().Is6() {
			targetFamily, otherFamily = "ipv6", "ipv4"
		}
		return matchTokenDomain(values, targetFamily, []string{otherFamily}, negate, "nfproto")
	case "l4proto":
		return matchTokenDomain(values, "tcp", []string{"udp", "icmp", "ipv6-icmp"}, negate, "l4proto")
	default:
		return matchUnknown, "unsupported meta key " + key
	}
}

func evalCtMatch(key string, right json.RawMessage, isOutput, negate bool) (matchOutcome, string) {
	if key != "state" || isOutput {
		return matchUnknown, "unsupported ct match on path"
	}
	values, ok := decodeStringOrSet(right)
	if !ok {
		return matchUnknown, "unparseable ct state match"
	}
	return matchTokenDomain(values, "established", []string{"related", "new", "invalid", "untracked"}, negate, "ct state")
}

func matchTokenDomain(values []string, positive string, knownNegative []string, negate bool, domain string) (matchOutcome, string) {
	negSet := make(map[string]bool, len(knownNegative))
	for _, n := range knownNegative {
		negSet[n] = true
	}
	matchedPositive := false
	for _, v := range values {
		if v == positive {
			matchedPositive = true
			continue
		}
		if !negSet[v] {
			return matchUnknown, "unrecognized " + domain + " token " + v
		}
	}
	return applyNegation(matchedPositive, negate), ""
}

func evalPayloadMatch(p nftPayloadKey, right json.RawMessage, targetIP string, isOutput bool, op string, negate bool) (matchOutcome, string) {
	switch p.Protocol {
	case "ip":
		outcome, reason := evalIPPayloadMatch(p.Field, right, targetIP, isOutput, negate, 32)
		if outcome == matchUnknown {
			return outcome, reason
		}
		if targetIsIPv6(targetIP) {
			return matchNo, ""
		}
		return outcome, reason
	case "ip6":
		outcome, reason := evalIPPayloadMatch(p.Field, right, targetIP, isOutput, negate, 128)
		if outcome == matchUnknown {
			return outcome, reason
		}
		if !targetIsIPv6(targetIP) {
			return matchNo, ""
		}
		return outcome, reason
	case "udp", "icmp", "icmpv6":
		if op == "!=" {
			return matchUnknown, "negated non-IP/TCP payload match"
		}
		return matchNo, ""
	case "tcp":
		return evalTCPPayloadMatch(p.Field, right, isOutput, negate)
	default:
		return matchUnknown, "unsupported payload protocol " + p.Protocol
	}
}

func targetIsIPv6(targetIP string) bool {
	addr, err := netip.ParseAddr(targetIP)
	return err == nil && addr.Unmap().Is6()
}

func evalIPPayloadMatch(field string, right json.RawMessage, targetIP string, isOutput, negate bool, familyBits int) (matchOutcome, string) {
	if field == "protocol" {
		values, ok := decodeStringOrSet(right)
		if !ok {
			return matchUnknown, "unparseable ip protocol value"
		}
		negatives := []string{"udp", "icmp"}
		if familyBits == 128 {
			negatives = append(negatives, "icmpv6")
		}
		return matchTokenDomain(values, "tcp", negatives, negate, "ip protocol")
	}
	if (isOutput && field == "daddr") || (!isOutput && field == "saddr") {
		matched, ok := matchTargetIPExpr(right, targetIP, familyBits)
		if !ok {
			return matchUnknown, "unrecognized ip address expression"
		}
		return applyNegation(matched, negate), ""
	}
	// Outbound DHCP discovery uses ip saddr 0.0.0.0 / ip6 saddr fe80::/10;
	// physical WAN probe sockets always bind a routed local IP rather than an
	// unspecified or link-local source. Other local-source matches cannot be
	// proven from the remote target address and remain Unknown.
	if isOutput && field == "saddr" && !negate && expressionOnlyMatchesNonRoutedSource(right, familyBits) {
		return matchNo, ""
	}
	return matchUnknown, "unsupported ip field " + field
}

func expressionOnlyMatchesNonRoutedSource(raw json.RawMessage, familyBits int) bool {
	if s, ok := decodeStringScalar(raw); ok {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return false
		}
		addr = addr.Unmap()
		if familyBits == 32 {
			return addr.Is4() && addr.IsUnspecified()
		}
		return addr.Is6() && (addr.IsUnspecified() || addr.IsLinkLocalUnicast())
	}
	var pfx struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
	}
	pfxErr := decodeJSONStrict(raw, func(dec *json.Decoder) error { return dec.Decode(&pfx) })
	if pfxErr == nil && pfx.Prefix != nil {
		addr, parseErr := netip.ParseAddr(pfx.Prefix.Addr)
		if parseErr != nil {
			return false
		}
		addr = addr.Unmap()
		bits := pfx.Prefix.Len
		if familyBits == 32 {
			return addr.Is4() && addr.IsUnspecified() && bits == 32
		}
		linkLocal := netip.MustParsePrefix("fe80::/10")
		if !addr.Is6() || bits < linkLocal.Bits() || bits > 128 {
			return false
		}
		prefix := netip.PrefixFrom(addr, bits).Masked()
		if prefix.Bits() == 128 && prefix.Addr().IsUnspecified() {
			return true
		}
		return linkLocal.Contains(prefix.Addr())
	}
	var setWrapper struct {
		Set []json.RawMessage `json:"set"`
	}
	setErr := decodeJSONStrict(raw, func(dec *json.Decoder) error { return dec.Decode(&setWrapper) })
	if setErr == nil && len(setWrapper.Set) > 0 {
		for _, elem := range setWrapper.Set {
			if !expressionOnlyMatchesNonRoutedSource(elem, familyBits) {
				return false
			}
		}
		return true
	}
	return false
}

func evalTCPPayloadMatch(field string, right json.RawMessage, isOutput, negate bool) (matchOutcome, string) {
	if (isOutput && field == "dport") || (!isOutput && field == "sport") {
		ports, ok := decodeIntOrSet(right)
		if !ok {
			return matchUnknown, "unrecognized tcp port expression"
		}
		matched := false
		for _, port := range ports {
			if port == 443 {
				matched = true
				break
			}
		}
		return applyNegation(matched, negate), ""
	}
	return matchUnknown, "unsupported tcp field " + field
}

func decodeStringScalar(raw json.RawMessage) (string, bool) {
	var s string
	err := decodeJSONStrict(raw, func(dec *json.Decoder) error { return dec.Decode(&s) })
	if err != nil {
		return "", false
	}
	return s, true
}

func decodeIntScalar(raw json.RawMessage) (int, bool) {
	var n int
	err := decodeJSONStrict(raw, func(dec *json.Decoder) error { return dec.Decode(&n) })
	if err != nil {
		return 0, false
	}
	return n, true
}

func decodeStringOrSet(raw json.RawMessage) ([]string, bool) {
	if s, ok := decodeStringScalar(raw); ok {
		return []string{s}, true
	}
	var list []string
	listErr := decodeJSONStrict(raw, func(dec *json.Decoder) error { return dec.Decode(&list) })
	if listErr == nil && len(list) > 0 {
		return list, true
	}
	var setWrapper struct {
		Set []json.RawMessage `json:"set"`
	}
	setErr := decodeJSONStrict(raw, func(dec *json.Decoder) error { return dec.Decode(&setWrapper) })
	if setErr == nil && len(setWrapper.Set) > 0 {
		out := make([]string, 0, len(setWrapper.Set))
		for _, elem := range setWrapper.Set {
			s, ok := decodeStringScalar(elem)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

func decodeIntOrSet(raw json.RawMessage) ([]int, bool) {
	if n, ok := decodeIntScalar(raw); ok {
		return []int{n}, true
	}
	var setWrapper struct {
		Set []json.RawMessage `json:"set"`
	}
	err := decodeJSONStrict(raw, func(dec *json.Decoder) error { return dec.Decode(&setWrapper) })
	if err == nil && len(setWrapper.Set) > 0 {
		out := make([]int, 0, len(setWrapper.Set))
		for _, elem := range setWrapper.Set {
			n, ok := decodeIntScalar(elem)
			if !ok {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	}
	return nil, false
}

func matchTargetIPExpr(right json.RawMessage, targetIP string, familyBits int) (bool, bool) {
	if s, ok := decodeStringScalar(right); ok {
		return ipMatchesPrefixOrExact(targetIP, s, familyBits, familyBits)
	}
	var pfx struct {
		Prefix struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
	}
	pfxErr := decodeJSONStrict(right, func(dec *json.Decoder) error { return dec.Decode(&pfx) })
	if pfxErr == nil && pfx.Prefix.Addr != "" {
		return ipMatchesPrefixOrExact(targetIP, pfx.Prefix.Addr, pfx.Prefix.Len, familyBits)
	}
	var setWrapper struct {
		Set []json.RawMessage `json:"set"`
	}
	setErr := decodeJSONStrict(right, func(dec *json.Decoder) error { return dec.Decode(&setWrapper) })
	if setErr == nil && len(setWrapper.Set) > 0 {
		matched := false
		for _, elem := range setWrapper.Set {
			elemMatched, ok := matchTargetIPExpr(elem, targetIP, familyBits)
			if !ok {
				return false, false
			}
			if elemMatched {
				matched = true
			}
		}
		return matched, true
	}
	return false, false
}

func ipMatchesPrefixOrExact(targetIP, addr string, bits, familyBits int) (bool, bool) {
	base, err := netip.ParseAddr(addr)
	if err != nil {
		return false, false
	}
	base = base.Unmap()
	maxBits := 32
	if base.Is6() {
		maxBits = 128
	}
	if maxBits != familyBits {
		return false, false
	}
	if bits < 0 || bits > maxBits {
		return false, false
	}
	candidate, err := netip.ParseAddr(targetIP)
	if err != nil {
		return false, false
	}
	candidate = candidate.Unmap()
	return netip.PrefixFrom(base, bits).Contains(candidate), true
}
