//go:build linux

package netpath

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// EgressPolicyPathWGOnly is the WireGuard-only transport policy.
	EgressPolicyPathWGOnly = "/etc/wdns/egress-wgonly.nft"
	// EgressPolicyPathNone is the deny-all policy of the safe-disabled mode.
	EgressPolicyPathNone = "/etc/wdns/egress-none.nft"

	// wgMarkListing is how nft prints fwmark 1001 in a listing.
	wgMarkListing = "0x000003e9"
)

var (
	nftCounterText = regexp.MustCompile(`counter packets [0-9]+ bytes [0-9]+`)
	nftChainHeader = regexp.MustCompile(`^type filter hook (input|output) priority [^;]+; policy (accept|drop);$`)
	nftPeerV4Rule  = regexp.MustCompile(`^ip daddr ([0-9.]+) udp dport ([0-9]+) oifname "([A-Za-z0-9_.-]{1,15})" meta mark ` + wgMarkListing + ` accept$`)
	nftPeerV6Rule  = regexp.MustCompile(`^ip6 daddr ([0-9a-f:]+) udp dport ([0-9]+) oifname "([A-Za-z0-9_.-]{1,15})" meta mark ` + wgMarkListing + ` accept$`)
	nftNDPRule     = regexp.MustCompile(`^ip6 nexthdr ipv6-icmp ip6 hoplimit 255 icmpv6 type \{ nd-neighbor-solicit, nd-neighbor-advert \} oifname "([A-Za-z0-9_.-]{1,15})" accept$`)

	// Input-chain counterparts: the peer's own unsolicited datagrams on the
	// underlay and, for an IPv6 endpoint, on-link neighbour discovery.
	nftPeerInV4  = regexp.MustCompile(`^iifname "([A-Za-z0-9_.-]{1,15})" ip saddr ([0-9.]+) udp sport ([0-9]+)(?: udp dport ([0-9]+))? accept$`)
	nftPeerInV6  = regexp.MustCompile(`^iifname "([A-Za-z0-9_.-]{1,15})" ip6 saddr ([0-9a-f:]+) udp sport ([0-9]+)(?: udp dport ([0-9]+))? accept$`)
	nftNDPInRule = regexp.MustCompile(`^iifname "([A-Za-z0-9_.-]{1,15})" ip6 nexthdr ipv6-icmp ip6 hoplimit 255 icmpv6 type \{ nd-neighbor-solicit, nd-neighbor-advert \} accept$`)
)

const (
	// wgOnlyInputDropRule is the terminal input rule: silent (no reject, so
	// no ICMP/RST reply), counted, never logged per packet.
	wgOnlyInputDropRule = `counter drop comment "wdns-wgonly-drop-in"`
	wgOnlyInputUDPDNS   = "udp dport 53 accept"
	wgOnlyInputTCPSvc   = "tcp dport { 53, 1080, 1081, 8081 } accept"
)

// wgOnlyInputPrefix is the fixed head of the input chain: loopback, the
// tunnel pair (replies in, NEW through the tunnel dropped), then replies to
// everything the namespace started on any other interface.
var wgOnlyInputPrefix = [...]string{
	`iifname "lo" accept`,
	`iifname "wg0" ct state established,related accept`,
	`iifname "wg0" drop`,
	"ct state established,related accept",
}

type nftParsedChain struct {
	hook   string
	policy string
	rules  []string
}

// parseEgressTable reads a live `nft list table inet wdns_egress` listing
// into its two base chains with counters normalised away. Anything beyond
// one table holding flat chains (sets, maps, nested blocks, other
// tables/families) is rejected: the policies never use them, so their
// presence means the table is not what the controller loaded.
func parseEgressTable(ruleset string) (map[string]*nftParsedChain, error) {
	chains := map[string]*nftParsedChain{}
	var current *nftParsedChain
	inTable := false
	for raw := range strings.Lines(ruleset) {
		line := strings.TrimSpace(nftCounterText.ReplaceAllString(raw, "counter"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !inTable {
			if line != "table inet "+EgressTableName+" {" {
				return nil, fmt.Errorf("%w %s", errWGUnexpectedTableContent, EgressTableName)
			}
			inTable = true
			continue
		}
		if current == nil && line == "}" {
			return chains, nil
		}
		if current == nil {
			name, ok := strings.CutPrefix(line, "chain ")
			name, closed := strings.CutSuffix(name, " {")
			if !ok || !closed || (name != "input" && name != "output") || chains[name] != nil {
				return nil, errors.New("table has an unexpected chain or block")
			}
			current = &nftParsedChain{}
			chains[name] = current
			continue
		}
		if line == "}" {
			current = nil
			continue
		}
		if current.hook == "" {
			match := nftChainHeader.FindStringSubmatch(line)
			if match == nil {
				return nil, errors.New("chain has no recognised base-chain header")
			}
			current.hook, current.policy = match[1], match[2]
			continue
		}
		if strings.HasSuffix(line, "{") {
			return nil, errors.New("nested block inside a chain")
		}
		current.rules = append(current.rules, line)
	}
	return nil, errors.New("listing is not a complete table")
}

func requireChain(chains map[string]*nftParsedChain, name, policy string) (*nftParsedChain, error) {
	chain := chains[name]
	if chain == nil || chain.hook != name {
		return nil, fmt.Errorf("%w: chain %s is missing or not hooked to %s", errWGChainMissing, name, name)
	}
	if chain.policy != policy {
		return nil, fmt.Errorf("%w: chain %s policy is %s, want %s", errWGChainPolicy, name, chain.policy, policy)
	}
	return chain, nil
}

// VerifyWGOnlyPolicyContent accepts only the WireGuard-only transport table
// as nft lists it live. It is an ALLOWLIST in both directions. Output: every
// rule must be one of the rules the policy ships (loopback, wg0, the one
// marked peer rule with its IPv6 neighbour-discovery companion, replies to
// inbound-initiated flows, the terminal drops). Input: policy drop, the
// fixed prefix, exactly the peer-ingress rule that mirrors the output peer
// rule, the published services and the counted terminal drop. Any other
// rule, accept or not, fails: a widened table can never verify.
func VerifyWGOnlyPolicyContent(ruleset string) error {
	chains, err := parseEgressTable(ruleset)
	if err != nil {
		return fmt.Errorf("loaded table is not the WireGuard-only policy: %w", err)
	}
	output, err := requireChain(chains, "output", "drop")
	if err != nil {
		return fmt.Errorf("loaded table is not the WireGuard-only policy: %w", err)
	}
	peer, err := verifyWGOnlyOutput(output.rules)
	if err != nil {
		return fmt.Errorf("loaded table is not the WireGuard-only policy: %w", err)
	}
	if err := verifyWGOnlyInput(chains, peer); err != nil {
		return fmt.Errorf("loaded table is not the WireGuard-only policy: %w", err)
	}
	return nil
}

// wgInputSeen tallies the input rules after the fixed prefix.
type wgInputSeen struct {
	peerIn, ndpIn, dns, services int
}

func verifyWGOnlyInput(chains map[string]*nftParsedChain, peer wgPeerFact) error {
	input, err := requireChain(chains, "input", "drop")
	if err != nil {
		return err
	}
	rules := input.rules
	if len(rules) < len(wgOnlyInputPrefix)+1 || !slices.Equal(rules[:len(wgOnlyInputPrefix)], wgOnlyInputPrefix[:]) {
		return errWGInputNoDropNew
	}
	if rules[len(rules)-1] != wgOnlyInputDropRule {
		return errWGInputNoTerminalDrop
	}
	var seen wgInputSeen
	for _, rule := range rules[len(wgOnlyInputPrefix) : len(rules)-1] {
		switch rule {
		case wgOnlyInputUDPDNS:
			seen.dns++
		case wgOnlyInputTCPSvc:
			seen.services++
		default:
			if err := seen.ingressRule(rule, peer); err != nil {
				return err
			}
		}
	}
	if seen.peerIn != 1 {
		return fmt.Errorf("%w: input chain has %d peer ingress rules, want exactly 1", errWGInputPeerCount, seen.peerIn)
	}
	if seen.dns != 1 || seen.services != 1 {
		return errWGInputServiceCount
	}
	if peer.isV6 && seen.ndpIn != 1 {
		return errWGInputMissingNDP
	}
	if !peer.isV6 && seen.ndpIn != 0 {
		return errWGInputUnexpectedNDP
	}
	return nil
}

// ingressRule classifies one input rule between the fixed prefix and the
// terminal drop and checks it against the output peer rule: same endpoint
// address and port on the same underlay device, nothing wider.
func (s *wgInputSeen) ingressRule(rule string, peer wgPeerFact) error {
	for _, shape := range []struct {
		re *regexp.Regexp
		v6 bool
	}{{nftPeerInV4, false}, {nftPeerInV6, true}} {
		match := shape.re.FindStringSubmatch(rule)
		if match == nil {
			continue
		}
		addr, err := netip.ParseAddr(match[2])
		port, portErr := strconv.Atoi(match[3])
		if err != nil || portErr != nil || shape.v6 != peer.isV6 || addr != peer.addr || port != peer.port || match[1] != peer.dev {
			return fmt.Errorf("%w: %q", errWGInputMirrorMismatch, rule)
		}
		s.peerIn++
		return nil
	}
	if match := nftNDPInRule.FindStringSubmatch(rule); match != nil {
		if match[1] != peer.dev {
			return fmt.Errorf("%w: %q", errWGInputNDPDevice, rule)
		}
		s.ndpIn++
		return nil
	}
	return fmt.Errorf("%w: %q", errWGInputUnexpectedRule, rule)
}

// wgPeerFact is the verified output peer rule every input rule must mirror.
type wgPeerFact struct {
	addr netip.Addr
	port int
	dev  string
	isV6 bool
}

type wgOutputSeen struct {
	loopback, tunnel, reply, dropV6 bool
	statusReject                    bool
	peers, ndp                      int
	ndpDev                          string
	peer                            wgPeerFact
}

// verifyWGOnlyOutput checks the output chain and returns the one peer rule
// it carries, which the input chain must mirror.
func verifyWGOnlyOutput(rules []string) (wgPeerFact, error) {
	var seen wgOutputSeen
	for index, rule := range rules {
		switch rule {
		case `oifname "lo" accept`:
			seen.loopback = true
		case `meta skgid "wdns-proxy" oifname "lo" tcp dport 8081 reject with tcp reset`,
			`meta skgid 10800 oifname "lo" tcp dport 8081 reject with tcp reset`:
			// Must precede the loopback accept to take effect.
			seen.statusReject = !seen.loopback
		case `oifname "wg0" accept`:
			seen.tunnel = true
		case "ct direction reply ct state established accept":
			seen.reply = true
		case `meta nfproto ipv6 counter drop comment "wdns-wgonly-drop-v6"`:
			seen.dropV6 = true
		case `counter drop comment "wdns-wgonly-drop-all"`:
			if index != len(rules)-1 {
				return wgPeerFact{}, errWGOutputTerminalDropLast
			}
		default:
			if err := seen.peerRule(rule); err != nil {
				return wgPeerFact{}, err
			}
		}
	}
	if len(rules) == 0 || rules[len(rules)-1] != `counter drop comment "wdns-wgonly-drop-all"` {
		return wgPeerFact{}, errWGOutputNoTerminalDrop
	}
	if err := seen.complete(); err != nil {
		return wgPeerFact{}, err
	}
	return seen.peer, nil
}

// peerRule classifies the one marked underlay exception and its IPv6
// neighbour-discovery companion; every other rule shape errors.
func (s *wgOutputSeen) peerRule(rule string) error {
	if match := nftPeerV4Rule.FindStringSubmatch(rule); match != nil {
		return s.notePeer(match, false)
	}
	if match := nftPeerV6Rule.FindStringSubmatch(rule); match != nil {
		return s.notePeer(match, true)
	}
	if match := nftNDPRule.FindStringSubmatch(rule); match != nil {
		s.ndp++
		s.ndpDev = match[1]
		return nil
	}
	return fmt.Errorf("%w: %q", errWGOutputUnexpectedRule, rule)
}

func (s *wgOutputSeen) notePeer(match []string, v6 bool) error {
	addr, err := netip.ParseAddr(match[1])
	if err != nil || addr.Is6() != v6 || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
		return errors.New("peer rule is not addressed to a unicast endpoint")
	}
	port, err := strconv.Atoi(match[2])
	if err != nil || port < 1 || port > 65535 {
		return errors.New("peer rule port is out of range")
	}
	if dev := match[3]; dev == "wg0" || dev == "lo" {
		return errors.New("peer rule must name the underlay device")
	}
	s.peers++
	s.peer = wgPeerFact{addr: addr, port: port, dev: match[3], isV6: v6}
	return nil
}

func (s *wgOutputSeen) complete() error {
	if !s.loopback {
		return errWGOutputNoLoopback
	}
	if !s.statusReject {
		return errWGOutputNoStatusReject
	}
	if !s.tunnel {
		return errWGOutputNoWG0
	}
	if !s.reply {
		return errWGOutputNoReply
	}
	if !s.dropV6 {
		return errWGOutputNoV6Drop
	}
	if s.peers != 1 {
		return fmt.Errorf("%w: output chain has %d peer rules, want exactly 1", errWGOutputPeerCount, s.peers)
	}
	if s.peer.isV6 && (s.ndp != 1 || s.ndpDev != s.peer.dev) {
		return errWGOutputMissingNDP
	}
	if !s.peer.isV6 && s.ndp != 0 {
		return errWGOutputUnexpectedNDP
	}
	return nil
}

// VerifyDenyAllPolicyContent accepts only the deny-all table: both base
// chains drop by default, loopback is the only accept, nothing else exists.
func VerifyDenyAllPolicyContent(ruleset string) error {
	chains, err := parseEgressTable(ruleset)
	if err != nil {
		return fmt.Errorf("loaded table is not the deny-all policy: %w", err)
	}
	input, err := requireChain(chains, "input", "drop")
	if err != nil {
		return fmt.Errorf("loaded table is not the deny-all policy: %w", err)
	}
	if len(input.rules) != 1 || input.rules[0] != `iifname "lo" accept` {
		return errors.New("loaded table is not the deny-all policy: input chain has rules beyond loopback")
	}
	output, err := requireChain(chains, "output", "drop")
	if err != nil {
		return fmt.Errorf("loaded table is not the deny-all policy: %w", err)
	}
	if len(output.rules) != 2 || output.rules[0] != `oifname "lo" accept` ||
		output.rules[1] != `counter drop comment "wdns-none-drop-all"` {
		return errors.New("loaded table is not the deny-all policy: output chain has rules beyond loopback and the terminal drop")
	}
	return nil
}

// VerifyWGOnlyPolicy lists the live table and verifies it.
func VerifyWGOnlyPolicy(ctx context.Context, config EgressPolicyConfig) error {
	listing, err := ListEgressPolicyTable(ctx, config)
	if err != nil {
		return err
	}
	return VerifyWGOnlyPolicyContent(listing)
}

// VerifyDenyAllPolicy lists the live table and verifies it.
func VerifyDenyAllPolicy(ctx context.Context, config EgressPolicyConfig) error {
	listing, err := ListEgressPolicyTable(ctx, config)
	if err != nil {
		return err
	}
	return VerifyDenyAllPolicyContent(listing)
}
