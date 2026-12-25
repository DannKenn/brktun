//go:build linux

package netpath

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Rules rendered from configuration into the WARP policies carry one of these
// comments, so a later render can strip and rebuild them. The privileged
// installer (scripts/privileged/wdns-install-egress.sh) accepts only the exact
// line shapes produced here.
const (
	hevUDPRuleMark      = `comment "wdns-hev-udp"`
	underlayPinRuleMark = `comment "wdns-underlay-pin"`

	outputHookAnchor = "type filter hook output priority 0; policy accept;"
	hevInputAnchor   = "tcp dport 1081 accept"
	hevOutputAnchor  = `skuid "warp" tcp sport 1081 ct direction reply ct state established accept`
)

func hasManagedRules(policy string) bool {
	return strings.Contains(policy, hevUDPRuleMark) || strings.Contains(policy, underlayPinRuleMark) ||
		strings.Contains(policy, routePinRuleMark)
}

// policyFileHasManagedRules reports whether an installed policy still carries
// rules from an earlier configuration (config.yaml can change across a
// container restart while /etc/wdns keeps the rendered file). An unreadable
// file is left for the loader to report.
func policyFileHasManagedRules(path string) bool {
	data, err := os.ReadFile(filepath.Clean(path))
	return err == nil && hasManagedRules(string(data))
}

func stripManagedRules(policy string) string {
	if !hasManagedRules(policy) {
		return policy
	}
	var out strings.Builder
	out.Grow(len(policy))
	for line := range strings.Lines(policy) {
		if !hasManagedRules(line) {
			out.WriteString(line)
		}
	}
	return out.String()
}

func validUDPPorts(ports string) bool {
	first, last, isRange := strings.Cut(ports, "-")
	start, err := strconv.ParseUint(first, 10, 16)
	if err != nil || start == 0 {
		return false
	}
	if !isRange {
		return true
	}
	end, err := strconv.ParseUint(last, 10, 16)
	return err == nil && end >= start
}

// renderManagedRules replaces any previously rendered rules with those for
// hevUDPPorts ("port" or "first-last"), underlayGateway (IPv4 literal) and
// routePins (from routePinRules). All empty returns the policy without managed
// rules.
func renderManagedRules(policy, hevUDPPorts, underlayGateway string, routePins []string) (string, error) {
	policy = stripManagedRules(policy)
	after := map[string][]string{}
	if len(routePins) != 0 {
		after[outputHookAnchor] = slices.Clone(routePins)
	}
	if underlayGateway != "" {
		gw, err := netip.ParseAddr(underlayGateway)
		if err != nil || !gw.Is4() {
			return "", fmt.Errorf("underlay gateway %q is not an IPv4 literal", underlayGateway)
		}
		// Only root (warp-svc) traffic it originates off-tunnel: replies to
		// inbound clients are ct direction reply, loopback and the tunnel are
		// excluded by interface. No IPv6 next hop can match an IPv4 pin.
		const offTunnel = `oifname != { "lo", "CloudflareWARP" } ct direction original`
		after[outputHookAnchor] = append(after[outputHookAnchor],
			"\t\tmeta skuid 0 meta nfproto ipv4 "+offTunnel+" rt ip nexthop != "+gw.String()+" drop "+underlayPinRuleMark,
			"\t\tmeta skuid 0 meta nfproto ipv6 "+offTunnel+" drop "+underlayPinRuleMark)
	}
	if hevUDPPorts != "" {
		if !validUDPPorts(hevUDPPorts) {
			return "", fmt.Errorf("invalid Hev UDP port or range %q", hevUDPPorts)
		}
		after[hevInputAnchor] = []string{"\t\tudp dport " + hevUDPPorts + " accept " + hevUDPRuleMark}
		after[hevOutputAnchor] = []string{"\t\t" + `skuid "warp" udp sport ` + hevUDPPorts + " ct direction reply ct state established accept " + hevUDPRuleMark}
	}
	if len(after) == 0 {
		return policy, nil
	}
	want := len(after)
	var out strings.Builder
	for line := range strings.Lines(policy) {
		out.WriteString(line)
		anchor := strings.TrimSpace(line)
		rules, ok := after[anchor]
		if !ok {
			continue
		}
		delete(after, anchor)
		for _, rule := range rules {
			out.WriteString(rule)
			out.WriteByte('\n')
		}
		want--
	}
	if want != 0 {
		return "", errors.New("base egress policy is missing anchors for Hev UDP, underlay gateway or route pin rules")
	}
	return out.String(), nil
}
