//go:build linux

package netpath

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	appconfig "github.com/dannkenn/brktun/internal/config"
)

const (
	routePinRuleMark = `comment "wdns-route-pin"`

	// routePinScope is traffic this host originates off-tunnel: replies to
	// inbound clients, loopback and the WARP tunnel are never pinned.
	routePinScope = ` oifname != { "lo", "CloudflareWARP" } ct direction original`

	// Destinations that stay on local networks are not pinned by the default
	// gateway: they never leave through a public uplink.
	routePinLocalV4 = "{ 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 }"
	routePinLocalV6 = "{ fc00::/7, fe80::/10, ff00::/8 }"
)

type pinnedRoute struct {
	destination netip.Prefix
	gateway     netip.Addr
}

// routePinRules renders drop rules holding egress to the configured next hops
// (routing.default_gateway, routing.extra_routes), so that a changed route
// table cannot carry traffic around them. With a default gateway in only one
// address family, the other family has no intended way out and is dropped.
func routePinRules(defaultGateway string, extraRoutes []appconfig.ExtraRoute) ([]string, error) {
	raw, err := appconfig.ParseDefaultGateway(defaultGateway)
	if err != nil {
		return nil, fmt.Errorf("parse default gateway: %w", err)
	}
	// A later route for the same destination replaces an earlier one.
	routes := make([]pinnedRoute, 0, len(extraRoutes))
	for _, route := range extraRoutes {
		validated, err := appconfig.ValidateExtraRoute(route)
		if err != nil {
			return nil, fmt.Errorf("invalid extra route %q: %w", route.String(), err)
		}
		pinned := pinnedRoute{netip.MustParsePrefix(validated.Destination), netip.MustParseAddr(validated.Gateway)}
		routes = slices.DeleteFunc(routes, func(r pinnedRoute) bool { return r.destination == pinned.destination })
		routes = append(routes, pinned)
	}
	var rules []string
	if raw != "" {
		gateway := netip.MustParseAddr(raw)
		for _, v4 := range []bool{true, false} {
			proto, local := "ip6", routePinLocalV6
			if v4 {
				proto, local = "ip", routePinLocalV4
			}
			match := proto + " daddr != " + local
			for _, route := range routes {
				if route.destination.Addr().Is4() == v4 {
					match += " " + proto + " daddr != " + route.destination.String()
				}
			}
			if gateway.Is4() == v4 {
				match += " rt " + proto + " nexthop != " + gateway.String()
			}
			rules = append(rules, routePinRule(v4, match))
		}
	}
	for _, route := range routes {
		v4 := route.destination.Addr().Is4()
		proto := "ip6"
		if v4 {
			proto = "ip"
		}
		var match strings.Builder
		match.WriteString(proto)
		match.WriteString(" daddr ")
		match.WriteString(route.destination.String())
		// More specific routes inside this one carry their own pin.
		for _, other := range routes {
			if other.destination.Bits() > route.destination.Bits() && route.destination.Contains(other.destination.Addr()) {
				match.WriteByte(' ')
				match.WriteString(proto)
				match.WriteString(" daddr != ")
				match.WriteString(other.destination.String())
			}
		}
		match.WriteString(" rt ")
		match.WriteString(proto)
		match.WriteString(" nexthop != ")
		match.WriteString(route.gateway.String())
		rules = append(rules, routePinRule(v4, match.String()))
	}
	return rules, nil
}

func routePinRule(v4 bool, match string) string {
	family := "ipv6"
	if v4 {
		family = "ipv4"
	}
	return "\t\tmeta nfproto " + family + routePinScope + " " + match + " drop " + routePinRuleMark
}
