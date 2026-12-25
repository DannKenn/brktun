package config

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
)

const (
	DefaultWarpSleep           = 2 * time.Second
	DefaultGostArgs            = "-L :1080"
	KnotWorkerLogFilePath      = "/run/knot-resolver/kresd-debug.log"
	DefaultKnotListenInterface = "eth0"
	KnotListenInterfacesAll    = "all"
)

// ParseKnotListenInterfaces parses KNOT_LISTEN_INTERFACES into a normalized
// interface list. An empty value defaults to DefaultKnotListenInterface
// ("eth0", backward-compatible); "all" or "*" selects all non-loopback,
// non-tunnel external interfaces at runtime; a comma-separated list selects
// the named interfaces in order.
func ParseKnotListenInterfaces(raw string) ([]string, error) {
	return parseListenInterfaces("KNOT_LISTEN_INTERFACES", raw)
}

// ParseDnsproxyListenInterfaces parses DNSPROXY_LISTEN_INTERFACES using the
// same rules as KNOT_LISTEN_INTERFACES.
func ParseDnsproxyListenInterfaces(raw string) ([]string, error) {
	return parseListenInterfaces("DNSPROXY_LISTEN_INTERFACES", raw)
}

func parseListenInterfaces(envKey, raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{DefaultKnotListenInterface}, nil
	}
	if strings.EqualFold(trimmed, KnotListenInterfacesAll) || trimmed == "*" {
		return []string{KnotListenInterfacesAll}, nil
	}
	parts := strings.Split(raw, ",")
	var interfaces []string
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		name, err := validateListenInterfaceName(envKey, part)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			interfaces = append(interfaces, name)
		}
	}
	return interfaces, nil
}

func validateListenInterfaceName(envKey, part string) (string, error) {
	name := strings.TrimSpace(part)
	if name == "" {
		return "", invalidSetting(envKey, "must not contain empty interface names", fmt.Errorf("%s must not contain empty interface names", envKey))
	}
	if strings.EqualFold(name, KnotListenInterfacesAll) || name == "*" {
		return "", invalidSetting(envKey, "cannot combine all with specific interface names", fmt.Errorf("%s cannot combine %q with specific interface names", envKey, name))
	}
	if name == "lo" || net.ParseIP(name) != nil {
		return "", invalidSetting(envKey, "must name external network interfaces", fmt.Errorf("%s must name external network interfaces, got %q", envKey, name))
	}
	if !isValidInterfaceName(name) {
		return "", invalidSetting(envKey, "contains an invalid interface name", fmt.Errorf("%s contains invalid interface name %q", envKey, name))
	}
	return name, nil
}

func isValidInterfaceName(name string) bool {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// ExtraRoute represents one static route ("<CIDR> via <Gateway>") parsed from
// WDNS_EXTRA_ROUTES.
type ExtraRoute struct {
	Destination string
	Gateway     string
}

func (r ExtraRoute) String() string {
	return r.Destination + " via " + r.Gateway
}

// ErrInvalidDefaultGateway indicates WDNS_DEFAULT_GATEWAY is not a valid unicast IP literal.
var ErrInvalidDefaultGateway = errors.New("invalid WDNS_DEFAULT_GATEWAY")

// ParseDefaultGateway validates WDNS_DEFAULT_GATEWAY as an optional unicast IP
// literal. Empty disables default-route replacement.
func ParseDefaultGateway(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	addr, err := parseUnicastGatewayAddr(trimmed)
	if err != nil {
		return "", invalidSetting("WDNS_DEFAULT_GATEWAY", err.Error(), fmt.Errorf("%w %q: %w", ErrInvalidDefaultGateway, raw, err))
	}
	return addr.String(), nil
}

// ParseUnderlayGateway validates WARP_UNDERLAY_GATEWAY as an optional unicast
// IPv4 literal. Empty disables underlay pinning.
func ParseUnderlayGateway(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	addr, err := parseUnicastGatewayAddr(trimmed)
	if err != nil || !addr.Is4() {
		return "", invalidSetting("WARP_UNDERLAY_GATEWAY", "must be a unicast IPv4 literal", fmt.Errorf("invalid WARP_UNDERLAY_GATEWAY %q: must be a unicast IPv4 literal", raw))
	}
	return addr.String(), nil
}

// ParseExtraRoutes parses WDNS_EXTRA_ROUTES ("<CIDR> via <gateway>" entries
// separated by commas or semicolons). Empty disables extra route installation.
func ParseExtraRoutes(raw string) ([]ExtraRoute, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	normalized := strings.NewReplacer(";", ",", "\n", ",").Replace(raw)
	parts := strings.Split(normalized, ",")
	routes := make([]ExtraRoute, 0, len(parts))
	gateways := make(map[string]string, len(parts))
	for _, part := range parts {
		if strings.TrimSpace(part) == "" {
			return nil, invalidSetting("WDNS_EXTRA_ROUTES", "contains an empty route entry", fmt.Errorf("invalid WDNS_EXTRA_ROUTES %q: empty route entry", raw))
		}
		fields := strings.Fields(part)
		if len(fields) != 3 || !strings.EqualFold(fields[1], "via") {
			return nil, invalidSetting("WDNS_EXTRA_ROUTES", `entries must be "<CIDR> via <gateway>"`, fmt.Errorf("invalid WDNS_EXTRA_ROUTES entry %q: use \"<CIDR> via <gateway>\"", strings.TrimSpace(part)))
		}
		route, err := ValidateExtraRoute(ExtraRoute{Destination: fields[0], Gateway: fields[2]})
		if err != nil {
			return nil, fmt.Errorf("invalid WDNS_EXTRA_ROUTES entry %q: %w", strings.TrimSpace(part), err)
		}
		gateway, seen := gateways[route.Destination]
		if !seen {
			gateways[route.Destination] = route.Gateway
			routes = append(routes, route)
		} else if gateway != route.Gateway {
			return nil, invalidSetting("WDNS_EXTRA_ROUTES", "names two gateways for one destination", fmt.Errorf("invalid WDNS_EXTRA_ROUTES: destination %q has gateways %q and %q", route.Destination, gateway, route.Gateway))
		}
	}
	return routes, nil
}

// ValidateExtraRoute validates and canonicalizes a single ExtraRoute.
var limitedBroadcastIPv4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

func ValidateExtraRoute(route ExtraRoute) (ExtraRoute, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(route.Destination))
	if err != nil || !prefix.IsValid() || prefix != prefix.Masked() || prefix.Bits() == 0 {
		return ExtraRoute{}, invalidSetting("WDNS_EXTRA_ROUTES", "destination must be a canonical non-default CIDR prefix", fmt.Errorf("destination %q must be a canonical non-default CIDR prefix", route.Destination))
	}
	dstAddr := prefix.Addr()
	if dstAddr.IsUnspecified() || dstAddr.IsLoopback() || dstAddr.IsMulticast() || dstAddr == limitedBroadcastIPv4 || dstAddr.Is4In6() {
		return ExtraRoute{}, invalidSetting("WDNS_EXTRA_ROUTES", "destination must be a routable unicast CIDR prefix", fmt.Errorf("destination %q must be a routable unicast CIDR prefix", route.Destination))
	}
	gw, err := parseUnicastGatewayAddr(strings.TrimSpace(route.Gateway))
	if err != nil {
		return ExtraRoute{}, invalidSetting("WDNS_EXTRA_ROUTES", err.Error(), err)
	}
	if dstAddr.Is4() != gw.Is4() {
		return ExtraRoute{}, invalidSetting("WDNS_EXTRA_ROUTES", "destination and gateway must share the same IP family", fmt.Errorf("destination %q and gateway %q must share the same IP family", route.Destination, route.Gateway))
	}
	return ExtraRoute{Destination: prefix.String(), Gateway: gw.String()}, nil
}

func parseUnicastGatewayAddr(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return netip.Addr{}, errors.New("gateway must be an IP literal")
	}
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr == limitedBroadcastIPv4 {
		return netip.Addr{}, errors.New("gateway must be a routable unicast IP address")
	}
	// Routes name no interface, which the kernel requires for fe80::/10.
	if addr.Is6() && addr.IsLinkLocalUnicast() {
		return netip.Addr{}, errors.New("gateway must not be an IPv6 link-local address")
	}
	return addr, nil
}

var allowedLocalSupernets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// IsAllowedLocalPrefix reports whether prefix is canonical and contained within
// RFC1918 (10/8, 172.16/12, 192.168/16), RFC6598 (100.64/10), or RFC4193 (fc00::/7).
func IsAllowedLocalPrefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
		return false
	}
	for _, super := range allowedLocalSupernets {
		if prefix.Addr().Is4() == super.Addr().Is4() && prefix.Bits() >= super.Bits() && super.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

// IsAllowedLocalAddr reports whether addr is contained within RFC1918,
// 100.64.0.0/10, or fc00::/7.
func IsAllowedLocalAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	for _, super := range allowedLocalSupernets {
		if addr.Is4() == super.Addr().Is4() && super.Contains(addr) {
			return true
		}
	}
	return false
}

// ParseLocalCIDRs parses WDNS_LOCAL_CIDRS into canonical local prefixes.
func ParseLocalCIDRs(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	cidrs := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, invalidSetting("WDNS_LOCAL_CIDRS", "contains an empty entry", fmt.Errorf("%w: WDNS_LOCAL_CIDRS contains an empty entry in %q", errUnsupportedV1Config, raw))
		}
		prefix, err := netip.ParsePrefix(token)
		if err != nil || !IsAllowedLocalPrefix(prefix) {
			return nil, invalidSetting("WDNS_LOCAL_CIDRS", "entries must be canonical CIDRs within RFC1918, 100.64.0.0/10, or fc00::/7", fmt.Errorf("%w: WDNS_LOCAL_CIDRS entry %q must be a canonical CIDR within RFC1918, 100.64.0.0/10, or fc00::/7", errUnsupportedV1Config, token))
		}
		canonical := prefix.String()
		if _, ok := seen[canonical]; !ok {
			seen[canonical] = struct{}{}
			cidrs = append(cidrs, canonical)
		}
	}
	return cidrs, nil
}

// ParseLocalDNS parses WDNS_LOCAL_DNS into canonical local DNS server IPs.
func ParseLocalDNS(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	servers := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, invalidSetting("WDNS_LOCAL_DNS", "contains an empty entry", fmt.Errorf("%w: WDNS_LOCAL_DNS contains an empty entry in %q", errUnsupportedV1Config, raw))
		}
		addr, err := netip.ParseAddr(token)
		if err != nil || !IsAllowedLocalAddr(addr) {
			return nil, invalidSetting("WDNS_LOCAL_DNS", "entries must be IPs within RFC1918, 100.64.0.0/10, or fc00::/7", fmt.Errorf("%w: WDNS_LOCAL_DNS entry %q must be an IP within RFC1918, 100.64.0.0/10, or fc00::/7", errUnsupportedV1Config, token))
		}
		canonical := addr.String()
		if _, ok := seen[canonical]; !ok {
			seen[canonical] = struct{}{}
			servers = append(servers, canonical)
		}
	}
	return servers, nil
}

// DNSUpstream is one configured upstream DNS server for the built-in stub
// resolver (defaulting to port 53 when omitted).
type DNSUpstream struct {
	Host string
	Port int
}

// String formats the upstream as host:port.
func (u DNSUpstream) String() string {
	return net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
}

// ParseDNSUpstreams parses WDNS_DNS_UPSTREAMS into validated IP/IP:port entries.
func ParseDNSUpstreams(raw string) ([]DNSUpstream, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	upstreams := make([]DNSUpstream, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			return nil, invalidSetting("WDNS_DNS_UPSTREAMS", "contains an empty entry", fmt.Errorf("%w: WDNS_DNS_UPSTREAMS contains an empty entry in %q", errUnsupportedV1Config, raw))
		}
		var upstream DNSUpstream
		if addr, err := netip.ParseAddr(token); err == nil {
			upstream = DNSUpstream{Host: addr.Unmap().String(), Port: 53}
		} else if ap, err := netip.ParseAddrPort(token); err == nil && ap.Port() > 0 {
			upstream = DNSUpstream{Host: ap.Addr().Unmap().String(), Port: int(ap.Port())}
		} else {
			return nil, invalidSetting("WDNS_DNS_UPSTREAMS", "entries must be an IP or IP:port", fmt.Errorf("%w: WDNS_DNS_UPSTREAMS entry %q must be an IP or IP:port", errUnsupportedV1Config, token))
		}
		key := upstream.String()
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			upstreams = append(upstreams, upstream)
		}
	}
	return upstreams, nil
}

// ParseLocalDomains parses WDNS_LOCAL_DOMAINS into normalized lower-case domain names.
func ParseLocalDomains(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	domains := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		domain, err := normalizeLocalDomain(part)
		if err != nil {
			return nil, invalidSetting("WDNS_LOCAL_DOMAINS", "entries must be valid domain names", err)
		}
		if _, ok := seen[domain]; !ok {
			seen[domain] = struct{}{}
			domains = append(domains, domain)
		}
	}
	return domains, nil
}

// ParseLocalProbeName validates WDNS_LOCAL_PROBE_NAME as an optional DNS query name.
func ParseLocalProbeName(raw string) (string, error) {
	return parseOptionalDomainEnv(raw, "WDNS_LOCAL_PROBE_NAME")
}

func parseOptionalDomainEnv(raw, envName string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	name, err := normalizeLocalDomain(raw)
	if err != nil {
		return "", invalidSetting(envName, "must be a valid domain name", fmt.Errorf("%w: invalid %s %q", errUnsupportedV1Config, envName, raw))
	}
	return name, nil
}

// DNSSECCanaryReadiness selects whether a latched-unhealthy DNSSEC validation
// canary also fails readiness. The zero value is DNSSECCanaryReadinessReport.
type DNSSECCanaryReadiness string

const (
	// DNSSECCanaryReadinessReport only surfaces the canary state in the
	// /status detail; readiness is unaffected (default).
	DNSSECCanaryReadinessReport DNSSECCanaryReadiness = "report"
	// DNSSECCanaryReadinessEnforce makes /readyz (and the image HEALTHCHECK)
	// fail while the canary is latched unhealthy.
	DNSSECCanaryReadinessEnforce DNSSECCanaryReadiness = "enforce"
)

const (
	envDNSSECCanaryPositiveName = "WDNS_DNSSEC_CANARY_POSITIVE_NAME"
	envDNSSECCanaryNegativeName = "WDNS_DNSSEC_CANARY_NEGATIVE_NAME"
	envDNSSECCanaryReadiness    = "WDNS_DNSSEC_CANARY_READINESS"
	canaryRootName              = "."
)

// ParseDNSSECCanaryReadiness validates WDNS_DNSSEC_CANARY_READINESS; empty
// selects DNSSECCanaryReadinessReport.
func ParseDNSSECCanaryReadiness(raw string) (DNSSECCanaryReadiness, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(DNSSECCanaryReadinessReport):
		return DNSSECCanaryReadinessReport, nil
	case string(DNSSECCanaryReadinessEnforce):
		return DNSSECCanaryReadinessEnforce, nil
	default:
		return "", invalidSetting(envDNSSECCanaryReadiness, "use report or enforce", fmt.Errorf("%w %q: use %s or %s", errInvalidDNSSECCanaryReadiness, raw, DNSSECCanaryReadinessReport, DNSSECCanaryReadinessEnforce))
	}
}

// parseCanaryName validates one DNSSEC canary query name and returns it as a
// lower-case FQDN with the trailing dot; empty selects the built-in default
// (returned as ""). allowRoot admits "." (the positive leg's default).
func parseCanaryName(raw, envName string, allowRoot bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if trimmed == canaryRootName && allowRoot {
		return canaryRootName, nil
	}
	name, err := parseOptionalDomainEnv(trimmed, envName)
	if err != nil {
		return "", err
	}
	return name + ".", nil
}

// parseDNSSECCanary fills the canary query names and the readiness gate. The
// positive name must be a signed zone apex (its NS RRset is queried), the
// negative one a deliberately broken signed name; both must differ. Enforcing
// readiness needs the canary to run (KRESD_ENABLED) and the readiness server.
func parseDNSSECCanary(env map[string]string, c *Config) error {
	positive, err := parseCanaryName(env[envDNSSECCanaryPositiveName], envDNSSECCanaryPositiveName, true)
	if err != nil {
		return err
	}
	negative, err := parseCanaryName(env[envDNSSECCanaryNegativeName], envDNSSECCanaryNegativeName, false)
	if err != nil {
		return err
	}
	if positive != "" && positive == negative {
		return invalidSetting(envDNSSECCanaryPositiveName, "must differ from "+envDNSSECCanaryNegativeName, fmt.Errorf("%w: %s and %s (%q)", errDNSSECCanaryNamesMustDiffer, envDNSSECCanaryPositiveName, envDNSSECCanaryNegativeName, positive))
	}
	readiness, err := ParseDNSSECCanaryReadiness(env[envDNSSECCanaryReadiness])
	if err != nil {
		return err
	}
	if readiness == DNSSECCanaryReadinessEnforce && (!c.KresdEnabled || !c.ReadinessEnabled) {
		return invalidSetting(envDNSSECCanaryReadiness, "enforce requires KRESD_ENABLED=true and READINESS_ENABLED=true", fmt.Errorf("%w (%s=%s)", errDNSSECCanaryEnforceRequires, envDNSSECCanaryReadiness, DNSSECCanaryReadinessEnforce))
	}
	c.DNSSECCanaryPositiveName = positive
	c.DNSSECCanaryNegativeName = negative
	c.DNSSECCanaryReadiness = readiness
	return nil
}

func parseOptionalBoolEnv(raw, envName string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false", "no", "off":
		return false, nil
	case "1", "true", "yes", "on":
		return true, nil
	default:
		return false, invalidSetting(envName, "use true, false, 1, 0, yes, no, on or off", fmt.Errorf("unsupported V1 configuration: invalid %s %q", envName, raw))
	}
}

func normalizeLocalDomain(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	trimmed = strings.TrimSuffix(trimmed, ".")
	if trimmed == "" || !isValidDomainName(trimmed) {
		return "", fmt.Errorf("%w: WDNS_LOCAL_DOMAINS entry %q is not a valid domain name", errUnsupportedV1Config, strings.TrimSpace(raw))
	}
	return trimmed, nil
}

func isValidDomainName(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return false
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if !isValidDNSLabel(label) {
			return false
		}
	}
	return true
}

func isValidDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' {
			return false
		}
	}
	return true
}

// DeriveReverseZones returns the in-addr.arpa reverse subtrees for /8, /16, and
// /24 IPv4 prefixes in cidrs, along with warnings for non-octet prefix lengths.
func DeriveReverseZones(cidrs []string) (zones, warnings []string) {
	seen := make(map[string]struct{}, len(cidrs))
	for _, raw := range cidrs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !prefix.IsValid() || !prefix.Addr().Is4() {
			if err == nil && prefix.IsValid() && prefix.Addr().Is6() {
				warnings = append(warnings, fmt.Sprintf("skipping reverse zone for IPv6 CIDR %s (only IPv4 /8, /16, /24 supported)", prefix))
			}
			continue
		}
		octets := prefix.Addr().As4()
		var zone string
		switch prefix.Bits() {
		case 8:
			zone = fmt.Sprintf("%d.in-addr.arpa", octets[0])
		case 16:
			zone = fmt.Sprintf("%d.%d.in-addr.arpa", octets[1], octets[0])
		case 24:
			zone = fmt.Sprintf("%d.%d.%d.in-addr.arpa", octets[2], octets[1], octets[0])
		default:
			warnings = append(warnings, fmt.Sprintf("skipping reverse zone for %s (prefix length /%d is not /8, /16, or /24)", prefix, prefix.Bits()))
			continue
		}
		if _, ok := seen[zone]; !ok {
			seen[zone] = struct{}{}
			zones = append(zones, zone)
		}
	}
	return zones, warnings
}

// ValidateKnotWorkerLogFile accepts only the disabled value or the one
// destination whose containing directory is provisioned for the service user.
func ValidateKnotWorkerLogFile(path string) error {
	if path == "" || path == KnotWorkerLogFilePath {
		return nil
	}
	return invalidSetting("KNOT_WORKER_LOG_FILE", "must be empty or "+KnotWorkerLogFilePath, fmt.Errorf("%w: must be empty or %q", ErrInvalidKnotWorkerLogFile, KnotWorkerLogFilePath))
}

const KnotSupervisorLogFilePath = "/run/knot-resolver/supervisord.log"

// ValidateKnotSupervisorLogFile accepts only the disabled value or the one
// supervisor-safe supervisord log destination provisioned by the image
// (W1 death-evidence capture).
func ValidateKnotSupervisorLogFile(path string) error {
	if path == "" || path == KnotSupervisorLogFilePath {
		return nil
	}
	return invalidSetting("KNOT_SUPERVISOR_LOG_FILE", "must be empty or "+KnotSupervisorLogFilePath, fmt.Errorf("%w: must be empty or %q", ErrInvalidKnotSupervisorLogFile, KnotSupervisorLogFilePath))
}

// Resolver trigger knobs (debounced inotify rewrite): every value has a
// default, so an empty environment runs the documented policy. Plain
// integers in the unit named by the key; non-numeric, out-of-range and
// empty-accepted-address values fail closed at parse time.
const (
	DefaultResolvDebounceMs = 750
	DefaultResolvMaxWaitMs  = 3000
	DefaultResolvFlapMax    = 5
	DefaultResolvFlapWindow = 60
	DefaultResolvCooldown   = 30
)

// DefaultResolvAcceptedAddrs lists the writer addresses attributed to
// warp-svc itself (its local DNS proxy): finding exactly these means an
// ownership fight, never a hijack.
var DefaultResolvAcceptedAddrs = []string{"127.0.0.2", "127.0.2.2", "127.0.2.3"}

// ParseResolvKnobs validates one knob group, returning durations, counts
// and the accepted-address set. Empty raw values select defaults.
func ParseResolvKnobs(raw map[string]string) (debounce, maxWait time.Duration, flapMax int, flapWindow, cooldown time.Duration, accepted []string, err error) {
	debounce, err = parseResolvMs(raw["RESOLV_DEBOUNCE_MS"], DefaultResolvDebounceMs, 1, 10000, "RESOLV_DEBOUNCE_MS")
	if err != nil {
		return debounce, maxWait, flapMax, flapWindow, cooldown, nil, err
	}
	maxWait, err = parseResolvMs(raw["RESOLV_MAX_WAIT_MS"], DefaultResolvMaxWaitMs, 0, 60000, "RESOLV_MAX_WAIT_MS")
	if err != nil {
		return debounce, maxWait, flapMax, flapWindow, cooldown, nil, err
	}
	if maxWait < debounce {
		const reason = "RESOLV_MAX_WAIT_MS must cover RESOLV_DEBOUNCE_MS"
		return debounce, maxWait, flapMax, flapWindow, cooldown, nil, invalidSetting("RESOLV_MAX_WAIT_MS", reason, errors.New(reason))
	}
	flapMax, err = parseResolvInt(raw["RESOLV_FLAP_MAX"], DefaultResolvFlapMax, 1, 1000, "RESOLV_FLAP_MAX")
	if err != nil {
		return debounce, maxWait, flapMax, flapWindow, cooldown, nil, err
	}
	windowSec, err := parseResolvInt(raw["RESOLV_FLAP_WINDOW_S"], DefaultResolvFlapWindow, 1, 3600, "RESOLV_FLAP_WINDOW_S")
	if err != nil {
		return debounce, maxWait, flapMax, flapWindow, cooldown, nil, err
	}
	flapWindow = time.Duration(windowSec) * time.Second
	cooldownSec, err := parseResolvInt(raw["RESOLV_FLAP_COOLDOWN_S"], DefaultResolvCooldown, 0, 3600, "RESOLV_FLAP_COOLDOWN_S")
	if err != nil {
		return debounce, maxWait, flapMax, flapWindow, cooldown, nil, err
	}
	cooldown = time.Duration(cooldownSec) * time.Second
	accepted, err = parseResolvAddrs(raw["RESOLV_ACCEPTED_ADDRS"])
	if err != nil {
		return debounce, maxWait, flapMax, flapWindow, cooldown, nil, err
	}
	return debounce, maxWait, flapMax, flapWindow, cooldown, accepted, nil
}

func parseResolvMs(raw string, def, min, max int, key string) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Duration(def) * time.Millisecond, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < min || n > max {
		return 0, invalidSetting(key, fmt.Sprintf("must be an integer in [%d, %d]", min, max), fmt.Errorf("%w: %s must be an integer in [%d, %d]", errInvalidEnvInt, key, min, max))
	}
	return time.Duration(n) * time.Millisecond, nil
}

func parseResolvInt(raw string, def, min, max int, key string) (int, error) {
	if strings.TrimSpace(raw) == "" {
		return def, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < min || n > max {
		return 0, invalidSetting(key, fmt.Sprintf("must be an integer in [%d, %d]", min, max), fmt.Errorf("%w: %s must be an integer in [%d, %d]", errInvalidEnvInt, key, min, max))
	}
	return n, nil
}

func parseResolvAddrs(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return append([]string(nil), DefaultResolvAcceptedAddrs...), nil
	}
	var accepted []string
	for _, part := range strings.Split(raw, ",") {
		addr := strings.TrimSpace(part)
		parsed := net.ParseIP(addr)
		if parsed == nil || parsed.To4() == nil {
			return nil, invalidSetting("RESOLV_ACCEPTED_ADDRS", "must be comma-separated IPv4 literals", fmt.Errorf("RESOLV_ACCEPTED_ADDRS must be comma-separated IPv4 literals, got %q", part))
		}
		accepted = append(accepted, parsed.String())
	}
	return accepted, nil
}

// WARP_SLEEP configuration contract: the recovery ticker interval must be
// usable with time.NewTicker and operationally sane. Values below
// minWarpSleep hot-spin recovery probing; values above maxWarpSleep mute
// supervision; zero, negative, non-finite and unrepresentable values panic
// or misbehave. parseSleep enforces this before any child starts.
const (
	minWarpSleep = 100 * time.Millisecond
	maxWarpSleep = time.Hour
)

// Secret keeps credentials out of normal formatting and logs.
type Secret struct{ value string }

func NewSecret(value string) Secret { return Secret{value: value} }
func (s Secret) Empty() bool        { return s.value == "" }
func (s Secret) Reveal() string     { return s.value }
func (s Secret) String() string {
	if s.value == "" {
		return ""
	}
	return "[REDACTED]"
}
func (s Secret) GoString() string { return s.String() }

// Transport names the single outbound transport the controller runs.
type Transport string

const (
	// TransportWARP is the original Cloudflare WARP lifecycle (default).
	TransportWARP Transport = "warp"
	// TransportWireGuard is a user-supplied wg0.conf as the only egress.
	TransportWireGuard Transport = "wireguard"
	// TransportNone is the safe-disabled mode: no tunnel, no egress.
	TransportNone Transport = "none"
)

const (
	DefaultWarpMode             = "tunnel_only"
	WarpTunnelProtocolMASQUE    = "MASQUE"
	WarpTunnelProtocolWireGuard = "WireGuard"
)

func ParseWarpTunnelProtocol(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	switch strings.ToLower(trimmed) {
	case "masque":
		return WarpTunnelProtocolMASQUE, nil
	case string(TransportWireGuard):
		return WarpTunnelProtocolWireGuard, nil
	default:
		return "", invalidSetting("WARP_TUNNEL_PROTOCOL", "use MASQUE or WireGuard", fmt.Errorf("invalid WARP_TUNNEL_PROTOCOL %q: use MASQUE or WireGuard", raw))
	}
}

func ParseWarpMode(raw string) (mode string, explicit bool, err error) {
	mode = strings.TrimSpace(raw)
	if mode == "" {
		return DefaultWarpMode, false, nil
	}
	switch mode {
	case "tunnel_only", string(TransportWARP):
		return mode, true, nil
	default:
		return "", true, invalidSetting("WARP_MODE", "use tunnel_only or warp", fmt.Errorf("%w %q: use tunnel_only or warp", errInvalidWARPMode, raw))
	}
}

const (
	// DefaultWireguardConfig is the only accepted WIREGUARD_CONFIG path:
	// the privileged helper and sudoers pin this exact location, so any
	// other value could never be loaded and fails at parse time instead.
	DefaultWireguardConfig = "/etc/wireguard/wg0.conf"
	// DefaultWireguardProbeURL is the data-plane probe target used when
	// WIREGUARD_PROBE_URL is unset (same endpoint as the WARP probe).
	DefaultWireguardProbeURL = "https://cloudflare.com/cdn-cgi/trace"

	// WireGuard recovery timing defaults and bounds (WDNS_WG_* env vars).
	// Unset values preserve the existing controller and healthcheck defaults.
	DefaultWGHandshakeTimeout      = 30 * time.Second
	DefaultWGBackoffMax            = 30 * time.Second
	DefaultWGProbeFailureThreshold = 3
	DefaultWGHandshakeMaxAge       = 3 * time.Minute

	DefaultWANProbeInterval          time.Duration = 5_000_000_000
	DefaultWANProbeTimeout           time.Duration = 3_000_000_000
	DefaultWANProbeRoundTimeout      time.Duration = 4_000_000_000
	DefaultWANProbeQuorum                          = 2
	DefaultWANProbeFailureThreshold                = 3
	DefaultWANProbeRecoveryThreshold               = 2

	minWGHandshakeTimeout      = 5 * time.Second
	maxWGHandshakeTimeout      = 120 * time.Second
	minWGBackoffMax            = 5 * time.Second
	maxWGBackoffMax            = 300 * time.Second
	minWGProbeFailureThreshold = 1
	maxWGProbeFailureThreshold = 10
	minWGHandshakeMaxAge       = 30 * time.Second
	maxWGHandshakeMaxAge       = 10 * time.Minute

	minWANProbeThreshold = 1
	maxWANProbeThreshold = 20
)

// DefaultWANProbeTargets returns independent-AS IPv4 and IPv6 IP:port literals
// for underlay reachability probing. Hostnames are rejected to preserve DNS independence.
func DefaultWANProbeTargets() []string {
	return []string{
		"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443",
		"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443", "[2620:fe::fe]:443",
	}
}

// WANProbeConfig configures multi-AS underlay probe quorum and hysteresis.
type WANProbeConfig struct {
	Interval          time.Duration
	Timeout           time.Duration
	RoundTimeout      time.Duration
	SuccessQuorum     int
	FailureThreshold  int
	RecoveryThreshold int
	Targets           []string
}

// Config contains only parsed control-plane settings. It has no runtime actions.
type Config struct {
	WarpUnderlayGateway    string
	WarpMode               string
	WarpModeExplicit       bool
	WarpTunnelProtocol     string
	WarpSleep              time.Duration
	WarpAggressiveRecovery bool
	LicenseKey             Secret
	GostEnabled            bool
	GostArgs               string
	GostProxyURL           string
	GostAccessLogLevel     string
	GostNoiseLogDisable    bool
	Hev                    HevConfig
	// HFPZAuth, when enabled, guards /hfpz with HTTP Basic.
	HFPZAuth                 BasicCredentials
	ReadinessEnabled         bool
	RegisterWhenMDMExists    bool
	CacheFlush               bool
	CacheFlushAlways         bool
	CacheFlushAlwaysTime     time.Duration
	BetaFixHostConnectivity  bool
	WarpEnableNAT            bool
	DebugEnableQLog          bool
	WarpStatsLogDisable      bool
	WarpL4StatsBlock         bool
	WarpIPv6Disable          bool
	WarpIPv4Disable          bool
	KnotWorkerLogFile        string
	KnotSupervisorLogFile    string
	KnotListenInterfaces     []string
	DefaultGateway           string
	ExtraRoutes              []ExtraRoute
	LocalCIDRs               []string
	LocalDNS                 []string
	LocalDomains             []string
	LocalProbeName           string
	LocalProbeURL            string
	DisableMLDSAProof        bool
	MLDSAProofName           string
	DNSSECCanaryPositiveName string
	DNSSECCanaryNegativeName string
	DNSSECCanaryReadiness    DNSSECCanaryReadiness
	ResolvDebounce           time.Duration
	ResolvMaxWait            time.Duration
	ResolvFlapMax            int
	ResolvFlapWindow         time.Duration
	ResolvFlapCooldown       time.Duration
	ResolvAcceptedAddrs      []string
	LogLevel                 string
	LogSource                bool
	LogIncludeDisabled       bool
	LogStartupSummary        bool
	LogStateChangesOnly      bool
	LogComponents            map[string]string
	KresdEnabled             bool
	DnsproxyEnabled          bool
	DnsproxyListenInterfaces []string
	DNSUpstreams             []DNSUpstream
	// WarpEnabled/WireguardEnabled select the transport (see Transport).
	WarpEnabled      bool
	WireguardEnabled bool
	// WireguardConfig is the pinned wg0.conf path (never its contents).
	WireguardConfig string
	// WireguardTunnel holds optional inline WireGuard settings from config.yaml/env.
	WireguardTunnel WireguardTunnelConfig
	// WireguardProbeURL is the validated http(s) data-plane probe target.
	WireguardProbeURL string
	// WireGuard transport recovery timing knobs (WDNS_WG_*).
	WGHandshakeTimeout      time.Duration
	WGBackoffMax            time.Duration
	WGProbeFailureThreshold int
	WGHandshakeMaxAge       time.Duration
	WANProbe                WANProbeConfig
}

// Transport resolves the mode table: (warp,wg) = (true,false) warp,
// (false,true) wireguard, (false,false) none, (true,true) is rejected.
func (c Config) Transport() (Transport, error) {
	switch {
	case c.WarpEnabled && c.WireguardEnabled:
		return "", errBothTransportsEnabled
	case c.WarpEnabled:
		return TransportWARP, nil
	case c.WireguardEnabled:
		return TransportWireGuard, nil
	}
	return TransportNone, nil
}

// parseEnvBool accepts true/false/1/0 (case-insensitive, trimmed); empty
// selects def. Anything else names the variable.
func parseEnvBool(name, raw string, def bool) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return def, nil
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	}
	return false, invalidSetting(name, "use true, false, 1 or 0", fmt.Errorf("%w %s %q: use true, false, 1 or 0", errInvalidEnvBool, name, raw))
}

func parseWireguardConfig(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultWireguardConfig, nil
	}
	if filepath.Clean(trimmed) != DefaultWireguardConfig {
		return "", invalidSetting("WIREGUARD_CONFIG", "path must be "+DefaultWireguardConfig, fmt.Errorf("%w %q: path must be %s", errInvalidWireGuardConfig, raw, DefaultWireguardConfig))
	}
	return DefaultWireguardConfig, nil
}

// parseWireguardProbeURL accepts an absolute http(s) URL with a host and no
// embedded credentials (the value is never logged, but userinfo has no
// business in a probe target).
func parseWireguardProbeURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultWireguardProbeURL, nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		return "", invalidSetting("WIREGUARD_PROBE_URL", errInvalidProbeURL.Error(), fmt.Errorf("invalid WIREGUARD_PROBE_URL: %w", errInvalidProbeURL))
	}
	return trimmed, nil
}

func parseWireguardOptions(env map[string]string, c *Config, wgEnabled bool) error {
	confPath, err := parseWireguardConfig(env["WIREGUARD_CONFIG"])
	if err != nil {
		if wgEnabled {
			return err
		}
		confPath = DefaultWireguardConfig
	}
	probeURL, err := parseWireguardProbeURL(env["WIREGUARD_PROBE_URL"])
	if err != nil {
		if wgEnabled {
			return err
		}
		probeURL = DefaultWireguardProbeURL
	}
	c.WireguardConfig, c.WireguardProbeURL = confPath, probeURL
	if err := parseWGRecoveryKnobs(env, c); err != nil {
		if wgEnabled {
			return err
		}
		applyDefaultWGRecoveryKnobs(c)
	}
	tunnel, err := parseWireguardTunnelConfig(env, wgEnabled)
	if err != nil {
		return err
	}
	c.WireguardTunnel = tunnel
	return nil
}

func applyDefaultWGRecoveryKnobs(c *Config) {
	c.WGHandshakeTimeout = DefaultWGHandshakeTimeout
	c.WGBackoffMax = DefaultWGBackoffMax
	c.WGProbeFailureThreshold = DefaultWGProbeFailureThreshold
	c.WGHandshakeMaxAge = DefaultWGHandshakeMaxAge
}

// parseTransport parses the transport selection knobs and resolves the
// mode so an invalid combination fails before any side effect.
func parseTransport(env map[string]string, c *Config) error {
	warpEnabled, err := parseEnvBool("WARP_ENABLED", env["WARP_ENABLED"], true)
	if err != nil {
		return err
	}
	wgEnabled, err := parseEnvBool("WIREGUARD_ENABLED", env["WIREGUARD_ENABLED"], false)
	if err != nil {
		return err
	}
	c.WarpEnabled, c.WireguardEnabled = warpEnabled, wgEnabled
	if err := parseWireguardOptions(env, c, wgEnabled); err != nil {
		return err
	}
	_, err = c.Transport()
	return err
}

func parseWGRecoveryKnobs(env map[string]string, c *Config) error {
	handshakeTimeout, err := parseWGDuration("WDNS_WG_HANDSHAKE_TIMEOUT", env["WDNS_WG_HANDSHAKE_TIMEOUT"], DefaultWGHandshakeTimeout, minWGHandshakeTimeout, maxWGHandshakeTimeout)
	if err != nil {
		return err
	}
	backoffMax, err := parseWGDuration("WDNS_WG_BACKOFF_MAX", env["WDNS_WG_BACKOFF_MAX"], DefaultWGBackoffMax, minWGBackoffMax, maxWGBackoffMax)
	if err != nil {
		return err
	}
	probeThreshold, err := parseResolvInt(env["WDNS_WG_PROBE_FAILURE_THRESHOLD"], DefaultWGProbeFailureThreshold, minWGProbeFailureThreshold, maxWGProbeFailureThreshold, "WDNS_WG_PROBE_FAILURE_THRESHOLD")
	if err != nil {
		return err
	}
	handshakeMaxAge, err := parseWGDuration("WDNS_WG_HANDSHAKE_MAX_AGE", env["WDNS_WG_HANDSHAKE_MAX_AGE"], DefaultWGHandshakeMaxAge, minWGHandshakeMaxAge, maxWGHandshakeMaxAge)
	if err != nil {
		return err
	}
	c.WGHandshakeTimeout = handshakeTimeout
	c.WGBackoffMax = backoffMax
	c.WGProbeFailureThreshold = probeThreshold
	c.WGHandshakeMaxAge = handshakeMaxAge
	return nil
}

// parseWGDuration parses a positive duration for WDNS_WG_* knobs. Accepts
// Go duration strings (e.g. "30s", "3m", "1m30s") as well as plain integer
// seconds (e.g. "180", matching healthcheck/wireguard-status.sh).
func parseWGDuration(key, raw string, def, minVal, maxVal time.Duration) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def, nil
	}
	var parsed time.Duration
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs < 0 || int64(secs) > int64(maxVal/time.Second) {
			return 0, invalidSetting(key, fmt.Sprintf("must be within [%s, %s]", minVal, maxVal), fmt.Errorf("%w %s %q: must be within [%s, %s]", errInvalidEnvDuration, key, raw, minVal, maxVal))
		}
		parsed = time.Duration(secs) * time.Second
	} else {
		var durErr error
		parsed, durErr = time.ParseDuration(trimmed)
		if durErr != nil {
			return 0, invalidSetting(key, fmt.Sprintf("use seconds or a Go duration within [%s, %s]", minVal, maxVal), fmt.Errorf("%w %s %q: use seconds or a Go duration within [%s, %s]", errInvalidEnvDuration, key, raw, minVal, maxVal))
		}
	}
	if parsed < minVal || parsed > maxVal {
		return 0, invalidSetting(key, fmt.Sprintf("must be within [%s, %s]", minVal, maxVal), fmt.Errorf("%w %s %q: must be within [%s, %s]", errInvalidEnvDuration, key, raw, minVal, maxVal))
	}
	return parsed, nil
}

func ParseEnvironment(env map[string]string) (Config, error) {
	defaultGateway, err := ParseDefaultGateway(env["WDNS_DEFAULT_GATEWAY"])
	if err != nil {
		return Config{}, err
	}
	extraRoutes, err := ParseExtraRoutes(env["WDNS_EXTRA_ROUTES"])
	if err != nil {
		return Config{}, err
	}
	underlayGateway, err := ParseUnderlayGateway(env["WARP_UNDERLAY_GATEWAY"])
	if err != nil {
		return Config{}, err
	}
	localCIDRs, localDNS, localDomains, localProbeName, err := parseLocalNetworkKnobs(env)
	if err != nil {
		return Config{}, err
	}
	if env["WARP_ENABLE_NAT"] != "" {
		return Config{}, invalidSetting("WARP_ENABLE_NAT", "is not supported", fmt.Errorf("%w: WARP_ENABLE_NAT is not supported", errUnsupportedV1Config))
	}
	if env["BETA_FIX_HOST_CONNECTIVITY"] != "" {
		return Config{}, invalidSetting("BETA_FIX_HOST_CONNECTIVITY", "is not supported", fmt.Errorf("%w: BETA_FIX_HOST_CONNECTIVITY is not supported", errUnsupportedV1Config))
	}
	logCfg, err := parseLoggingEnv(env)
	if err != nil {
		return Config{}, err
	}
	level := logCfg.level
	logSource := logCfg.source
	logIncludeDisabled := logCfg.includeDisabled
	logStartupSummary := logCfg.startupSummary
	logStateChangesOnly := logCfg.stateChangesOnly
	logComponents := logCfg.components
	sleep, err := parseSleep(env["WARP_SLEEP"])
	if err != nil {
		return Config{}, err
	}
	warpMode, warpModeExplicit, err := ParseWarpMode(env["WARP_MODE"])
	if err != nil {
		return Config{}, err
	}
	debounce, maxWait, flapMax, flapWindow, cooldown, accepted, err := ParseResolvKnobs(env)
	if err != nil {
		return Config{}, err
	}
	disableMLDSAProof, err := parseOptionalBoolEnv(env["WDNS_DNSSEC_MLDSA_DISABLE"], "WDNS_DNSSEC_MLDSA_DISABLE")
	if err != nil {
		return Config{}, err
	}
	mldsaProofName, err := parseOptionalDomainEnv(env["WDNS_DNSSEC_MLDSA_PROBE_NAME"], "WDNS_DNSSEC_MLDSA_PROBE_NAME")
	if err != nil {
		if !disableMLDSAProof {
			return Config{}, err
		}
		mldsaProofName = ""
	}
	cfg := Config{
		WarpMode:                warpMode,
		WarpModeExplicit:        warpModeExplicit,
		WarpSleep:               sleep,
		LicenseKey:              NewSecret(env["WARP_LICENSE_KEY"]),
		BetaFixHostConnectivity: false,
		WarpEnableNAT:           false,
		DefaultGateway:          defaultGateway,
		ExtraRoutes:             extraRoutes,
		WarpUnderlayGateway:     underlayGateway,
		LocalCIDRs:              localCIDRs,
		LocalDNS:                localDNS,
		LocalDomains:            localDomains,
		LocalProbeName:          localProbeName,
		DisableMLDSAProof:       disableMLDSAProof,
		MLDSAProofName:          mldsaProofName,
		ResolvDebounce:          debounce,
		ResolvMaxWait:           maxWait,
		ResolvFlapMax:           flapMax,
		ResolvFlapWindow:        flapWindow,
		ResolvFlapCooldown:      cooldown,
		ResolvAcceptedAddrs:     accepted,
		LogLevel:                level,
		LogSource:               logSource,
		LogIncludeDisabled:      logIncludeDisabled,
		LogStartupSummary:       logStartupSummary,
		LogStateChangesOnly:     logStateChangesOnly,
		LogComponents:           logComponents,
	}
	if err := parseRuntimeExtras(env, &cfg); err != nil {
		return Config{}, err
	}
	cfg.Hev, err = parseHevConfig(env)
	if err != nil {
		return Config{}, err
	}
	cfg.HFPZAuth, err = ParseHFPZCredentials(env)
	if err != nil {
		return Config{}, err
	}
	if err := parseDNSSECCanary(env, &cfg); err != nil {
		return Config{}, err
	}
	if err := parseTransport(env, &cfg); err != nil {
		return Config{}, err
	}
	if err := validateWarpTransport(env, &cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func validateWarpTransport(env map[string]string, cfg *Config) error {
	transport, err := cfg.Transport()
	if err != nil {
		return err
	}
	if cfg.Hev.Enabled && transport == TransportNone {
		const reason = "HEV_ENABLED requires an active WARP or WireGuard transport"
		return invalidSetting(hevEnabledEnv, reason, errors.New(reason))
	}
	if cfg.WarpModeExplicit && transport != TransportWARP {
		return invalidSetting("WARP_MODE", errWARPModeRequiresWARP.Error(), errWARPModeRequiresWARP)
	}
	if transport != TransportWARP {
		// WARP-specific settings are not even parsed when WARP is disabled, so
		// switching to WireGuard-only or safe-disabled neither fails on stale
		// warp.* keys nor leaks WARP behavior (like L4 sinkhole blocking).
		return nil
	}
	for _, flag := range [...]struct {
		key string
		dst *bool
	}{
		{"REGISTER_WHEN_MDM_EXISTS", &cfg.RegisterWhenMDMExists},
		{"CACHE_FLUSH", &cfg.CacheFlush},
		{"CACHE_FLUSH_ALWAYS", &cfg.CacheFlushAlways},
		{"DEBUG_ENABLE_QLOG", &cfg.DebugEnableQLog},
		{"WARP_STATS_LOG_DISABLE", &cfg.WarpStatsLogDisable},
		{"WARP_L4_STATS_BLOCK", &cfg.WarpL4StatsBlock},
		{"WARP_IPV6_DISABLE", &cfg.WarpIPv6Disable},
		{"WARP_IPV4_DISABLE", &cfg.WarpIPv4Disable},
	} {
		if *flag.dst, err = parseEnvBool(flag.key, env[flag.key], false); err != nil {
			return err
		}
	}
	if cfg.CacheFlushAlwaysTime, err = parseCacheFlushAlwaysTime(env["CACHE_FLUSH_ALWAYS_TIME"]); err != nil {
		return err
	}
	if cfg.WarpIPv4Disable && cfg.WarpIPv6Disable {
		return errWarpIPFamilyConflict
	}
	warpTunnelProtocol, err := ParseWarpTunnelProtocol(env["WARP_TUNNEL_PROTOCOL"])
	if err != nil {
		return err
	}
	cfg.WarpTunnelProtocol = warpTunnelProtocol
	aggressiveRecovery, err := parseEnvBool("WARP_AGGRESSIVE_RECOVERY", env["WARP_AGGRESSIVE_RECOVERY"], false)
	if err != nil {
		return err
	}
	cfg.WarpAggressiveRecovery = aggressiveRecovery
	return nil
}

func isExplicitlyDisabled(raw string, enabled bool) bool {
	return !enabled && strings.TrimSpace(raw) != ""
}

func parseResolverOptions(env map[string]string, c *Config) error {
	kresdEnabled, err := parseEnvBool("KRESD_ENABLED", env["KRESD_ENABLED"], false)
	if err != nil {
		return err
	}
	dnsproxyEnabled, err := parseEnvBool("DNSPROXY_ENABLED", env["DNSPROXY_ENABLED"], false)
	if err != nil {
		return err
	}
	if kresdEnabled && dnsproxyEnabled {
		return errBothResolversEnabled
	}
	if isExplicitlyDisabled(env["KRESD_ENABLED"], kresdEnabled) {
		c.KnotListenInterfaces = []string{DefaultKnotListenInterface}
	} else {
		if err := ValidateKnotWorkerLogFile(env["KNOT_WORKER_LOG_FILE"]); err != nil {
			return err
		}
		if err := ValidateKnotSupervisorLogFile(env["KNOT_SUPERVISOR_LOG_FILE"]); err != nil {
			return err
		}
		knotListenInterfaces, err := ParseKnotListenInterfaces(env["KNOT_LISTEN_INTERFACES"])
		if err != nil {
			return err
		}
		c.KnotWorkerLogFile = env["KNOT_WORKER_LOG_FILE"]
		c.KnotSupervisorLogFile = env["KNOT_SUPERVISOR_LOG_FILE"]
		c.KnotListenInterfaces = knotListenInterfaces
	}
	if isExplicitlyDisabled(env["DNSPROXY_ENABLED"], dnsproxyEnabled) {
		c.DnsproxyListenInterfaces = []string{DefaultKnotListenInterface}
	} else {
		dnsproxyListenInterfaces, err := ParseDnsproxyListenInterfaces(env["DNSPROXY_LISTEN_INTERFACES"])
		if err != nil {
			return err
		}
		c.DnsproxyListenInterfaces = dnsproxyListenInterfaces
	}
	c.KresdEnabled = kresdEnabled
	c.DnsproxyEnabled = dnsproxyEnabled
	return nil
}

func parseGostOptions(env map[string]string, c *Config) error {
	gostEnabled, err := parseEnvBool("GOST_ENABLED", env["GOST_ENABLED"], true)
	if err != nil {
		return err
	}
	c.GostEnabled = gostEnabled
	if !gostEnabled {
		c.GostArgs = DefaultGostArgs
		c.GostProxyURL = DefaultGostProxyURL
		c.GostAccessLogLevel = ""
		c.GostNoiseLogDisable = false
		return nil
	}
	gostArgs := env["GOST_ARGS"]
	if strings.TrimSpace(gostArgs) == "" {
		gostArgs = DefaultGostArgs
	}
	gostProxyURL := strings.TrimSpace(env["GOST_PROXY_URL"])
	if gostProxyURL == "" {
		gostProxyURL = DefaultGostProxyURL
	}
	gostAccessLogLevel, err := parseGostAccessLogLevel(env["GOST_ACCESS_LOG_LEVEL"])
	if err != nil {
		return err
	}
	gostNoiseLogDisable, err := parseOptionalBoolEnv(env["GOST_NOISE_LOG_DISABLE"], "GOST_NOISE_LOG_DISABLE")
	if err != nil {
		return err
	}
	c.GostArgs = gostArgs
	c.GostProxyURL = gostProxyURL
	c.GostAccessLogLevel = gostAccessLogLevel
	c.GostNoiseLogDisable = gostNoiseLogDisable
	return nil
}

func parseRuntimeExtras(env map[string]string, c *Config) error {
	if err := parseResolverOptions(env, c); err != nil {
		return err
	}
	dnsUpstreams, err := ParseDNSUpstreams(env["WDNS_DNS_UPSTREAMS"])
	if err != nil {
		return err
	}
	c.DNSUpstreams = dnsUpstreams
	readinessEnabled, err := parseEnvBool("READINESS_ENABLED", env["READINESS_ENABLED"], false)
	if err != nil {
		return err
	}
	if err := parseGostOptions(env, c); err != nil {
		return err
	}
	localProbeURL, err := parseOptionalHTTPURL("WDNS_LOCAL_PROBE_URL", env["WDNS_LOCAL_PROBE_URL"])
	if err != nil {
		return err
	}
	if err := parseOptionalExtraFields(env, c); err != nil {
		return err
	}
	c.ReadinessEnabled = readinessEnabled
	c.LocalProbeURL = localProbeURL
	return nil
}

type parsedLoggingEnv struct {
	level            string
	source           bool
	includeDisabled  bool
	startupSummary   bool
	stateChangesOnly bool
	components       map[string]string
}

func parseLoggingEnv(env map[string]string) (parsedLoggingEnv, error) {
	if _, err := logging.ParseLevel(env["LOG_LEVEL"]); err != nil {
		return parsedLoggingEnv{}, invalidSetting("LOG_LEVEL", "use debug, info, warn or error", fmt.Errorf("parse LOG_LEVEL: %w", err))
	}
	source, err := logging.ParseSource(env["LOG_SOURCE"])
	if err != nil {
		return parsedLoggingEnv{}, invalidSetting("LOG_SOURCE", "use true, false, 1 or 0", fmt.Errorf("parse LOG_SOURCE: %w", err))
	}
	includeDisabled, err := parseOptionalBoolEnv(env["LOG_INCLUDE_DISABLED"], "LOG_INCLUDE_DISABLED")
	if err != nil {
		return parsedLoggingEnv{}, err
	}
	rawStartupSummary := env["LOG_STARTUP_SUMMARY"]
	if strings.TrimSpace(rawStartupSummary) == "" {
		rawStartupSummary = yamlBoolTrue
	}
	startupSummary, err := parseOptionalBoolEnv(rawStartupSummary, "LOG_STARTUP_SUMMARY")
	if err != nil {
		return parsedLoggingEnv{}, err
	}
	rawStateChangesOnly := env["LOG_STATE_CHANGES_ONLY"]
	if strings.TrimSpace(rawStateChangesOnly) == "" {
		rawStateChangesOnly = yamlBoolTrue
	}
	stateChangesOnly, err := parseOptionalBoolEnv(rawStateChangesOnly, "LOG_STATE_CHANGES_ONLY")
	if err != nil {
		return parsedLoggingEnv{}, err
	}
	components, err := parseLogComponents(env)
	if err != nil {
		return parsedLoggingEnv{}, err
	}
	level := strings.ToLower(strings.TrimSpace(env["LOG_LEVEL"]))
	if level == "" {
		level = logging.DefaultLevel
	}
	if level == "warning" {
		level = "warn"
	}
	return parsedLoggingEnv{
		level:            level,
		source:           source,
		includeDisabled:  includeDisabled,
		startupSummary:   startupSummary,
		stateChangesOnly: stateChangesOnly,
		components:       components,
	}, nil
}

func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	cloned := make(map[string]string, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}

func parseLogComponents(env map[string]string) (map[string]string, error) {
	const prefix = "LOG_COMPONENT_"
	levels := make(map[string]string)
	for key, raw := range env {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		name := strings.ToLower(strings.TrimPrefix(key, prefix))
		if !logging.ValidComponent(logging.Component(name)) {
			return nil, invalidSetting(key, "unknown logging component", fmt.Errorf("invalid %s component name", key))
		}
		level, err := logging.ParseLevel(raw)
		if err != nil {
			return nil, invalidSetting(key, "use debug, info, warn or error", fmt.Errorf("invalid %s: %w", key, err))
		}
		levels[name] = strings.ToLower(logging.FormatLevel(level))
	}
	return levels, nil
}

func parseGostAccessLogLevel(raw string) (string, error) {
	level := strings.ToLower(strings.TrimSpace(raw))
	switch level {
	case "", "debug", "info", "warn", "off":
		return level, nil
	default:
		return "", invalidSetting("GOST_ACCESS_LOG_LEVEL", "use debug, info, warn, off, or empty", fmt.Errorf("%w %q: use debug, info, warn, off, or empty", errInvalidGostAccessLogLevel, raw))
	}
}

func parseOptionalHTTPURL(key, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		return "", invalidSetting(key, errInvalidProbeURL.Error(), fmt.Errorf("invalid %s: %w", key, errInvalidProbeURL))
	}
	return trimmed, nil
}

func parseOptionalExtraFields(env map[string]string, c *Config) error {
	wanProbe, err := parseWANProbeConfig(env)
	if err != nil {
		return err
	}
	c.WANProbe = wanProbe
	return nil
}

func parseWANProbeConfig(env map[string]string) (WANProbeConfig, error) {
	const (
		minWANProbeDuration = 100 * time.Millisecond
		maxWANProbeTimeout  = 30 * time.Second
		maxWANProbeRound    = 60 * time.Second
	)
	interval, err := parseWGDuration("WAN_PROBE_INTERVAL", env["WAN_PROBE_INTERVAL"], DefaultWANProbeInterval, minWANProbeDuration, maxWANProbeRound)
	if err != nil {
		return WANProbeConfig{}, err
	}
	timeout, err := parseWGDuration("WAN_PROBE_TIMEOUT", env["WAN_PROBE_TIMEOUT"], DefaultWANProbeTimeout, minWANProbeDuration, maxWANProbeTimeout)
	if err != nil {
		return WANProbeConfig{}, err
	}
	defaultRound := max(DefaultWANProbeRoundTimeout, timeout)
	roundTimeout, err := parseWGDuration("WAN_PROBE_ROUND_TIMEOUT", env["WAN_PROBE_ROUND_TIMEOUT"], defaultRound, minWANProbeDuration, maxWANProbeRound)
	if err != nil {
		return WANProbeConfig{}, err
	}
	if roundTimeout < timeout {
		return WANProbeConfig{}, invalidSetting("WAN_PROBE_ROUND_TIMEOUT", errInvalidWANProbeRoundTimeout.Error(), errInvalidWANProbeRoundTimeout)
	}
	targets, err := parseWANProbeTargets(env["WAN_PROBE_TARGETS"])
	if err != nil {
		return WANProbeConfig{}, err
	}
	defaultQuorum := min(DefaultWANProbeQuorum, len(targets))
	quorum, err := parseResolvInt(env["WAN_PROBE_QUORUM"], defaultQuorum, minWANProbeThreshold, maxWANProbeThreshold, "WAN_PROBE_QUORUM")
	if err != nil {
		return WANProbeConfig{}, err
	}
	if quorum > len(targets) {
		return WANProbeConfig{}, invalidSetting("WAN_PROBE_QUORUM", errInvalidWANProbeQuorum.Error(), fmt.Errorf("%w (%d > %d)", errInvalidWANProbeQuorum, quorum, len(targets)))
	}
	failThresh, err := parseResolvInt(env["WAN_PROBE_FAILURE_THRESHOLD"], DefaultWANProbeFailureThreshold, minWANProbeThreshold, maxWANProbeThreshold, "WAN_PROBE_FAILURE_THRESHOLD")
	if err != nil {
		return WANProbeConfig{}, err
	}
	recThresh, err := parseResolvInt(env["WAN_PROBE_RECOVERY_THRESHOLD"], DefaultWANProbeRecoveryThreshold, minWANProbeThreshold, maxWANProbeThreshold, "WAN_PROBE_RECOVERY_THRESHOLD")
	if err != nil {
		return WANProbeConfig{}, err
	}
	return WANProbeConfig{
		Interval:          interval,
		Timeout:           timeout,
		RoundTimeout:      roundTimeout,
		SuccessQuorum:     quorum,
		FailureThreshold:  failThresh,
		RecoveryThreshold: recThresh,
		Targets:           targets,
	}, nil
}

func parseWANProbeTargets(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultWANProbeTargets(), nil
	}
	parts := strings.Split(trimmed, ",")
	targets := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		canonical, err := parseSingleWANProbeTarget(part)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[canonical]; dup {
			return nil, invalidSetting("WAN_PROBE_TARGETS", errWANProbeDuplicateTarget.Error(), fmt.Errorf("%w: %w: %q", errInvalidWANProbeTarget, errWANProbeDuplicateTarget, canonical))
		}
		seen[canonical] = struct{}{}
		targets = append(targets, canonical)
	}
	return targets, nil
}

func parseSingleWANProbeTarget(raw string) (string, error) {
	item := strings.TrimSpace(raw)
	ap, err := netip.ParseAddrPort(item)
	if err != nil {
		return "", invalidSetting("WAN_PROBE_TARGETS", errInvalidWANProbeTarget.Error(), fmt.Errorf("%w: %q", errInvalidWANProbeTarget, item))
	}
	addr := ap.Addr()
	if isNonPublicWANProbeIP(addr) {
		return "", invalidSetting("WAN_PROBE_TARGETS", errWANProbeNonPublicTarget.Error(), fmt.Errorf("%w: %w: %q", errInvalidWANProbeTarget, errWANProbeNonPublicTarget, item))
	}
	if ap.Port() != 443 {
		return "", invalidSetting("WAN_PROBE_TARGETS", errWANProbeDisallowedPort.Error(), fmt.Errorf("%w: %w: %q", errInvalidWANProbeTarget, errWANProbeDisallowedPort, item))
	}
	canonical := ap.String()
	if !isAllowedV1WANProbeTarget(canonical) {
		return "", invalidSetting("WAN_PROBE_TARGETS", errWANProbeDisallowedTarget.Error(), fmt.Errorf("%w: %w: %q", errInvalidWANProbeTarget, errWANProbeDisallowedTarget, item))
	}
	return canonical, nil
}

func isNonPublicWANProbeIP(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified()
}

func isAllowedV1WANProbeTarget(canonical string) bool {
	for _, allowed := range DefaultWANProbeTargets() {
		if canonical == allowed {
			return true
		}
	}
	return false
}

// DefaultCacheFlushAlwaysTime is the minimum gap between two flushes of
// CacheFlushAlways.
const DefaultCacheFlushAlwaysTime = time.Hour

func parseCacheFlushAlwaysTime(raw string) (time.Duration, error) {
	minTime, maxTime := time.Minute, 30*24*time.Hour
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultCacheFlushAlwaysTime, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d < minTime || d > maxTime {
		reason := fmt.Sprintf("use a Go duration such as 30m or 2h within [%s, %s]", minTime, maxTime)
		return 0, invalidSetting("CACHE_FLUSH_ALWAYS_TIME", reason, fmt.Errorf("invalid CACHE_FLUSH_ALWAYS_TIME %q: %s", raw, reason))
	}
	return d, nil
}

func parseSleep(raw string) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return DefaultWarpSleep, nil
	}
	if seconds, err := strconv.ParseFloat(strings.TrimSpace(raw), 64); err == nil {
		if math.IsNaN(seconds) || math.IsInf(seconds, 0) {
			return 0, invalidSetting("WARP_SLEEP", errWARPSleepFinite.Error(), errWARPSleepFinite)
		}
		if seconds < minWarpSleep.Seconds() || seconds > maxWarpSleep.Seconds() {
			return 0, invalidSetting("WARP_SLEEP", fmt.Sprintf("must be within [%s, %s]", minWarpSleep, maxWarpSleep), fmt.Errorf("%w: must be within [%s, %s]", errWARPSleepRange, minWarpSleep, maxWarpSleep))
		}
		return time.Duration(seconds * float64(time.Second)), nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d < minWarpSleep || d > maxWarpSleep {
		return 0, invalidSetting("WARP_SLEEP", fmt.Sprintf("use seconds or a Go duration within [%s, %s]", minWarpSleep, maxWarpSleep), fmt.Errorf("invalid WARP_SLEEP %q: use seconds or a Go duration within [%s, %s]", raw, minWarpSleep, maxWarpSleep))
	}
	return d, nil
}

func parseLocalNetworkKnobs(env map[string]string) (cidrs, dns, domains []string, probeName string, err error) {
	cidrs, err = ParseLocalCIDRs(env["WDNS_LOCAL_CIDRS"])
	if err != nil {
		return nil, nil, nil, "", err
	}
	dns, err = ParseLocalDNS(env["WDNS_LOCAL_DNS"])
	if err != nil {
		return nil, nil, nil, "", err
	}
	domains, err = ParseLocalDomains(env["WDNS_LOCAL_DOMAINS"])
	if err != nil {
		return nil, nil, nil, "", err
	}
	if len(domains) > 0 && len(dns) == 0 {
		return nil, nil, nil, "", invalidSetting("WDNS_LOCAL_DOMAINS", "requires WDNS_LOCAL_DNS", errLocalDomainsRequiresDNS)
	}
	probeName, err = ParseLocalProbeName(env["WDNS_LOCAL_PROBE_NAME"])
	if err != nil {
		return nil, nil, nil, "", err
	}
	return cidrs, dns, domains, probeName, nil
}

func (c Config) Redacted() RedactedConfig {
	return RedactedConfig{
		WarpUnderlayGateway: c.WarpUnderlayGateway,
		WarpSleep:           c.WarpSleep, WarpAggressiveRecovery: c.WarpAggressiveRecovery, LicenseKey: c.LicenseKey.String(), GostArgs: NewSecret(c.GostArgs).String(),
		GostEnabled:  c.GostEnabled,
		Hev:          c.Hev,
		GostProxyURL: NewSecret(c.GostProxyURL).String(), GostAccessLogLevel: c.GostAccessLogLevel, GostNoiseLogDisable: c.GostNoiseLogDisable, ReadinessEnabled: c.ReadinessEnabled,
		RegisterWhenMDMExists: c.RegisterWhenMDMExists, CacheFlush: c.CacheFlush, CacheFlushAlways: c.CacheFlushAlways, CacheFlushAlwaysTime: c.CacheFlushAlwaysTime.String(), BetaFixHostConnectivity: c.BetaFixHostConnectivity,
		WarpEnableNAT: c.WarpEnableNAT, DebugEnableQLog: c.DebugEnableQLog, WarpStatsLogDisable: c.WarpStatsLogDisable, WarpL4StatsBlock: c.WarpL4StatsBlock, WarpIPv6Disable: c.WarpIPv6Disable, WarpIPv4Disable: c.WarpIPv4Disable, KnotWorkerLogFile: c.KnotWorkerLogFile, KnotSupervisorLogFile: c.KnotSupervisorLogFile, KnotListenInterfaces: append([]string(nil), c.KnotListenInterfaces...), DefaultGateway: c.DefaultGateway, ExtraRoutes: append([]ExtraRoute(nil), c.ExtraRoutes...), LocalCIDRs: append([]string(nil), c.LocalCIDRs...), LocalDNS: append([]string(nil), c.LocalDNS...), LocalDomains: append([]string(nil), c.LocalDomains...), LocalProbeName: c.LocalProbeName, LocalProbeURL: NewSecret(c.LocalProbeURL).String(), DisableMLDSAProof: c.DisableMLDSAProof, MLDSAProofName: c.MLDSAProofName, DNSSECCanaryPositiveName: c.DNSSECCanaryPositiveName, DNSSECCanaryNegativeName: c.DNSSECCanaryNegativeName, DNSSECCanaryReadiness: c.DNSSECCanaryReadiness, ResolvDebounce: c.ResolvDebounce, ResolvMaxWait: c.ResolvMaxWait, ResolvFlapMax: c.ResolvFlapMax, ResolvFlapWindow: c.ResolvFlapWindow, ResolvFlapCooldown: c.ResolvFlapCooldown, ResolvAcceptedAddrs: append([]string(nil), c.ResolvAcceptedAddrs...), LogLevel: c.LogLevel, LogSource: c.LogSource, LogIncludeDisabled: c.LogIncludeDisabled, LogStartupSummary: c.LogStartupSummary, LogStateChangesOnly: c.LogStateChangesOnly, LogComponents: cloneStringMap(c.LogComponents),
		KresdEnabled:             c.KresdEnabled,
		DnsproxyEnabled:          c.DnsproxyEnabled,
		DnsproxyListenInterfaces: append([]string(nil), c.DnsproxyListenInterfaces...),
		DNSUpstreams:             append([]DNSUpstream(nil), c.DNSUpstreams...),
		WarpEnabled:              c.WarpEnabled, WireguardEnabled: c.WireguardEnabled,
		WireguardConfig: c.WireguardConfig, WireguardTunnel: c.WireguardTunnel.Redacted(), WireguardProbeConfigured: c.WireguardProbeURL != "" && c.WireguardProbeURL != DefaultWireguardProbeURL,
		WGHandshakeTimeout:      c.WGHandshakeTimeout,
		WGBackoffMax:            c.WGBackoffMax,
		WGProbeFailureThreshold: c.WGProbeFailureThreshold,
		WGHandshakeMaxAge:       c.WGHandshakeMaxAge,
		WANProbe:                WANProbeConfig{Interval: c.WANProbe.Interval, Timeout: c.WANProbe.Timeout, RoundTimeout: c.WANProbe.RoundTimeout, SuccessQuorum: c.WANProbe.SuccessQuorum, FailureThreshold: c.WANProbe.FailureThreshold, RecoveryThreshold: c.WANProbe.RecoveryThreshold, Targets: append([]string(nil), c.WANProbe.Targets...)},
	}
}

type RedactedConfig struct {
	WarpUnderlayGateway      string
	WarpSleep                time.Duration
	WarpAggressiveRecovery   bool
	LicenseKey               string
	GostEnabled              bool
	GostArgs                 string
	GostProxyURL             string
	GostAccessLogLevel       string
	GostNoiseLogDisable      bool
	Hev                      HevConfig
	ReadinessEnabled         bool
	RegisterWhenMDMExists    bool
	CacheFlush               bool
	CacheFlushAlways         bool
	CacheFlushAlwaysTime     string
	BetaFixHostConnectivity  bool
	WarpEnableNAT            bool
	DebugEnableQLog          bool
	WarpStatsLogDisable      bool
	WarpL4StatsBlock         bool
	WarpIPv6Disable          bool
	WarpIPv4Disable          bool
	KnotWorkerLogFile        string
	KnotSupervisorLogFile    string
	KnotListenInterfaces     []string
	DefaultGateway           string
	ExtraRoutes              []ExtraRoute
	LocalCIDRs               []string
	LocalDNS                 []string
	LocalDomains             []string
	LocalProbeName           string
	LocalProbeURL            string
	DisableMLDSAProof        bool
	MLDSAProofName           string
	DNSSECCanaryPositiveName string
	DNSSECCanaryNegativeName string
	DNSSECCanaryReadiness    DNSSECCanaryReadiness
	ResolvDebounce           time.Duration
	ResolvMaxWait            time.Duration
	ResolvFlapMax            int
	ResolvFlapWindow         time.Duration
	ResolvFlapCooldown       time.Duration
	ResolvAcceptedAddrs      []string
	LogLevel                 string
	LogSource                bool
	LogIncludeDisabled       bool
	LogStartupSummary        bool
	LogStateChangesOnly      bool
	LogComponents            map[string]string
	KresdEnabled             bool
	DnsproxyEnabled          bool
	DnsproxyListenInterfaces []string
	DNSUpstreams             []DNSUpstream
	// Transport selection (never conf contents or key material). The probe
	// URL is reported only as "customised or not": it is operator-chosen
	// and may carry a token in its query.
	WarpEnabled              bool
	WireguardEnabled         bool
	WireguardConfig          string
	WireguardTunnel          RedactedWireguardTunnelConfig
	WireguardProbeConfigured bool
	WGHandshakeTimeout       time.Duration
	WGBackoffMax             time.Duration
	WGProbeFailureThreshold  int
	WGHandshakeMaxAge        time.Duration
	WANProbe                 WANProbeConfig
}
