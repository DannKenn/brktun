//go:build linux

package dns

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ParseDnsproxyUpstreams extracts global upstream entries (ignoring
// domain-scoped [/domain/] rules) from a dnsproxy YAML configuration.
func ParseDnsproxyUpstreams(configPath string) ([]string, error) {
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		return nil, fmt.Errorf("read dnsproxy upstreams: %w", err)
	}
	return parseDnsproxyUpstreamsContent(string(data)), nil
}

func parseDnsproxyUpstreamsContent(content string) []string {
	lines := strings.Split(content, "\n")
	start, end, _ := findYAMLListBlock(lines, "upstream:")
	if start < 0 {
		return nil
	}
	var upstreams []string
	for _, line := range lines[start+1 : end] {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "-") {
			continue
		}
		val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")), "\"'")
		if val == "" || strings.HasPrefix(val, "[/") {
			continue
		}
		upstreams = append(upstreams, val)
	}
	return uniqueNonEmptyStrings(upstreams)
}

// ParseKresdForwardServers extracts forward server entries from a Knot Resolver
// v6 YAML configuration. An empty slice with nil error indicates recursive mode
// (no top-level forward: block).
func ParseKresdForwardServers(configPath string) ([]string, error) {
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		return nil, fmt.Errorf("read kresd forwarders: %w", err)
	}
	return parseKresdForwardServersContent(string(data)), nil
}

func parseKresdForwardServersContent(content string) []string {
	if !hasTopLevelForward(content) {
		return nil
	}
	lines := strings.Split(content, "\n")
	var servers []string
	inForward := false
	inServers := false
	var serversIndent int

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " \t"))
		if indent == 0 {
			if hasTopLevelYAMLKey(rawLine, "forward") {
				inForward = true
				inServers = false
				continue
			}
			if inForward {
				break
			}
		}
		if !inForward {
			continue
		}
		if strings.HasPrefix(trimmed, "servers:") {
			inServers = true
			serversIndent = indent
			continue
		}
		if !inServers {
			continue
		}
		if indent <= serversIndent && !strings.HasPrefix(trimmed, "-") {
			inServers = false
			continue
		}
		if strings.HasPrefix(trimmed, "-") {
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if after, ok := strings.CutPrefix(item, "address:"); ok {
				item = strings.TrimSpace(after)
			}
			item = strings.Trim(item, "\"'")
			if item != "" {
				servers = append(servers, item)
			}
		}
	}
	return uniqueNonEmptyStrings(servers)
}

// ClassifyDNSProviders returns deduplicated provider names (for example
// "cloudflare", "google", "quad9", or "custom") for the given upstreams.
func ClassifyDNSProviders(upstreams []string) []string {
	providers := make([]string, 0, len(upstreams))
	for _, upstream := range upstreams {
		providers = append(providers, ClassifyDNSProvider(upstream))
	}
	return uniqueNonEmptyStrings(providers)
}

const (
	dnsProviderCloudflare = "cloudflare"
	dnsProviderGoogle     = "google"
	dnsProviderQuad9      = "quad9"
	dnsProviderAdGuard    = "adguard"
	dnsProviderOpenDNS    = "opendns"
	dnsProviderNextDNS    = "nextdns"
	dnsProviderMullvad    = "mullvad"
	dnsProviderCustom     = "custom"
)

// ClassifyDNSProvider identifies the well-known DNS provider for an upstream
// IP address or URL, returning "custom" when unrecognized.
func ClassifyDNSProvider(upstream string) string {
	host := extractUpstreamHost(upstream)
	if host == "" {
		return dnsProviderCustom
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return classifyDNSAddr(addr.Unmap())
	}
	return classifyDNSHost(strings.ToLower(strings.TrimSuffix(host, ".")))
}

func extractUpstreamHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			if h := u.Hostname(); h != "" {
				return h
			}
		}
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().String()
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.String()
	}
	if host, _, ok := strings.Cut(s, ":"); ok && !strings.Contains(host, ":") {
		return host
	}
	return s
}

var wellKnownDNSAddrProviders = map[string]string{
	"1.1.1.1":              dnsProviderCloudflare,
	"1.0.0.1":              dnsProviderCloudflare,
	"1.1.1.2":              dnsProviderCloudflare,
	"1.0.0.2":              dnsProviderCloudflare,
	"1.1.1.3":              dnsProviderCloudflare,
	"1.0.0.3":              dnsProviderCloudflare,
	"2606:4700:4700::1111": dnsProviderCloudflare,
	"2606:4700:4700::1001": dnsProviderCloudflare,
	"2606:4700:4700::1112": dnsProviderCloudflare,
	"2606:4700:4700::1002": dnsProviderCloudflare,
	"2606:4700:4700::1113": dnsProviderCloudflare,
	"2606:4700:4700::1003": dnsProviderCloudflare,
	"8.8.8.8":              dnsProviderGoogle,
	"8.8.4.4":              dnsProviderGoogle,
	"2001:4860:4860::8888": dnsProviderGoogle,
	"2001:4860:4860::8844": dnsProviderGoogle,
	"9.9.9.9":              dnsProviderQuad9,
	"149.112.112.112":      dnsProviderQuad9,
	"9.9.9.10":             dnsProviderQuad9,
	"149.112.112.10":       dnsProviderQuad9,
	"9.9.9.11":             dnsProviderQuad9,
	"149.112.112.11":       dnsProviderQuad9,
	"2620:fe::fe":          dnsProviderQuad9,
	"2620:fe::9":           dnsProviderQuad9,
	"2620:fe::10":          dnsProviderQuad9,
	"2620:fe::fe:10":       dnsProviderQuad9,
	"94.140.14.14":         dnsProviderAdGuard,
	"94.140.15.15":         dnsProviderAdGuard,
	"94.140.14.140":        dnsProviderAdGuard,
	"94.140.14.141":        dnsProviderAdGuard,
	"2a10:50c0::ad1:ff":    dnsProviderAdGuard,
	"2a10:50c0::ad2:ff":    dnsProviderAdGuard,
	"208.67.222.222":       dnsProviderOpenDNS,
	"208.67.220.220":       dnsProviderOpenDNS,
	"2620:119:35::35":      dnsProviderOpenDNS,
	"2620:119:53::53":      dnsProviderOpenDNS,
	"194.242.2.2":          dnsProviderMullvad,
	"194.242.2.3":          dnsProviderMullvad,
	"194.242.2.4":          dnsProviderMullvad,
	"2a07:e340::2":         dnsProviderMullvad,
}

func classifyDNSAddr(addr netip.Addr) string {
	if provider, ok := wellKnownDNSAddrProviders[addr.String()]; ok {
		return provider
	}
	return dnsProviderCustom
}

func classifyDNSHost(host string) string {
	switch {
	case host == "cloudflare-dns.com" || host == "one.one.one.one" || strings.HasSuffix(host, ".cloudflare-dns.com"):
		return dnsProviderCloudflare
	case host == "dns.google" || host == "dns.google.com" || host == "8888.google":
		return dnsProviderGoogle
	case host == "dns.quad9.net" || strings.HasSuffix(host, ".quad9.net"):
		return dnsProviderQuad9
	case host == "dns.adguard-dns.com" || host == "dns.adguard.com" || strings.HasSuffix(host, ".adguard-dns.com"):
		return dnsProviderAdGuard
	case host == "doh.opendns.com" || host == "dns.opendns.com":
		return dnsProviderOpenDNS
	case host == "dns.nextdns.io" || strings.HasSuffix(host, ".dns.nextdns.io"):
		return dnsProviderNextDNS
	case host == "dns.mullvad.net" || strings.HasSuffix(host, ".dns.mullvad.net"):
		return dnsProviderMullvad
	default:
		return dnsProviderCustom
	}
}
