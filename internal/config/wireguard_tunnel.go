package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	envWGPrivateKey   = "WIREGUARD_PRIVATE_KEY"
	envWGPublicKey    = "WIREGUARD_PUBLIC_KEY"
	envWGPresharedKey = "WIREGUARD_PRESHARED_KEY"
	envWGAddress      = "WIREGUARD_ADDRESS"
	envWGAllowedIPs   = "WIREGUARD_ALLOWED_IPS"
	envWGDNS          = "WIREGUARD_DNS"
	envWGMTU          = "WIREGUARD_MTU"
	envWGListenPort   = "WIREGUARD_LISTEN_PORT"
	envWGKeepalive    = "WIREGUARD_PERSISTENT_KEEPALIVE"
	envWGEndpoint     = "WIREGUARD_ENDPOINT"
	envWGIPv6         = "WIREGUARD_IPV6"

	defaultWGAllowedIPv4 = "0.0.0.0/0"
	defaultWGAllowedIPv6 = "::/0"
)

// WireguardTunnelConfig holds optional inline WireGuard interface and single-peer
// settings from config.yaml (`wireguard:` keys) or WIREGUARD_* env vars.
// Key material is held in Secret values and redacted in RedactedConfig.
type WireguardTunnelConfig struct {
	PrivateKey          Secret
	Address             []string
	MTU                 int
	ListenPort          string
	DNS                 []string
	IPv6Explicit        bool
	IPv6                bool
	PublicKey           string
	PresharedKey        Secret
	AllowedIPs          []string
	Endpoint            string
	PersistentKeepalive string
}

// RedactedWireguardTunnelConfig is the secret-safe view of WireguardTunnelConfig.
type RedactedWireguardTunnelConfig struct {
	PrivateKey          string
	Address             []string
	MTU                 int
	ListenPort          string
	DNS                 []string
	IPv6Explicit        bool
	IPv6                bool
	PublicKey           string
	PresharedKey        string
	AllowedIPs          []string
	Endpoint            string
	PersistentKeepalive string
}

// Redacted returns a secret-safe copy of the tunnel configuration.
func (c WireguardTunnelConfig) Redacted() RedactedWireguardTunnelConfig {
	return RedactedWireguardTunnelConfig{
		PrivateKey:          c.PrivateKey.String(),
		Address:             append([]string(nil), c.Address...),
		MTU:                 c.MTU,
		ListenPort:          c.ListenPort,
		DNS:                 append([]string(nil), c.DNS...),
		IPv6Explicit:        c.IPv6Explicit,
		IPv6:                c.IPv6,
		PublicKey:           c.PublicKey,
		PresharedKey:        c.PresharedKey.String(),
		AllowedIPs:          append([]string(nil), c.AllowedIPs...),
		Endpoint:            c.Endpoint,
		PersistentKeepalive: c.PersistentKeepalive,
	}
}

// HasInline reports whether any inline WireGuard tunnel setting was provided.
func (c WireguardTunnelConfig) HasInline() bool {
	return !c.PrivateKey.Empty() || len(c.Address) > 0 || c.MTU > 0 ||
		c.ListenPort != "" || len(c.DNS) > 0 || c.IPv6Explicit ||
		c.PublicKey != "" || !c.PresharedKey.Empty() || len(c.AllowedIPs) > 0 ||
		c.Endpoint != "" || c.PersistentKeepalive != ""
}

// HasIPv6Entries reports whether any configured Address, AllowedIPs, or Endpoint uses IPv6.
func (c WireguardTunnelConfig) HasIPv6Entries() bool {
	for _, entry := range c.Address {
		if strings.Contains(entry, ":") {
			return true
		}
	}
	for _, entry := range c.AllowedIPs {
		if strings.Contains(entry, ":") {
			return true
		}
	}
	if ap, err := netip.ParseAddrPort(c.Endpoint); err == nil && ap.Addr().Is6() {
		return true
	}
	return false
}

// EffectiveIPv6 reports whether IPv6 is enabled for this WireGuard tunnel.
// IPv6 is enabled by any IPv6 address, route, or endpoint, or explicitly by ipv6: true.
func (c WireguardTunnelConfig) EffectiveIPv6() bool {
	return c.IPv6 || c.HasIPv6Entries()
}

// EffectiveAllowedIPs returns configured AllowedIPs or defaults to 0.0.0.0/0 (plus ::/0 when IPv6 is active).
func (c WireguardTunnelConfig) EffectiveAllowedIPs() []string {
	if len(c.AllowedIPs) > 0 {
		return append([]string(nil), c.AllowedIPs...)
	}
	if c.EffectiveIPv6() {
		return []string{defaultWGAllowedIPv4, defaultWGAllowedIPv6}
	}
	return []string{defaultWGAllowedIPv4}
}

// RenderWGQuickConf renders a validated wg-quick compatible configuration
// containing only configured directives (omitting optional empty fields).
func (c WireguardTunnelConfig) RenderWGQuickConf() []byte {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	if !c.PrivateKey.Empty() {
		b.WriteString("PrivateKey = ")
		b.WriteString(c.PrivateKey.Reveal())
		b.WriteByte('\n')
	}
	if len(c.Address) > 0 {
		b.WriteString("Address = ")
		b.WriteString(strings.Join(c.Address, ", "))
		b.WriteByte('\n')
	}
	if c.MTU > 0 {
		b.WriteString("MTU = ")
		b.WriteString(strconv.Itoa(c.MTU))
		b.WriteByte('\n')
	}
	if c.ListenPort != "" {
		b.WriteString("ListenPort = ")
		b.WriteString(c.ListenPort)
		b.WriteByte('\n')
	}
	if len(c.DNS) > 0 {
		b.WriteString("DNS = ")
		b.WriteString(strings.Join(c.DNS, ", "))
		b.WriteByte('\n')
	}
	b.WriteString("\n[Peer]\n")
	if c.PublicKey != "" {
		b.WriteString("PublicKey = ")
		b.WriteString(c.PublicKey)
		b.WriteByte('\n')
	}
	if !c.PresharedKey.Empty() {
		b.WriteString("PresharedKey = ")
		b.WriteString(c.PresharedKey.Reveal())
		b.WriteByte('\n')
	}
	allowed := c.EffectiveAllowedIPs()
	if len(allowed) > 0 {
		b.WriteString("AllowedIPs = ")
		b.WriteString(strings.Join(allowed, ", "))
		b.WriteByte('\n')
	}
	if c.Endpoint != "" {
		b.WriteString("Endpoint = ")
		b.WriteString(c.Endpoint)
		b.WriteByte('\n')
	}
	if c.PersistentKeepalive != "" {
		b.WriteString("PersistentKeepalive = ")
		b.WriteString(c.PersistentKeepalive)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func parseWireguardTunnelConfig(env map[string]string, wireguardEnabled bool) (WireguardTunnelConfig, error) {
	tunnel, err := parseWireguardTunnelFields(env)
	if err != nil {
		if !wireguardEnabled {
			return WireguardTunnelConfig{}, nil
		}
		return WireguardTunnelConfig{}, err
	}
	if wireguardEnabled && tunnel.HasInline() {
		if err := validateRequiredInlineWGTunnel(tunnel); err != nil {
			return WireguardTunnelConfig{}, err
		}
	}
	return tunnel, nil
}

func parseWireguardTunnelFields(env map[string]string) (WireguardTunnelConfig, error) {
	priv, err := parseOptionalWGKey(env[envWGPrivateKey], envWGPrivateKey)
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	pub, err := parseOptionalWGKey(env[envWGPublicKey], envWGPublicKey)
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	psk, err := parseOptionalWGKey(env[envWGPresharedKey], envWGPresharedKey)
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	addresses, err := parseWGPrefixList(env[envWGAddress], envWGAddress, false, errInvalidWGTunnelAddress)
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	allowedIPs, err := parseWGPrefixList(env[envWGAllowedIPs], envWGAllowedIPs, true, errInvalidWGTunnelAllowedIPs)
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	dnsAddrs, err := parseWGDNSList(env[envWGDNS])
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	mtu, err := parseOptionalWGRangedInt(env[envWGMTU], 1280, 9000, envWGMTU, errInvalidWGTunnelMTU)
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	listenPort, err := parseOptionalWGIntString(env[envWGListenPort], 0, 65535, envWGListenPort, errInvalidWGTunnelPort)
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	keepalive, err := parseOptionalWGKeepalive(env[envWGKeepalive])
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	endpoint, err := parseOptionalWGEndpoint(env[envWGEndpoint])
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	ipv6Explicit := strings.TrimSpace(env[envWGIPv6]) != ""
	ipv6Val, err := parseEnvBool(envWGIPv6, env[envWGIPv6], false)
	if err != nil {
		return WireguardTunnelConfig{}, err
	}
	return WireguardTunnelConfig{
		PrivateKey:          NewSecret(priv),
		Address:             addresses,
		MTU:                 mtu,
		ListenPort:          listenPort,
		DNS:                 dnsAddrs,
		IPv6Explicit:        ipv6Explicit,
		IPv6:                ipv6Val,
		PublicKey:           pub,
		PresharedKey:        NewSecret(psk),
		AllowedIPs:          allowedIPs,
		Endpoint:            endpoint,
		PersistentKeepalive: keepalive,
	}, nil
}

func validateRequiredInlineWGTunnel(tunnel WireguardTunnelConfig) error {
	switch {
	case tunnel.PrivateKey.Empty():
		return invalidSetting(envWGPrivateKey, errWGTunnelMissingRequired.Error(), fmt.Errorf("%w: private_key", errWGTunnelMissingRequired))
	case len(tunnel.Address) == 0:
		return invalidSetting(envWGAddress, errWGTunnelMissingRequired.Error(), fmt.Errorf("%w: address", errWGTunnelMissingRequired))
	case tunnel.PublicKey == "":
		return invalidSetting(envWGPublicKey, errWGTunnelMissingRequired.Error(), fmt.Errorf("%w: public_key", errWGTunnelMissingRequired))
	case tunnel.Endpoint == "":
		return invalidSetting(envWGEndpoint, errWGTunnelMissingRequired.Error(), fmt.Errorf("%w: endpoint", errWGTunnelMissingRequired))
	default:
		return nil
	}
}

func parseOptionalWGKey(raw, envKey string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) != 32 {
		return "", invalidSetting(envKey, errInvalidWGTunnelKey.Error(), errInvalidWGTunnelKey)
	}
	return trimmed, nil
}

func parseWGPrefixList(raw, envKey string, masked bool, baseErr error) ([]string, error) {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		if strings.Contains(item, "%") {
			return nil, invalidSetting(envKey, baseErr.Error(), fmt.Errorf("%w: %q", baseErr, item))
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			addr, addrErr := netip.ParseAddr(item)
			if addrErr != nil {
				return nil, invalidSetting(envKey, baseErr.Error(), fmt.Errorf("%w: %q", baseErr, item))
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() {
			return nil, invalidSetting(envKey, baseErr.Error(), fmt.Errorf("%w: %q", baseErr, item))
		}
		if masked {
			prefix = prefix.Masked()
		}
		out = append(out, prefix.String())
	}
	return out, nil
}

func parseWGDNSList(raw string) ([]string, error) {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil || addr.Zone() != "" || addr.Is4In6() {
			return nil, invalidSetting(envWGDNS, errInvalidWGTunnelDNS.Error(), fmt.Errorf("%w: %q", errInvalidWGTunnelDNS, item))
		}
		out = append(out, addr.String())
	}
	return out, nil
}

func parseOptionalWGRangedInt(raw string, lo, hi int, envKey string, baseErr error) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < lo || n > hi || strconv.Itoa(n) != trimmed {
		return 0, invalidSetting(envKey, baseErr.Error(), baseErr)
	}
	return n, nil
}

func parseOptionalWGIntString(raw string, lo, hi int, envKey string, baseErr error) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	n, err := parseOptionalWGRangedInt(trimmed, lo, hi, envKey, baseErr)
	if err != nil {
		return "", err
	}
	return strconv.Itoa(n), nil
}

func parseOptionalWGKeepalive(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.EqualFold(trimmed, "off") {
		return "0", nil
	}
	return parseOptionalWGIntString(trimmed, 0, 65535, envWGKeepalive, errInvalidWGTunnelKeepalive)
}

func parseOptionalWGEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	invalid := func() (string, error) {
		return "", invalidSetting(envWGEndpoint, errInvalidWGTunnelEndpoint.Error(), fmt.Errorf("%w: %q", errInvalidWGTunnelEndpoint, trimmed))
	}
	if strings.HasPrefix(trimmed, "[") {
		ap, err := netip.ParseAddrPort(trimmed)
		if err != nil || ap.Addr().Zone() != "" {
			return invalid()
		}
		if !validWGEndpointAddr(ap.Addr()) || ap.Port() == 0 {
			return invalid()
		}
		return ap.String(), nil
	}
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		if !validWGEndpointAddr(ap.Addr()) || ap.Port() == 0 {
			return invalid()
		}
		return ap.String(), nil
	}
	host, portText, err := net.SplitHostPort(trimmed)
	if err != nil {
		return invalid()
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return invalid()
	}
	host = normalizeWGEndpointHostname(host)
	if !validWGEndpointHostname(host) {
		return invalid()
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func validWGEndpointAddr(addr netip.Addr) bool {
	return addr.IsValid() && addr.Zone() == "" && !addr.Is4In6() && !addr.IsUnspecified() && !addr.IsLoopback() && !addr.IsMulticast()
}

func normalizeWGEndpointHostname(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func validWGEndpointHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	hasAlpha := false
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
				hasAlpha = true
			case c >= '0' && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	return hasAlpha
}
