package config

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

const (
	hevEnabledEnv       = "HEV_ENABLED"
	hevBinaryEnv        = "HEV_BINARY"
	hevListenAddressEnv = "HEV_LISTEN_ADDRESS"
	hevUsernameEnv      = "HEV_USERNAME"
	hevPasswordEnv      = "HEV_PASSWORD"
	hevPort             = 1081 // Dedicated ingress port in the transport policies.
	defaultHevBinary    = "/usr/local/bin/hev-socks5-server"
	defaultHevAddr      = "127.0.0.1"
)

// HevConfig configures the optional Hev SOCKS5 server, independently of GOST.
type HevConfig struct {
	Enabled bool
	Binary  string
	Listen  netip.AddrPort
	// Auth, when enabled, requires SOCKS5 username/password from every client.
	Auth   BasicCredentials
	tuning hevTuning
}

func parseHevConfig(env map[string]string) (HevConfig, error) {
	enabled, err := parseEnvBool(hevEnabledEnv, env[hevEnabledEnv], false)
	if err != nil {
		return HevConfig{}, err
	}
	if isExplicitlyDisabled(env[hevEnabledEnv], enabled) {
		return HevConfig{Enabled: false, Binary: defaultHevBinary, Listen: netip.AddrPortFrom(netip.MustParseAddr(defaultHevAddr), hevPort)}, nil
	}
	binary := strings.TrimSpace(env[hevBinaryEnv])
	if binary == "" {
		binary = defaultHevBinary
	}
	if !filepath.IsAbs(binary) || strings.ContainsRune(binary, 0) {
		return HevConfig{}, invalidSetting(hevBinaryEnv, "must be an absolute executable path", fmt.Errorf("%s must be an absolute executable path", hevBinaryEnv))
	}
	address := strings.TrimSpace(env[hevListenAddressEnv])
	if address == "" {
		address = defaultHevAddr
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || ip.IsMulticast() {
		return HevConfig{}, invalidSetting(hevListenAddressEnv, "must be an unscoped IP address for a local TCP listener", fmt.Errorf("%s must be an unscoped IP address for a local TCP listener", hevListenAddressEnv))
	}
	ip = ip.Unmap()
	tuning, err := parseHevTuning(env, ip)
	if err != nil {
		return HevConfig{}, err
	}
	auth, err := ParseBasicCredentials(env, hevUsernameEnv, hevPasswordEnv)
	if err != nil {
		return HevConfig{}, err
	}
	return HevConfig{Enabled: enabled, Binary: binary, Listen: netip.AddrPortFrom(ip, hevPort), Auth: auth, tuning: tuning}, nil
}

// UDPPorts is the fixed UDP relay port or range ("port" or "first-last") of an
// enabled server, empty when none is configured.
func (c HevConfig) UDPPorts() string {
	if !c.Enabled {
		return ""
	}
	return c.tuning.udpPorts
}

// NativeTuning returns the validated fields for the supervised process config.
func (c HevConfig) NativeTuning() (workers int, ipv6Only bool, main, misc string) {
	if c.tuning.workers == 0 {
		return 1, c.Listen.Addr().Is6(), "", "  log-file: stderr\n  log-level: warn\n"
	}
	return c.tuning.workers, c.tuning.ipv6Only, c.tuning.main, c.tuning.misc
}
