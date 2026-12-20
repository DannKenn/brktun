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
	hevPort             = 1081 // Dedicated ingress port in the transport policies.
	defaultHevBinary    = "/usr/local/bin/hev-socks5-server"
	defaultHevAddr      = "127.0.0.1"
)

// HevConfig configures the optional Hev SOCKS5 server, independently of GOST.
type HevConfig struct {
	Enabled bool
	Binary  string
	Listen  netip.AddrPort
	tuning  hevTuning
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
		return HevConfig{}, fmt.Errorf("%s must be an absolute executable path", hevBinaryEnv)
	}
	address := strings.TrimSpace(env[hevListenAddressEnv])
	if address == "" {
		address = defaultHevAddr
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || ip.IsMulticast() {
		return HevConfig{}, fmt.Errorf("%s must be an unscoped IP address for a local TCP listener", hevListenAddressEnv)
	}
	ip = ip.Unmap()
	tuning, err := parseHevTuning(env, ip)
	if err != nil {
		return HevConfig{}, err
	}
	return HevConfig{Enabled: enabled, Binary: binary, Listen: netip.AddrPortFrom(ip, hevPort), tuning: tuning}, nil
}

// NativeTuning returns the validated fields for the supervised process config.
func (c HevConfig) NativeTuning() (workers int, ipv6Only bool, main, misc string) {
	if c.tuning.workers == 0 {
		return 1, c.Listen.Addr().Is6(), "", "  log-file: stderr\n  log-level: warn\n"
	}
	return c.tuning.workers, c.tuning.ipv6Only, c.tuning.main, c.tuning.misc
}
