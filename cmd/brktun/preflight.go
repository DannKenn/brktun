//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/runtime/dns"
	"github.com/dannkenn/brktun/internal/runtime/netpath"
	"github.com/dannkenn/brktun/internal/runtime/wireguard"
)

var (
	errBinaryMissing     = errors.New("E_COMPONENT_BINARY_MISSING")
	errConfigMissing     = errors.New("E_CONFIG_MISSING")
	errConfigInvalid     = errors.New("E_CONFIG_INVALID")
	errDependencyMissing = errors.New("E_DEPENDENCY_MISSING")
)

type depChecker struct {
	rootDir    *os.Root
	rootPath   string
	openConfig func(*os.Root, string) (*os.File, error)
	closeRoot  func(*os.Root) error
	failures   []error
}

func newDepChecker(root string) (*depChecker, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errDependencyMissing, err)
	}
	return &depChecker{rootDir: r, rootPath: root, openConfig: (*os.Root).Open, closeRoot: (*os.Root).Close}, nil
}

func (c *depChecker) close() error {
	if c.rootDir == nil {
		return nil
	}
	closeRoot := c.closeRoot
	if closeRoot == nil {
		closeRoot = (*os.Root).Close
	}
	if err := closeRoot(c.rootDir); err != nil {
		return fmt.Errorf("close dependency root: %w", err)
	}
	return nil
}

func (c *depChecker) require(name, path string, executable bool) bool {
	rel := strings.TrimPrefix(filepath.Clean(path), "/")
	info, err := c.rootDir.Stat(rel)
	var failure error
	switch {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		failure = errDependencyMissing
	case executable:
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return true
		}
		failure = errBinaryMissing
	case err != nil:
		failure = errConfigMissing
	case !info.Mode().IsRegular() || info.Size() == 0:
		failure = errConfigInvalid
	default:
		file, openErr := c.openConfig(c.rootDir, rel)
		if openErr == nil && file.Close() == nil {
			return true
		}
		failure = errDependencyMissing
	}
	c.failures = append(c.failures, fmt.Errorf("%w: %s requires %s", failure, name, path))
	return false
}

func (c *depChecker) invalid(name string, err error) {
	if err != nil {
		c.failures = append(c.failures, fmt.Errorf("%w: %s: %w", errConfigInvalid, name, withheldError{err}))
	}
}

// The deny-all policy is mandatory even when no network service is running.
func validateDependencies(cfg config.Config, root string) error {
	active := activeComponents(cfg)
	var failures []error
	for _, name := range componentNames {
		if active[name] {
			if err := validateComponent(name, cfg, root); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(append(failures, validateComponent("egress", cfg, root))...)
}

func validateComponent(name string, cfg config.Config, root string) error {
	c, err := newDepChecker(root)
	if err != nil {
		return err
	}

	switch name {
	case "egress":
		c.require(name, "/usr/bin/sudo", true)
		c.require(name, netpath.DefaultNftPath, true)
		if !cfg.WarpEnabled && !cfg.WireguardEnabled {
			c.require(name, netpath.EgressPolicyPathNone, false)
		}
	case compWarp:
		validateWarpComponent(c, cfg)
	case compWireguard:
		validateWireguardComponent(c, cfg)
	case "gost":
		c.require(name, productionGostPath, true)
		_, _, gostErr := assembleGostSpec(cfg)
		c.invalid(name, gostErr)
	case "hev":
		c.require(name, cfg.Hev.Binary, true)
	case compKresd, compDnsproxy:
		validateResolverComponent(c, name)
	case "dns_stub":
		c.require(name, "/usr/sbin/ip", true)
		c.require(name, "/usr/local/bin/wdns-install-resolv", true)
	default:
		return errors.Join(errConfigInvalid, c.close())
	}
	return errors.Join(append(c.failures, c.close())...)
}

func validateWarpComponent(c *depChecker, cfg config.Config) {
	for _, path := range []string{"/usr/bin/dbus-daemon", "/usr/bin/warp-svc", "/usr/bin/warp-cli"} {
		c.require(compWarp, path, true)
	}
	c.require(compWarp, "/usr/share/dbus-1/system.conf", false)
	c.require(compWarp, "/etc/wdns/bootstrap.nft", false)
	if cfg.WGBootstrapConf == "" {
		c.require(compWarp, defaultEgressPolicyPath, false)
	}
	if len(cfg.LocalCIDRs)+len(cfg.LocalDNS) > 0 {
		c.require(compWarp, netpath.DefaultEgressInstallerPath, true)
	}
}

func validateWireguardComponent(c *depChecker, cfg config.Config) {
	c.require(compWireguard, "/usr/bin/wg", true)
	c.require(compWireguard, wireguard.WGSetupHelperPath, true)
	if cfg.WGBootstrapConf != "" {
		c.require(compWireguard, defaultEgressPolicyPathWG, false)
		c.require(compWireguard, "/etc/wdns/bootstrap-wg.nft", false)
		path, err := bootstrapPath(cfg.WGBootstrapConf)
		if err == nil && c.require(compWireguard, path, false) {
			_, _, err = (wireguard.WGIfaceBringer{ConfPath: filepath.Join(c.rootPath, path)}).PeerEndpoint()
		}
		c.invalid(compWireguard, err)
		return
	}
	c.require(compWireguard, netpath.EgressPolicyPathWGOnly, false)
	var data []byte
	if cfg.WireguardTunnel.HasInline() {
		data = cfg.WireguardTunnel.RenderWGQuickConf()
	} else if !c.require(compWireguard, cfg.WireguardConfig, false) {
		return
	}
	_, err := wireguard.ExtractTransportDNS(filepath.Join(c.rootPath, cfg.WireguardConfig), data)
	c.invalid(compWireguard, err)
}

func validateResolverComponent(c *depChecker, name string) {
	binary, path, fallback := dns.DefaultKresdPath, dns.DefaultKresdConfigPath, dns.FallbackKresdConfigPath
	if name == compDnsproxy {
		binary, path, fallback = dns.DefaultDnsproxyPath, dns.DefaultDnsproxyConfigPath, dns.FallbackDnsproxyConfigPath
	}
	c.require(name, binary, true)
	path = resolverConfigPath(c.rootDir, path, fallback)
	if c.require(name, path, false) {
		c.invalid(name, validateResolverFile(c.rootDir, path))
	}
}

func resolverConfigPath(rootDir *os.Root, preferred, fallback string) string {
	rel := strings.TrimPrefix(filepath.Clean(preferred), "/")
	if _, err := rootDir.Stat(rel); err == nil || !errors.Is(err, os.ErrNotExist) {
		return preferred
	}
	fallbackRel := strings.TrimPrefix(filepath.Clean(fallback), "/")
	if _, err := rootDir.Stat(fallbackRel); err == nil {
		return fallback
	}
	return preferred
}

// Resolver-specific schema semantics belong to the resolver. Reject broken,
// empty, duplicate-key, or multi-document YAML before making any networking changes.
func validateResolverFile(rootDir *os.Root, path string) error {
	rel := strings.TrimPrefix(filepath.Clean(path), "/")
	data, err := rootDir.ReadFile(rel)
	if err != nil {
		return fmt.Errorf("read resolver configuration: %w", err)
	}
	return validateResolverYAML(string(data))
}

func updateYAMLDelimiterDepth(trimmed string, bracketDepth, braceDepth *int) bool {
	for _, ch := range trimmed {
		switch ch {
		case '#':
			return true
		case '[':
			*bracketDepth++
		case ']':
			*bracketDepth--
		case '{':
			*braceDepth++
		case '}':
			*braceDepth--
		}
		if *bracketDepth < 0 || *braceDepth < 0 {
			return false
		}
	}
	return true
}

func validateResolverYAML(content string) error {
	topKeys := make(map[string]struct{})
	var bracketDepth, braceDepth int
	sawContent := false
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(line, "\t") {
			return errConfigInvalid
		}
		if trimmed == "---" || trimmed == "..." {
			if sawContent && trimmed == "---" {
				return errConfigInvalid
			}
			continue
		}
		sawContent = true
		if line[0] != ' ' && line[0] != '-' {
			key, _, ok := strings.Cut(trimmed, ":")
			if !ok || strings.TrimSpace(key) == "" {
				return errConfigInvalid
			}
			key = strings.TrimSpace(key)
			if _, dup := topKeys[key]; dup {
				return errConfigInvalid
			}
			topKeys[key] = struct{}{}
		}
		if !updateYAMLDelimiterDepth(trimmed, &bracketDepth, &braceDepth) {
			return errConfigInvalid
		}
	}
	if !sawContent || len(topKeys) == 0 || bracketDepth != 0 || braceDepth != 0 {
		return errConfigInvalid
	}
	return nil
}

type withheldError struct{ cause error }

var _ error = withheldError{}

func (e withheldError) Error() string { return "invalid service configuration" }
func (e withheldError) Unwrap() error { return e.cause }
