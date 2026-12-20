//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/standby/hfp"
)

// Image builds set this at link time. A missing packaged manifest must never
// silently change a WireGuard deployment into a full (WARP) deployment.
var manifestPath string

var (
	errInvalidPlan = errors.New("invalid gateway configuration")
	errManifest    = errors.New("E_CONFIG_INVALID: invalid image capability manifest")
	errUnavailable = errors.New("E_COMPONENT_UNAVAILABLE")
	errConflict    = errors.New("E_CONFIG_CONFLICT")
)

const (
	compWarp      = "warp"
	compWireguard = "wireguard"
	compKresd     = "kresd"
	compDnsproxy  = "dnsproxy"
)

var componentNames = [...]string{compWarp, compWireguard, "gost", "hev", compKresd, compDnsproxy, "dns_stub"}

type imageManifest struct {
	Schema     int             `json:"schema_version"`
	Variant    string          `json:"variant"`
	Components map[string]bool `json:"components"`
}

// The packaged image variants; the release matrix builds exactly these.
const (
	variantFull      = "full"
	variantWarpGost  = "warp-gost"
	variantWarpHev   = "warp-hev"
	variantWGGost    = "wg-gost"
	variantWGHev     = "wg-hev"
	variantWGGostHev = "wg-gost-hev"
)

func loadManifest(path string) (imageManifest, error) {
	if path == "" {
		m := imageManifest{Schema: 1, Variant: variantFull, Components: make(map[string]bool, len(componentNames))}
		for _, name := range componentNames {
			m.Components[name] = true
		}
		return m, nil
	}
	dirRoot, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return imageManifest{}, fmt.Errorf("%w: %w", errManifest, err)
	}
	data, readErr := dirRoot.ReadFile(filepath.Base(path))
	err = errors.Join(readErr, dirRoot.Close())
	if err != nil {
		return imageManifest{}, fmt.Errorf("%w: %w", errManifest, err)
	}
	var m imageManifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || dec.Decode(new(json.RawMessage)) != io.EOF || m.Schema != 1 || len(m.Components) != len(componentNames) {
		return imageManifest{}, errManifest
	}
	switch m.Variant {
	case variantFull, variantWarpGost, variantWarpHev, variantWGGost, variantWGHev, variantWGGostHev:
	default:
		return imageManifest{}, errManifest
	}
	for _, name := range componentNames {
		if _, ok := m.Components[name]; !ok {
			return imageManifest{}, errManifest
		}
	}
	return m, nil
}

func (m imageManifest) defaults() map[string]string {
	wg := strings.HasPrefix(m.Variant, "wg-")
	hev := strings.HasSuffix(m.Variant, "-hev")
	return map[string]string{
		"WARP_ENABLED":      strconv.FormatBool(!wg && m.Components["warp"]),
		"WIREGUARD_ENABLED": strconv.FormatBool(wg),
		"GOST_ENABLED":      strconv.FormatBool(!hev && m.Components["gost"]),
		"HEV_ENABLED":       strconv.FormatBool(hev && m.Components["hev"]),
	}
}

type runtimePlan struct {
	image   imageManifest
	cfg     config.Config
	environ []string
	hfp     hfpMonitorSpec
}

func activeComponents(cfg config.Config) map[string]bool {
	return map[string]bool{
		"warp":      cfg.WarpEnabled,
		"wireguard": cfg.WireguardEnabled || cfg.WGBootstrapConf != "",
		"gost":      cfg.GostEnabled,
		"hev":       cfg.Hev.Enabled,
		"kresd":     cfg.KresdEnabled,
		"dnsproxy":  cfg.DnsproxyEnabled,
		"dns_stub":  cfg.WarpEnabled || cfg.WireguardEnabled,
	}
}

// Preserve errors.Is for callers without exposing arbitrary YAML values, URLs,
// or key material from parser diagnostics to stderr or structured logging.
type configFailure struct{ cause error }

func (e configFailure) Unwrap() error { return e.cause }
func (e configFailure) Error() string {
	var pathErr *os.PathError
	if errors.As(e.cause, &pathErr) {
		return "E_CONFIG_MISSING: " + pathErr.Error()
	}
	return config.SafeError(e.cause)
}

func resolvePlan(environ []string, path string) (runtimePlan, error) {
	m, err := loadManifest(path)
	if err != nil {
		return runtimePlan{}, err
	}
	cfg, fileEnv, err := config.LoadWithDefaults(config.ParseEnvSlice(environ), m.defaults())
	if err != nil {
		return runtimePlan{}, configFailure{err}
	}
	p := runtimePlan{image: m, cfg: cfg, environ: config.MergeEnvSlice(environ, fileEnv)}
	if !cfg.WarpEnabled {
		p.environ = append(p.environ, "WARP_IPV4_DISABLE=", "WARP_IPV6_DISABLE=", "WG_BOOTSTRAP_CONF=")
	}
	p.hfp, err = parseHFPMonitorEnv(p.environ)
	if err != nil {
		return runtimePlan{}, configFailure{err}
	}
	if p.hfp.Enabled {
		if transport, transportErr := cfg.Transport(); transportErr == nil && transport == config.TransportWireGuard {
			p.hfp.Probe.Interface = "wg0"
			p.hfp.Probe.ValidationMode = hfp.ValidateHTTPResponse
		}
	}
	return p, nil
}

var validatePlanRoot = "/"

func (p *runtimePlan) validate() error {
	active := activeComponents(p.cfg)
	var failures []error
	for _, name := range componentNames {
		if active[name] && !p.image.Components[name] {
			failures = append(failures, fmt.Errorf("%w: %s is not included in %s", errUnavailable, name, p.image.Variant))
		}
	}
	if p.hfp.Enabled && !p.cfg.WarpEnabled && !p.cfg.WireguardEnabled {
		failures = append(failures, fmt.Errorf("%w: HFP requires an active transport", errConflict))
	}
	if p.image.Variant == variantWGGostHev && (p.cfg.WarpEnabled || p.cfg.WireguardEnabled) && p.cfg.GostEnabled == p.cfg.Hev.Enabled {
		failures = append(failures, fmt.Errorf("%w: %s requires exactly one of GOST_ENABLED or HEV_ENABLED", errConflict, variantWGGostHev))
	}
	if !p.cfg.WarpEnabled && !p.cfg.WireguardEnabled && (p.cfg.GostEnabled || p.cfg.Hev.Enabled || p.cfg.KresdEnabled || p.cfg.DnsproxyEnabled) {
		failures = append(failures, fmt.Errorf("%w: proxy and resolver services require an active transport", errConflict))
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}
	return validateDependencies(p.cfg, validatePlanRoot)
}
