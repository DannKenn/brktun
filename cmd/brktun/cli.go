//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/dannkenn/brktun/internal/config"
)

const (
	usage         = "usage: brktun [version | config validate | config effective | components list | components enabled]"
	redactedValue = "[redacted]"
)

type effectiveTunnelSettings struct {
	Address             []string `json:"address"`
	MTU                 int      `json:"mtu"`
	ListenPort          string   `json:"listen_port"`
	DNS                 []string `json:"dns"`
	IPv6Explicit        bool     `json:"ipv6_explicit"`
	IPv6                bool     `json:"ipv6"`
	PublicKey           string   `json:"public_key"`
	AllowedIPs          []string `json:"allowed_ips"`
	Endpoint            string   `json:"endpoint"`
	PersistentKeepalive string   `json:"persistent_keepalive"`
	PrivateKey          string   `json:"private_key"`
	PresharedKey        string   `json:"preshared_key"`
}

type effectiveSettings struct {
	WarpEnabled      bool   `json:"warp_enabled"`
	WireguardEnabled bool   `json:"wireguard_enabled"`
	GostEnabled      bool   `json:"gost_enabled"`
	HevEnabled       bool   `json:"hev_enabled"`
	KresdEnabled     bool   `json:"kresd_enabled"`
	DnsproxyEnabled  bool   `json:"dnsproxy_enabled"`
	ReadinessEnabled bool   `json:"readiness_enabled"`
	LogLevel         string `json:"log_level"`
	LogSource        bool   `json:"log_source"`
	GostArgs         string `json:"gost_args"`
	GostProxyURL     string `json:"gost_proxy_url"`
	LocalProbeURL    string `json:"local_probe_url"`

	// WARP lifecycle and tunables. The license key is a secret: only its
	// presence is reported.
	WarpLicenseConfigured  bool   `json:"warp_license_configured"`
	WarpRegisterWhenMDM    bool   `json:"warp_register_when_mdm_exists"`
	WarpSleep              string `json:"warp_sleep"`
	WarpAggressiveRecovery bool   `json:"warp_aggressive_recovery"`
	WarpDebugQLog          bool   `json:"warp_debug_qlog"`
	WarpStatsLogDisable    bool   `json:"warp_stats_log_disable"`
	WarpL4StatsBlock       bool   `json:"warp_l4_stats_block"`
	CacheFlush             bool   `json:"cache_flush"`
	CacheFlushAlways       bool   `json:"cache_flush_always"`
	CacheFlushAlwaysTime   string `json:"cache_flush_always_time"`
	WarpIPv6Disable        bool   `json:"warp_ipv6_disable"`
	WarpIPv4Disable        bool   `json:"warp_ipv4_disable"`

	// WireGuard transport, inline tunnel (secrets redacted) and recovery.
	WireguardConfig          string                  `json:"wireguard_config"`
	WireguardProbeConfigured bool                    `json:"wireguard_probe_configured"`
	WireguardHandshake       string                  `json:"wireguard_handshake_timeout"`
	WireguardBackoffMax      string                  `json:"wireguard_backoff_max"`
	WireguardProbeThreshold  int                     `json:"wireguard_probe_failure_threshold"`
	WireguardHandshakeMaxAge string                  `json:"wireguard_handshake_max_age"`
	WireguardTunnel          effectiveTunnelSettings `json:"wireguard_tunnel"`

	// Resolver services.
	KresdWorkerLogFile    string   `json:"kresd_worker_log_file"`
	KresdSupervisorLog    string   `json:"kresd_supervisor_log_file"`
	KresdListenInterfaces []string `json:"kresd_listen_interfaces"`
	DnsproxyListen        []string `json:"dnsproxy_listen_interfaces"`
	DNSUpstreams          []string `json:"dns_upstreams"`

	// DNSSEC canary.
	DNSSECMLDSAEnable     bool   `json:"dnssec_mldsa_enable"`
	DNSSECMLDSAProbeName  string `json:"dnssec_mldsa_probe_name"`
	DNSSECCanaryPositive  string `json:"dnssec_canary_positive_name"`
	DNSSECCanaryNegative  string `json:"dnssec_canary_negative_name"`
	DNSSECCanaryReadiness string `json:"dnssec_canary_readiness"`

	// GOST (arguments and proxy URL stay redacted above).
	GostAccessLogLevel  string `json:"gost_access_log_level"`
	GostNoiseLogDisable bool   `json:"gost_noise_log_disable"`

	// HEV native configuration, rendered from the validated tuning options.
	HevBinary           string `json:"hev_binary"`
	HevListenAddress    string `json:"hev_listen_address"`
	HevWorkers          int    `json:"hev_workers"`
	HevListenIPv6Only   bool   `json:"hev_listen_ipv6_only"`
	HevNativeMainConfig string `json:"hev_native_main_config"`
	HevNativeMiscConfig string `json:"hev_native_misc_config"`

	// Local network, routing and resolver integration.
	LocalCIDRs     []string `json:"local_cidrs"`
	LocalDNS       []string `json:"local_dns"`
	LocalDomains   []string `json:"local_domains"`
	LocalProbeName string   `json:"local_probe_name"`
	DefaultGateway string   `json:"default_gateway"`
	// UnderlayGateway is omitted when unset.
	UnderlayGateway string   `json:"warp_underlay_gateway,omitempty"`
	ExtraRoutes     []string `json:"extra_routes"`

	ResolvDebounce      string   `json:"resolv_debounce"`
	ResolvMaxWait       string   `json:"resolv_max_wait"`
	ResolvFlapMax       int      `json:"resolv_flap_max"`
	ResolvFlapWindow    string   `json:"resolv_flap_window"`
	ResolvFlapCooldown  string   `json:"resolv_flap_cooldown"`
	ResolvAcceptedAddrs []string `json:"resolv_accepted_addrs"`

	// Logging toggles and per-component levels.
	LogIncludeDisabled  bool              `json:"log_include_disabled"`
	LogStartupSummary   bool              `json:"log_startup_summary"`
	LogStateChangesOnly bool              `json:"log_state_changes_only"`
	LogComponents       map[string]string `json:"log_components"`

	// WAN probe tunables.
	WANInterval          string   `json:"wan_interval"`
	WANTimeout           string   `json:"wan_timeout"`
	WANRoundTimeout      string   `json:"wan_round_timeout"`
	WANSuccessQuorum     int      `json:"wan_success_quorum"`
	WANFailureThreshold  int      `json:"wan_failure_threshold"`
	WANRecoveryThreshold int      `json:"wan_recovery_threshold"`
	WANTargets           []string `json:"wan_targets"`
}

type effectiveReport struct {
	Variant      string            `json:"variant"`
	Transport    string            `json:"transport"`
	Components   map[string]bool   `json:"components"`
	HFP          bool              `json:"hfp_enabled"`
	WarpMode     string            `json:"warp_mode"`
	WarpProtocol string            `json:"warp_tunnel_protocol"`
	Settings     effectiveSettings `json:"settings"`
}

// durationString renders a duration as the operator wrote it (2s, 750ms).
func durationString(d time.Duration) string { return d.String() }

// redactedIfSet keeps an already-redacted marker only when a value is set.
func redactedIfSet(value string) string {
	if value == "" {
		return ""
	}
	return redactedValue
}

func newEffectiveSettings(view config.RedactedConfig) effectiveSettings {
	hevWorkers, hevIPv6Only, hevMain, hevMisc := view.Hev.NativeTuning()
	upstreams := make([]string, 0, len(view.DNSUpstreams))
	for _, upstream := range view.DNSUpstreams {
		upstreams = append(upstreams, upstream.String())
	}
	routes := make([]string, 0, len(view.ExtraRoutes))
	for _, route := range view.ExtraRoutes {
		routes = append(routes, route.String())
	}
	tunnel := view.WireguardTunnel
	tunnel.PublicKey = redactedIfSet(tunnel.PublicKey)
	tunnel.PrivateKey = redactedIfSet(tunnel.PrivateKey)
	tunnel.PresharedKey = redactedIfSet(tunnel.PresharedKey)
	return effectiveSettings{
		WarpEnabled:      view.WarpEnabled,
		WireguardEnabled: view.WireguardEnabled,
		GostEnabled:      view.GostEnabled,
		HevEnabled:       view.Hev.Enabled,
		KresdEnabled:     view.KresdEnabled,
		DnsproxyEnabled:  view.DnsproxyEnabled,
		ReadinessEnabled: view.ReadinessEnabled,
		LogLevel:         view.LogLevel,
		LogSource:        view.LogSource,
		GostArgs:         view.GostArgs,
		GostProxyURL:     view.GostProxyURL,
		LocalProbeURL:    view.LocalProbeURL,

		WarpLicenseConfigured:  view.LicenseKey != "",
		WarpRegisterWhenMDM:    view.RegisterWhenMDMExists,
		WarpSleep:              durationString(view.WarpSleep),
		WarpAggressiveRecovery: view.WarpAggressiveRecovery,
		WarpDebugQLog:          view.DebugEnableQLog,
		WarpStatsLogDisable:    view.WarpStatsLogDisable,
		WarpL4StatsBlock:       view.WarpL4StatsBlock,
		CacheFlush:             view.CacheFlush,
		CacheFlushAlways:       view.CacheFlushAlways,
		CacheFlushAlwaysTime:   view.CacheFlushAlwaysTime,
		WarpIPv6Disable:        view.WarpIPv6Disable,
		WarpIPv4Disable:        view.WarpIPv4Disable,

		WireguardConfig:          view.WireguardConfig,
		WireguardProbeConfigured: view.WireguardProbeConfigured,
		WireguardHandshake:       durationString(view.WGHandshakeTimeout),
		WireguardBackoffMax:      durationString(view.WGBackoffMax),
		WireguardProbeThreshold:  view.WGProbeFailureThreshold,
		WireguardHandshakeMaxAge: durationString(view.WGHandshakeMaxAge),
		WireguardTunnel: effectiveTunnelSettings{
			Address:             tunnel.Address,
			MTU:                 tunnel.MTU,
			ListenPort:          tunnel.ListenPort,
			DNS:                 tunnel.DNS,
			IPv6Explicit:        tunnel.IPv6Explicit,
			IPv6:                tunnel.IPv6,
			PublicKey:           tunnel.PublicKey,
			AllowedIPs:          tunnel.AllowedIPs,
			Endpoint:            tunnel.Endpoint,
			PersistentKeepalive: tunnel.PersistentKeepalive,
			PrivateKey:          tunnel.PrivateKey,
			PresharedKey:        tunnel.PresharedKey,
		},

		KresdWorkerLogFile:    view.KnotWorkerLogFile,
		KresdSupervisorLog:    view.KnotSupervisorLogFile,
		KresdListenInterfaces: view.KnotListenInterfaces,
		DnsproxyListen:        view.DnsproxyListenInterfaces,
		DNSUpstreams:          upstreams,

		DNSSECMLDSAEnable:     !view.DisableMLDSAProof,
		DNSSECMLDSAProbeName:  view.MLDSAProofName,
		DNSSECCanaryPositive:  view.DNSSECCanaryPositiveName,
		DNSSECCanaryNegative:  view.DNSSECCanaryNegativeName,
		DNSSECCanaryReadiness: string(view.DNSSECCanaryReadiness),

		GostAccessLogLevel:  view.GostAccessLogLevel,
		GostNoiseLogDisable: view.GostNoiseLogDisable,

		HevBinary:           view.Hev.Binary,
		HevListenAddress:    view.Hev.Listen.String(),
		HevWorkers:          hevWorkers,
		HevListenIPv6Only:   hevIPv6Only,
		HevNativeMainConfig: hevMain,
		HevNativeMiscConfig: hevMisc,

		LocalCIDRs:     view.LocalCIDRs,
		LocalDNS:       view.LocalDNS,
		LocalDomains:   view.LocalDomains,
		LocalProbeName: view.LocalProbeName,
		DefaultGateway: view.DefaultGateway,

		UnderlayGateway: view.WarpUnderlayGateway,
		ExtraRoutes:     routes,

		ResolvDebounce:      durationString(view.ResolvDebounce),
		ResolvMaxWait:       durationString(view.ResolvMaxWait),
		ResolvFlapMax:       view.ResolvFlapMax,
		ResolvFlapWindow:    durationString(view.ResolvFlapWindow),
		ResolvFlapCooldown:  durationString(view.ResolvFlapCooldown),
		ResolvAcceptedAddrs: view.ResolvAcceptedAddrs,

		LogIncludeDisabled:  view.LogIncludeDisabled,
		LogStartupSummary:   view.LogStartupSummary,
		LogStateChangesOnly: view.LogStateChangesOnly,
		LogComponents:       view.LogComponents,

		WANInterval:          durationString(view.WANProbe.Interval),
		WANTimeout:           durationString(view.WANProbe.Timeout),
		WANRoundTimeout:      durationString(view.WANProbe.RoundTimeout),
		WANSuccessQuorum:     view.WANProbe.SuccessQuorum,
		WANFailureThreshold:  view.WANProbe.FailureThreshold,
		WANRecoveryThreshold: view.WANProbe.RecoveryThreshold,
		WANTargets:           view.WANProbe.Targets,
	}
}

func command(args, environ []string, path string, out, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		version := buildVersion
		if version == "" {
			version = "dev"
		}
		if _, err := fmt.Fprintln(out, serviceName, version); err != nil {
			return 1
		}
		return 0
	}
	validConfig := len(args) == 2 && args[0] == "config" && (args[1] == "validate" || args[1] == "effective" || args[1] == "healthcheck")
	validComponents := len(args) == 2 && args[0] == "components" && (args[1] == "list" || args[1] == "enabled")
	if !validConfig && !validComponents {
		if _, err := fmt.Fprintln(stderr, usage); err != nil {
			return 2
		}
		return 2
	}
	plan, err := resolvePlan(environ, path)
	if err == nil {
		err = plan.report(args[1], out)
	}
	if err != nil {
		if _, writeErr := fmt.Fprintln(stderr, err); writeErr != nil {
			return 1
		}
		return 1
	}
	return 0
}

func (p *runtimePlan) report(action string, out io.Writer) error {
	cfg := &p.cfg
	switch action {
	case "validate":
		if err := p.validate(); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(out, "Configuration valid (%s)\n", p.image.Variant); err != nil {
			return fmt.Errorf("write configuration validation: %w", err)
		}
		return nil
	case "effective":
		// Never marshal Config or a raw environment. Even GOST arguments and
		// probe URLs may contain credentials, including arbitrary query keys.
		view := cfg.Redacted()
		view.GostArgs = redactedIfSet(view.GostArgs)
		view.GostProxyURL = redactedIfSet(view.GostProxyURL)
		view.LocalProbeURL = redactedIfSet(view.LocalProbeURL)
		transport, err := cfg.Transport()
		if err != nil {
			return fmt.Errorf("resolve effective transport: %w", err)
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(effectiveReport{
			Variant:      p.image.Variant,
			Transport:    string(transport),
			Components:   activeComponents(*cfg),
			HFP:          p.hfp.Enabled,
			WarpMode:     cfg.WarpMode,
			WarpProtocol: cfg.WarpTunnelProtocol,
			Settings:     newEffectiveSettings(view),
		}); err != nil {
			return fmt.Errorf("write effective configuration: %w", err)
		}
		return nil
	case "healthcheck":
		if _, err := fmt.Fprintf(out, "WARP_ENABLED=%t\nWIREGUARD_ENABLED=%t\nGOST_ENABLED=%t\nHEV_ENABLED=%t\nKRESD_ENABLED=%t\nDNSPROXY_ENABLED=%t\n", cfg.WarpEnabled, cfg.WireguardEnabled, cfg.GostEnabled, cfg.Hev.Enabled, cfg.KresdEnabled, cfg.DnsproxyEnabled); err != nil {
			return fmt.Errorf("write healthcheck configuration: %w", err)
		}
		return nil
	}
	active := activeComponents(*cfg)
	// Each heading is at least as wide as any value in its column.
	if _, err := fmt.Fprintf(out, "%-11s%-10s%-9s%s\n", "COMPONENT", "PACKAGED", "ENABLED", "CONFIGURED"); err != nil {
		return fmt.Errorf("write component headings: %w", err)
	}
	for _, name := range componentNames {
		enabled := active[name]
		if action == "enabled" && !enabled {
			continue
		}
		configured := "-"
		if enabled {
			configured = "no"
			if p.image.Components[name] && validateComponent(name, *cfg, validatePlanRoot) == nil {
				configured = "yes"
			}
		}
		if _, err := fmt.Fprintf(out, "%-11s%-10t%-9t%s\n", name, p.image.Components[name], enabled, configured); err != nil {
			return fmt.Errorf("write component %s: %w", name, err)
		}
	}
	return nil
}
