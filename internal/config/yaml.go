package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/dannkenn/brktun/internal/logging"
)

const (
	failoverProbeField = "failover.probe"

	// DefaultConfigPath is the pinned read-only mount path for WDNS config.yaml
	// inside the container. When absent (e.g. CI without a config file), the
	// gateway falls back to code defaults and any environment overrides.
	DefaultConfigPath = "/etc/wdns/config.yaml"

	// ConfigPathEnv optionally overrides DefaultConfigPath. When explicitly set
	// to a non-empty path, the file must exist and be valid YAML (fail-closed).
	ConfigPathEnv = "WDNS_CONFIG"

	// DefaultGostProxyURL is the default upstream proxy URL used by healthcheck
	// probes when gost.proxy_url / GOST_PROXY_URL is unset.
	DefaultGostProxyURL = "socks5h://127.0.0.1:1080"

	yamlBoolTrue   = "true"
	yamlBoolFalse  = "false"
	yamlKeyEnabled = "enabled"

	hfpzUsernameEnv = "HFPZ_USERNAME"
	hfpzPasswordEnv = "HFPZ_PASSWORD"
)

type yamlFieldKind uint8

const (
	yamlKindScalar yamlFieldKind = iota
	yamlKindBool
	yamlKindInvertedBool
	yamlKindBoolFlag
	yamlKindList
	yamlKindStringOrList
)

type yamlFieldSpec struct {
	envKey string
	kind   yamlFieldKind
}

// yamlSchema maps every supported two-level config.yaml key to its canonical
// internal configuration key and expected value type. Any section or key not
// present in this map is rejected at parse time (fail-closed).
var yamlSchema = map[string]map[string]yamlFieldSpec{
	"logging": {
		"level":              {envKey: "LOG_LEVEL", kind: yamlKindScalar},
		"source":             {envKey: "LOG_SOURCE", kind: yamlKindBool},
		"include_disabled":   {envKey: "LOG_INCLUDE_DISABLED", kind: yamlKindBool},
		"startup_summary":    {envKey: "LOG_STARTUP_SUMMARY", kind: yamlKindBool},
		"state_changes_only": {envKey: "LOG_STATE_CHANGES_ONLY", kind: yamlKindBool},
	},
	"readiness": {
		yamlKeyEnabled:  {envKey: "READINESS_ENABLED", kind: yamlKindBool},
		"hfpz_username": {envKey: hfpzUsernameEnv, kind: yamlKindScalar},
		"hfpz_password": {envKey: hfpzPasswordEnv, kind: yamlKindScalar},
	},
	"failover": {
		yamlKeyEnabled:            {envKey: "FAILOVER_ENABLED", kind: yamlKindBool},
		"primary_enabled":         {envKey: "FAILOVER_PRIMARY_ENABLED", kind: yamlKindBool},
		"standby_enabled":         {envKey: "FAILOVER_STANDBY_ENABLED", kind: yamlKindBool},
		"preempt_primary":         {envKey: "FAILOVER_PREEMPT_PRIMARY", kind: yamlKindBool},
		"listen":                  {envKey: "FAILOVER_LISTEN", kind: yamlKindScalar},
		"http_listen":             {envKey: "FAILOVER_HTTP_LISTEN", kind: yamlKindScalar},
		"primary":                 {envKey: "FAILOVER_PRIMARY", kind: yamlKindScalar},
		"standby":                 {envKey: "FAILOVER_STANDBY", kind: yamlKindScalar},
		"primary_hfp_url":         {envKey: "FAILOVER_PRIMARY_HFP_URL", kind: yamlKindScalar},
		"standby_hfp_url":         {envKey: "FAILOVER_STANDBY_HFP_URL", kind: yamlKindScalar},
		"hedge_attempt_reserve":   {envKey: "FAILOVER_HEDGE_ATTEMPT_RESERVE", kind: yamlKindScalar},
		"lab_uncalibrated":        {envKey: "FAILOVER_LAB_UNCALIBRATED", kind: yamlKindBool},
		"time_zone":               {envKey: "FAILOVER_TIME_ZONE", kind: yamlKindScalar},
		"peak_window":             {envKey: "FAILOVER_PEAK_WINDOW", kind: yamlKindScalar},
		"calibration_revision":    {envKey: "FAILOVER_CALIBRATION_REVISION", kind: yamlKindScalar},
		"quiet_primary_timing":    {envKey: "FAILOVER_QUIET_PRIMARY_TIMING", kind: yamlKindList},
		"quiet_standby_timing":    {envKey: "FAILOVER_QUIET_STANDBY_TIMING", kind: yamlKindList},
		"peak_primary_timing":     {envKey: "FAILOVER_PEAK_PRIMARY_TIMING", kind: yamlKindList},
		"peak_standby_timing":     {envKey: "FAILOVER_PEAK_STANDBY_TIMING", kind: yamlKindList},
		"probe_enabled":           {envKey: "FAILOVER_PROBE_ENABLED", kind: yamlKindBool},
		"probe_decision_enabled":  {envKey: "FAILOVER_PROBE_DECISION_ENABLED", kind: yamlKindBool},
		"probe_interval":          {envKey: "FAILOVER_PROBE_INTERVAL", kind: yamlKindScalar},
		"probe_timeout":           {envKey: "FAILOVER_PROBE_TIMEOUT", kind: yamlKindScalar},
		"probe_failure_threshold": {envKey: "FAILOVER_PROBE_FAILURE_THRESHOLD", kind: yamlKindScalar},
		"probe_success_threshold": {envKey: "FAILOVER_PROBE_SUCCESS_THRESHOLD", kind: yamlKindScalar},
		"probe_targets":           {envKey: "FAILOVER_PROBE_TARGETS", kind: yamlKindList},
	},
	"warp": {
		yamlKeyEnabled:             {envKey: "WARP_ENABLED", kind: yamlKindBool},
		"mode":                     {envKey: "WARP_MODE", kind: yamlKindScalar},
		"tunnel_protocol":          {envKey: "WARP_TUNNEL_PROTOCOL", kind: yamlKindScalar},
		"license_key":              {envKey: "WARP_LICENSE_KEY", kind: yamlKindScalar},
		"register_when_mdm_exists": {envKey: "REGISTER_WHEN_MDM_EXISTS", kind: yamlKindBoolFlag},
		"sleep":                    {envKey: "WARP_SLEEP", kind: yamlKindScalar},
		"aggressive_recovery":      {envKey: "WARP_AGGRESSIVE_RECOVERY", kind: yamlKindBool},
		"debug_qlog":               {envKey: "DEBUG_ENABLE_QLOG", kind: yamlKindBoolFlag},
		"stats_log_disable":        {envKey: "WARP_STATS_LOG_DISABLE", kind: yamlKindBoolFlag},
		"cache_flush":              {envKey: "CACHE_FLUSH", kind: yamlKindBoolFlag},
		"cache_flush_always":       {envKey: "CACHE_FLUSH_ALWAYS", kind: yamlKindBoolFlag},
		"cache_flush_always_time":  {envKey: "CACHE_FLUSH_ALWAYS_TIME", kind: yamlKindScalar},
		"l4_stats_block":           {envKey: "WARP_L4_STATS_BLOCK", kind: yamlKindBoolFlag},
		"ipv6_disable":             {envKey: "WARP_IPV6_DISABLE", kind: yamlKindBoolFlag},
		"ipv4_disable":             {envKey: "WARP_IPV4_DISABLE", kind: yamlKindBoolFlag},
		"underlay_gateway":         {envKey: "WARP_UNDERLAY_GATEWAY", kind: yamlKindScalar},
	},
	"wireguard": {
		yamlKeyEnabled:            {envKey: "WIREGUARD_ENABLED", kind: yamlKindBool},
		"config":                  {envKey: "WIREGUARD_CONFIG", kind: yamlKindScalar},
		"private_key":             {envKey: envWGPrivateKey, kind: yamlKindScalar},
		"address":                 {envKey: envWGAddress, kind: yamlKindStringOrList},
		"mtu":                     {envKey: envWGMTU, kind: yamlKindScalar},
		"listen_port":             {envKey: envWGListenPort, kind: yamlKindScalar},
		"dns":                     {envKey: envWGDNS, kind: yamlKindStringOrList},
		"ipv6":                    {envKey: envWGIPv6, kind: yamlKindBool},
		"public_key":              {envKey: envWGPublicKey, kind: yamlKindScalar},
		"preshared_key":           {envKey: envWGPresharedKey, kind: yamlKindScalar},
		"allowed_ips":             {envKey: envWGAllowedIPs, kind: yamlKindStringOrList},
		"endpoint":                {envKey: envWGEndpoint, kind: yamlKindScalar},
		"persistent_keepalive":    {envKey: envWGKeepalive, kind: yamlKindScalar},
		"probe_url":               {envKey: "WIREGUARD_PROBE_URL", kind: yamlKindScalar},
		"handshake_timeout":       {envKey: "WDNS_WG_HANDSHAKE_TIMEOUT", kind: yamlKindScalar},
		"backoff_max":             {envKey: "WDNS_WG_BACKOFF_MAX", kind: yamlKindScalar},
		"probe_failure_threshold": {envKey: "WDNS_WG_PROBE_FAILURE_THRESHOLD", kind: yamlKindScalar},
		"handshake_max_age":       {envKey: "WDNS_WG_HANDSHAKE_MAX_AGE", kind: yamlKindScalar},
	},
	"kresd": {
		yamlKeyEnabled:        {envKey: "KRESD_ENABLED", kind: yamlKindBool},
		"worker_log_file":     {envKey: "KNOT_WORKER_LOG_FILE", kind: yamlKindScalar},
		"supervisor_log_file": {envKey: "KNOT_SUPERVISOR_LOG_FILE", kind: yamlKindScalar},
		"listen_interfaces":   {envKey: "KNOT_LISTEN_INTERFACES", kind: yamlKindStringOrList},
	},
	"dnsproxy": {
		yamlKeyEnabled:      {envKey: "DNSPROXY_ENABLED", kind: yamlKindBool},
		"listen_interfaces": {envKey: "DNSPROXY_LISTEN_INTERFACES", kind: yamlKindStringOrList},
	},
	"dns": {
		"upstreams": {envKey: "WDNS_DNS_UPSTREAMS", kind: yamlKindStringOrList},
	},
	"dnssec": {
		"mldsa_enable":         {envKey: "WDNS_DNSSEC_MLDSA_DISABLE", kind: yamlKindInvertedBool},
		"mldsa_probe_name":     {envKey: "WDNS_DNSSEC_MLDSA_PROBE_NAME", kind: yamlKindScalar},
		"canary_positive_name": {envKey: "WDNS_DNSSEC_CANARY_POSITIVE_NAME", kind: yamlKindScalar},
		"canary_negative_name": {envKey: "WDNS_DNSSEC_CANARY_NEGATIVE_NAME", kind: yamlKindScalar},
		"canary_readiness":     {envKey: "WDNS_DNSSEC_CANARY_READINESS", kind: yamlKindScalar},
	},
	"gost": {
		yamlKeyEnabled:      {envKey: "GOST_ENABLED", kind: yamlKindBool},
		"args":              {envKey: "GOST_ARGS", kind: yamlKindScalar},
		"proxy_url":         {envKey: "GOST_PROXY_URL", kind: yamlKindScalar},
		"access_log_level":  {envKey: "GOST_ACCESS_LOG_LEVEL", kind: yamlKindScalar},
		"noise_log_disable": {envKey: "GOST_NOISE_LOG_DISABLE", kind: yamlKindBoolFlag},
	},
	"hev": {
		yamlKeyEnabled:           {envKey: hevEnabledEnv, kind: yamlKindBool},
		"binary":                 {envKey: hevBinaryEnv, kind: yamlKindScalar},
		"listen_address":         {envKey: hevListenAddressEnv, kind: yamlKindScalar},
		"username":               {envKey: hevUsernameEnv, kind: yamlKindScalar},
		"password":               {envKey: hevPasswordEnv, kind: yamlKindScalar},
		"workers":                {envKey: "HEV_WORKERS", kind: yamlKindScalar},
		"port":                   {envKey: "HEV_PORT", kind: yamlKindScalar},
		"listen_ipv6_only":       {envKey: "HEV_LISTEN_IPV6_ONLY", kind: yamlKindBool},
		"tcp_fastopen":           {envKey: "HEV_TCP_FASTOPEN", kind: yamlKindBool},
		"udp_port":               {envKey: "HEV_UDP_PORT", kind: yamlKindScalar},
		"udp_listen_address":     {envKey: "HEV_UDP_LISTEN_ADDRESS", kind: yamlKindScalar},
		"udp_public_address_v4":  {envKey: "HEV_UDP_PUBLIC_ADDRESS_V4", kind: yamlKindScalar},
		"udp_public_address_v6":  {envKey: "HEV_UDP_PUBLIC_ADDRESS_V6", kind: yamlKindScalar},
		"bind_address":           {envKey: "HEV_BIND_ADDRESS", kind: yamlKindScalar},
		"bind_address_v4":        {envKey: "HEV_BIND_ADDRESS_V4", kind: yamlKindScalar},
		"bind_address_v6":        {envKey: "HEV_BIND_ADDRESS_V6", kind: yamlKindScalar},
		"bind_interface":         {envKey: "HEV_BIND_INTERFACE", kind: yamlKindScalar},
		"domain_address_type":    {envKey: "HEV_DOMAIN_ADDRESS_TYPE", kind: yamlKindScalar},
		"mark":                   {envKey: "HEV_MARK", kind: yamlKindScalar},
		"task_stack_size":        {envKey: "HEV_TASK_STACK_SIZE", kind: yamlKindScalar},
		"udp_recv_buffer_size":   {envKey: "HEV_UDP_RECV_BUFFER_SIZE", kind: yamlKindScalar},
		"udp_copy_buffer_nums":   {envKey: "HEV_UDP_COPY_BUFFER_NUMS", kind: yamlKindScalar},
		"connect_timeout":        {envKey: "HEV_CONNECT_TIMEOUT", kind: yamlKindScalar},
		"tcp_read_write_timeout": {envKey: "HEV_TCP_READ_WRITE_TIMEOUT", kind: yamlKindScalar},
		"udp_new_timeout":        {envKey: "HEV_UDP_NEW_TIMEOUT", kind: yamlKindScalar},
		"udp_read_write_timeout": {envKey: "HEV_UDP_READ_WRITE_TIMEOUT", kind: yamlKindScalar},
		"limit_nofile":           {envKey: "HEV_LIMIT_NOFILE", kind: yamlKindScalar},
		"log_file":               {envKey: "HEV_LOG_FILE", kind: yamlKindScalar},
		"log_level":              {envKey: "HEV_LOG_LEVEL", kind: yamlKindScalar},
	},
	"local_network": {
		"cidrs":      {envKey: "WDNS_LOCAL_CIDRS", kind: yamlKindList},
		"dns":        {envKey: "WDNS_LOCAL_DNS", kind: yamlKindList},
		"domains":    {envKey: "WDNS_LOCAL_DOMAINS", kind: yamlKindList},
		"probe_name": {envKey: "WDNS_LOCAL_PROBE_NAME", kind: yamlKindScalar},
		"probe_url":  {envKey: "WDNS_LOCAL_PROBE_URL", kind: yamlKindScalar},
	},
	"routing": {
		"default_gateway": {envKey: "WDNS_DEFAULT_GATEWAY", kind: yamlKindScalar},
		"extra_routes":    {envKey: "WDNS_EXTRA_ROUTES", kind: yamlKindList},
	},
	"resolv": {
		"debounce_ms":     {envKey: "RESOLV_DEBOUNCE_MS", kind: yamlKindScalar},
		"max_wait_ms":     {envKey: "RESOLV_MAX_WAIT_MS", kind: yamlKindScalar},
		"flap_max":        {envKey: "RESOLV_FLAP_MAX", kind: yamlKindScalar},
		"flap_window_s":   {envKey: "RESOLV_FLAP_WINDOW_S", kind: yamlKindScalar},
		"flap_cooldown_s": {envKey: "RESOLV_FLAP_COOLDOWN_S", kind: yamlKindScalar},
		"accepted_addrs":  {envKey: "RESOLV_ACCEPTED_ADDRS", kind: yamlKindList},
	},
	"wan": {
		"interval":           {envKey: "WAN_PROBE_INTERVAL", kind: yamlKindScalar},
		"timeout":            {envKey: "WAN_PROBE_TIMEOUT", kind: yamlKindScalar},
		"round_timeout":      {envKey: "WAN_PROBE_ROUND_TIMEOUT", kind: yamlKindScalar},
		"success_quorum":     {envKey: "WAN_PROBE_QUORUM", kind: yamlKindScalar},
		"failure_threshold":  {envKey: "WAN_PROBE_FAILURE_THRESHOLD", kind: yamlKindScalar},
		"recovery_threshold": {envKey: "WAN_PROBE_RECOVERY_THRESHOLD", kind: yamlKindScalar},
		"targets":            {envKey: "WAN_PROBE_TARGETS", kind: yamlKindList},
	},
}

type yamlValue struct {
	isList bool
	scalar string
	list   []string
	line   int
}

type yamlParser struct {
	sections        map[string]map[string]yamlValue
	currentSection  string
	sectionIndent   int
	componentIndent int
	componentsOpen  bool
	probeOpen       bool
	probeIndent     int
	pendingListKey  string
	pendingIndent   int
	pendingLine     int
}

// ParseYAML parses a strict two-level WDNS config.yaml document into the
// canonical environment-key map consumed by ParseEnvironment. Unknown sections,
// unknown keys, duplicate keys, tab indentation, and type mismatches are
// rejected fail-closed.
func ParseYAML(data []byte) (map[string]string, error) {
	sections, err := parseSections(data)
	if err != nil {
		return nil, err
	}
	return convertParsedYAML(sections)
}

func parseSections(data []byte) (map[string]map[string]yamlValue, error) {
	p := &yamlParser{
		sections:      make(map[string]map[string]yamlValue),
		sectionIndent: -1,
	}
	// Editors on Windows prefix a byte order mark.
	lines := strings.Split(strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r\n", "\n"), "\n")
	for idx, rawLine := range lines {
		if err := p.processLine(idx+1, rawLine); err != nil {
			return nil, err
		}
	}
	p.flushPendingList()
	return p.sections, nil
}

func (p *yamlParser) processLine(lineNo int, rawLine string) error {
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return nil
	}
	if trimmed == "---" || trimmed == "..." {
		p.flushPendingList()
		return nil
	}
	indent, err := countLeadingSpaces(rawLine, lineNo)
	if err != nil {
		return err
	}
	content := rawLine[indent:]
	if p.componentsOpen && indent > p.componentIndent {
		return p.parseComponentLine(lineNo, indent, content)
	}
	p.componentsOpen = false
	if p.pendingListKey != "" {
		if handled, err := p.tryListItem(lineNo, indent, content); handled || err != nil {
			return err
		}
		p.flushPendingList()
	}
	if p.probeOpen && indent > p.probeIndent {
		return p.parseProbeLine(lineNo, indent, content)
	}
	p.probeOpen = false
	if indent == 0 {
		return p.parseSectionLine(lineNo, content)
	}
	return p.parseFieldLine(lineNo, indent, content)
}

func (p *yamlParser) tryListItem(lineNo, indent int, content string) (bool, error) {
	if indent < p.pendingIndent || !isYAMLListItem(content) {
		return false, nil
	}
	rawItem := strings.TrimSpace(strings.TrimPrefix(content, "-"))
	item, err := parseYAMLScalar(rawItem, lineNo)
	if err != nil {
		return true, err
	}
	sec := p.sections[p.currentSection]
	val := sec[p.pendingListKey]
	val.isList = true
	val.list = append(val.list, item)
	sec[p.pendingListKey] = val
	return true, nil
}

func (p *yamlParser) flushPendingList() {
	if p.pendingListKey == "" {
		return
	}
	sec := p.sections[p.currentSection]
	if _, exists := sec[p.pendingListKey]; !exists {
		sec[p.pendingListKey] = yamlValue{isList: false, scalar: "", line: p.pendingLine}
	}
	p.pendingListKey = ""
	p.pendingIndent = 0
	p.pendingLine = 0
}

func (p *yamlParser) parseSectionLine(lineNo int, content string) error {
	key, rest, ok := splitYAMLKeyValue(content)
	if !ok {
		return &yamlParseError{line: lineNo, err: errYAMLExpectedTopLevelSection}
	}
	if _, allowed := yamlSchema[key]; !allowed {
		return &yamlParseError{line: lineNo, field: key, err: fmt.Errorf("%w %q", errYAMLUnknownSection, key)}
	}
	if _, dup := p.sections[key]; dup {
		return &yamlParseError{line: lineNo, field: key, err: fmt.Errorf("%w %q", errYAMLDuplicateSection, key)}
	}
	cleanedRest := stripYAMLComment(rest)
	if cleanedRest != "" && cleanedRest != "{}" {
		return &yamlParseError{line: lineNo, field: key, err: fmt.Errorf("%w: section %q, got %q", errYAMLSectionMustBeMapping, key, cleanedRest)}
	}
	p.sections[key] = make(map[string]yamlValue)
	p.currentSection = key
	p.sectionIndent = -1
	return nil
}

func (p *yamlParser) parseFieldLine(lineNo, indent int, content string) error {
	if p.currentSection == "" {
		return &yamlParseError{line: lineNo, err: errYAMLIndentedOutsideSection}
	}
	if isYAMLListItem(content) {
		return &yamlParseError{line: lineNo, err: errYAMLUnexpectedListItem}
	}
	if p.sectionIndent == -1 {
		p.sectionIndent = indent
	} else if indent != p.sectionIndent {
		return &yamlParseError{line: lineNo, err: fmt.Errorf("%w (got %d spaces, want %d)", errYAMLInconsistentIndent, indent, p.sectionIndent)}
	}
	key, rest, ok := splitYAMLKeyValue(content)
	if !ok {
		return &yamlParseError{line: lineNo, field: p.currentSection, err: fmt.Errorf("%w inside section %q", errYAMLExpectedKeyValue, p.currentSection)}
	}
	if p.currentSection == "failover" && key == "probe" {
		if _, dup := p.sections[p.currentSection][key]; dup {
			return &yamlParseError{line: lineNo, field: key, err: errYAMLDuplicateKey}
		}
		if strings.TrimSpace(stripYAMLComment(rest)) != "" {
			return &yamlParseError{line: lineNo, field: failoverProbeField, err: errYAMLSectionMustBeMapping}
		}
		p.sections[p.currentSection][key] = yamlValue{line: lineNo}
		p.probeOpen = true
		p.probeIndent = indent
		return nil
	}
	if p.currentSection == "logging" && key == "components" {
		if _, dup := p.sections[p.currentSection][key]; dup {
			return &yamlParseError{line: lineNo, field: key, err: fmt.Errorf("%w %q in section %q", errYAMLDuplicateKey, key, p.currentSection)}
		}
		if strings.TrimSpace(stripYAMLComment(rest)) != "" {
			return &yamlParseError{line: lineNo, field: yamlSectionLoggingComponents, err: errYAMLSectionMustBeMapping}
		}
		p.sections[p.currentSection][key] = yamlValue{line: lineNo}
		p.componentsOpen = true
		p.componentIndent = indent
		return nil
	}
	if _, allowed := yamlSchema[p.currentSection][key]; !allowed {
		return &yamlParseError{line: lineNo, field: key, err: fmt.Errorf("%w %q in section %q", errYAMLUnknownKey, key, p.currentSection)}
	}
	sec := p.sections[p.currentSection]
	if _, dup := sec[key]; dup {
		return &yamlParseError{line: lineNo, field: key, err: fmt.Errorf("%w %q in section %q", errYAMLDuplicateKey, key, p.currentSection)}
	}
	cleanedRest := stripYAMLComment(rest)
	if cleanedRest == "" {
		p.pendingListKey = key
		p.pendingIndent = indent
		p.pendingLine = lineNo
		return nil
	}
	if strings.HasPrefix(cleanedRest, "[") {
		items, err := parseYAMLInlineList(cleanedRest, lineNo)
		if err != nil {
			return err
		}
		sec[key] = yamlValue{isList: true, list: items, line: lineNo}
		return nil
	}
	scalar, err := parseYAMLScalar(cleanedRest, lineNo)
	if err != nil {
		return err
	}
	sec[key] = yamlValue{isList: false, scalar: scalar, line: lineNo}
	return nil
}

func (p *yamlParser) parseProbeLine(lineNo, indent int, content string) error {
	if indent <= p.probeIndent {
		return &yamlParseError{line: lineNo, field: failoverProbeField, err: errYAMLInconsistentIndent}
	}
	if isYAMLListItem(content) {
		return &yamlParseError{line: lineNo, field: failoverProbeField, err: errYAMLUnexpectedListItem}
	}
	key, rest, ok := splitYAMLKeyValue(content)
	if !ok {
		return &yamlParseError{line: lineNo, field: failoverProbeField, err: errYAMLExpectedKeyValue}
	}
	key = "probe_" + key
	spec, allowed := yamlSchema["failover"][key]
	if !allowed {
		return &yamlParseError{line: lineNo, field: key, err: fmt.Errorf("%w %q in section %q", errYAMLUnknownKey, key, p.currentSection)}
	}
	sec := p.sections[p.currentSection]
	if _, dup := sec[key]; dup {
		return &yamlParseError{line: lineNo, field: key, err: errYAMLDuplicateKey}
	}
	rest = stripYAMLComment(rest)
	if rest == "" {
		p.pendingListKey = key
		p.pendingIndent = indent
		p.pendingLine = lineNo
		return nil
	}
	if strings.HasPrefix(rest, "[") {
		items, err := parseYAMLInlineList(rest, lineNo)
		if err != nil {
			return err
		}
		sec[key] = yamlValue{isList: true, list: items, line: lineNo}
		return nil
	}
	scalar, err := parseYAMLScalar(rest, lineNo)
	if err != nil {
		return err
	}
	if spec.kind != yamlKindList {
		sec[key] = yamlValue{scalar: scalar, line: lineNo}
		return nil
	}
	return &yamlParseError{line: lineNo, field: failoverProbeField + "." + strings.TrimPrefix(key, "probe_"), err: errYAMLMustBeList}
}

func (p *yamlParser) parseComponentLine(lineNo, indent int, content string) error {
	if indent <= p.componentIndent || isYAMLListItem(content) {
		return &yamlParseError{line: lineNo, field: "logging.components", err: errYAMLInconsistentIndent}
	}
	key, rest, ok := splitYAMLKeyValue(content)
	if !ok {
		return &yamlParseError{line: lineNo, field: "logging.components", err: errYAMLExpectedKeyValue}
	}
	name := strings.ToLower(strings.TrimSpace(key))
	if !logging.ValidComponent(logging.Component(name)) {
		return &yamlParseError{line: lineNo, field: "logging.components", err: fmt.Errorf("%w %q", errYAMLUnknownKey, key)}
	}
	envKey := "LOG_COMPONENT_" + strings.ToUpper(name)
	if _, exists := p.sections["logging"][envKey]; exists {
		return &yamlParseError{line: lineNo, field: "logging.components." + name, err: errYAMLDuplicateKey}
	}
	value, err := parseYAMLScalar(stripYAMLComment(rest), lineNo)
	if err != nil {
		return err
	}
	p.sections["logging"][envKey] = yamlValue{scalar: value, line: lineNo}
	return nil
}

func convertParsedYAML(sections map[string]map[string]yamlValue) (map[string]string, error) {
	out := make(map[string]string)
	for secName, fields := range sections {
		secSchema := yamlSchema[secName]
		for fieldName, val := range fields {
			if secName == "logging" && strings.HasPrefix(fieldName, "LOG_COMPONENT_") {
				// parseComponentLine records component levels as scalars.
				out[fieldName] = val.scalar
				continue
			}
			spec, ok := secSchema[fieldName]
			if !ok {
				continue
			}
			fullKey := secName + "." + fieldName
			converted, err := convertYAMLField(fullKey, spec.kind, val)
			if err != nil {
				return nil, err
			}
			out[spec.envKey] = converted
		}
	}
	return out, nil
}

func convertYAMLField(fullKey string, kind yamlFieldKind, val yamlValue) (string, error) {
	switch kind {
	case yamlKindScalar:
		if val.isList {
			return "", &yamlParseError{line: val.line, field: fullKey, err: fmt.Errorf("%s %w", fullKey, errYAMLMustBeScalar)}
		}
		return val.scalar, nil
	case yamlKindBool:
		if val.isList {
			return "", &yamlParseError{line: val.line, field: fullKey, err: fmt.Errorf("%s %w", fullKey, errYAMLMustBeBoolean)}
		}
		return normalizeYAMLBool(fullKey, val.scalar, val.line)
	case yamlKindInvertedBool:
		if val.isList {
			return "", &yamlParseError{line: val.line, field: fullKey, err: fmt.Errorf("%s %w", fullKey, errYAMLMustBeBoolean)}
		}
		b, err := normalizeYAMLBool(fullKey, val.scalar, val.line)
		if err != nil {
			return "", err
		}
		if b == yamlBoolTrue {
			return yamlBoolFalse, nil
		}
		return yamlBoolTrue, nil
	case yamlKindBoolFlag:
		if val.isList {
			return "", &yamlParseError{line: val.line, field: fullKey, err: fmt.Errorf("%s %w", fullKey, errYAMLMustBeBoolean)}
		}
		b, err := normalizeYAMLBool(fullKey, val.scalar, val.line)
		if err != nil {
			return "", err
		}
		if b == yamlBoolTrue {
			return "1", nil
		}
		return "", nil
	case yamlKindList:
		if !val.isList {
			if strings.TrimSpace(val.scalar) == "" {
				return "", nil
			}
			return "", &yamlParseError{line: val.line, field: fullKey, err: fmt.Errorf("%s %w", fullKey, errYAMLMustBeList)}
		}
		return strings.Join(val.list, ","), nil
	case yamlKindStringOrList:
		if val.isList {
			return strings.Join(val.list, ","), nil
		}
		return val.scalar, nil
	default:
		return "", fmt.Errorf("config.yaml line %d: unsupported field kind for %s", val.line, fullKey)
	}
}

func normalizeYAMLBool(fullKey, raw string, lineNo int) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return "", nil
	case yamlBoolTrue, "1":
		return yamlBoolTrue, nil
	case yamlBoolFalse, "0":
		return yamlBoolFalse, nil
	default:
		return "", &yamlParseError{line: lineNo, field: fullKey, err: fmt.Errorf("%w: %s %q", errYAMLInvalidBoolean, fullKey, raw)}
	}
}

func countLeadingSpaces(line string, lineNo int) (int, error) {
	n := 0
	for n < len(line) {
		switch line[n] {
		case ' ':
			n++
		case '\t':
			return 0, &yamlParseError{line: lineNo, err: errYAMLTabIndentation}
		default:
			return n, nil
		}
	}
	return n, nil
}

func isYAMLListItem(content string) bool {
	return content == "-" || strings.HasPrefix(content, "- ")
}

func splitYAMLKeyValue(content string) (key, rest string, ok bool) {
	idx := strings.IndexByte(content, ':')
	if idx <= 0 {
		return "", "", false
	}
	if idx+1 < len(content) && content[idx+1] != ' ' && content[idx+1] != '\t' {
		return "", "", false
	}
	key = strings.TrimSpace(content[:idx])
	if key == "" || strings.ContainsAny(key, " \t#\"'") {
		return "", "", false
	}
	return key, strings.TrimSpace(content[idx+1:]), true
}

func stripYAMLComment(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var quote byte
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			escaped = false
			continue
		}
		if quote == '"' && c == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			return strings.TrimSpace(raw[:i])
		}
	}
	return strings.TrimSpace(raw)
}

func parseYAMLScalar(raw string, lineNo int) (string, error) {
	cleaned := stripYAMLComment(raw)
	if cleaned == "" || cleaned == "null" || cleaned == "~" {
		return "", nil
	}
	if strings.HasPrefix(cleaned, `"`) {
		return unquoteYAMLDouble(cleaned, lineNo)
	}
	if strings.HasPrefix(cleaned, `'`) {
		return unquoteYAMLSingle(cleaned, lineNo)
	}
	return cleaned, nil
}

func unquoteYAMLDouble(raw string, lineNo int) (string, error) {
	if len(raw) < 2 || raw[len(raw)-1] != '"' {
		return "", &yamlParseError{line: lineNo, err: errYAMLUnterminatedDoubleQuote}
	}
	var b strings.Builder
	b.Grow(len(raw) - 2)
	for i := 1; i < len(raw)-1; i++ {
		if raw[i] != '\\' {
			b.WriteByte(raw[i])
			continue
		}
		i++
		if i >= len(raw)-1 {
			return "", &yamlParseError{line: lineNo, err: errYAMLTrailingEscape}
		}
		switch raw[i] {
		case '\\', '"', '/':
			b.WriteByte(raw[i])
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		default:
			return "", &yamlParseError{line: lineNo, err: fmt.Errorf("%w \\%c", errYAMLUnsupportedEscape, raw[i])}
		}
	}
	return b.String(), nil
}

func unquoteYAMLSingle(raw string, lineNo int) (string, error) {
	if len(raw) < 2 || raw[len(raw)-1] != '\'' {
		return "", &yamlParseError{line: lineNo, err: errYAMLUnterminatedSingleQuote}
	}
	inner := raw[1 : len(raw)-1]
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\'' {
			if i+1 < len(inner) && inner[i+1] == '\'' {
				b.WriteByte('\'')
				i++
				continue
			}
			return "", &yamlParseError{line: lineNo, err: errYAMLUnescapedSingleQuote}
		}
		b.WriteByte(inner[i])
	}
	return b.String(), nil
}

func parseYAMLInlineList(raw string, lineNo int) ([]string, error) {
	if !strings.HasPrefix(raw, "[") || !strings.HasSuffix(raw, "]") {
		return nil, &yamlParseError{line: lineNo, err: fmt.Errorf("%w %q", errYAMLMalformedInlineList, raw)}
	}
	inner := strings.TrimSpace(raw[1 : len(raw)-1])
	if inner == "" {
		return []string{}, nil
	}
	tokens, err := splitYAMLFlowItems(inner, lineNo)
	if err != nil {
		return nil, err
	}
	items := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		item, err := parseYAMLScalar(tok, lineNo)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func splitYAMLFlowItems(inner string, lineNo int) ([]string, error) {
	var items []string
	var quote byte
	escaped := false
	start := 0
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			escaped = false
			continue
		}
		if quote == '"' && c == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case ',':
			items = append(items, strings.TrimSpace(inner[start:i]))
			start = i + 1
		}
	}
	if quote != 0 {
		return nil, &yamlParseError{line: lineNo, err: errYAMLUnterminatedListQuote}
	}
	items = append(items, strings.TrimSpace(inner[start:]))
	return items, nil
}

// LoadConfigFile reads and parses a WDNS config.yaml file. When required is
// false and the file does not exist, it returns nil, nil so callers can fall
// back to defaults. Any read or parse error fails closed.
func LoadConfigFile(path string, required bool) (map[string]string, error) {
	sections, err := loadSections(path, required)
	if err != nil {
		return nil, err
	}
	return convertParsedYAML(sections)
}

func loadSections(path string, required bool) (map[string]map[string]yamlValue, error) {
	cleaned := filepath.Clean(path)
	data, err := os.ReadFile(cleaned)
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return map[string]map[string]yamlValue{}, nil
		}
		return nil, fmt.Errorf("read config file %q: %w", cleaned, err)
	}
	return parseSections(data)
}

// ParseEnvSlice converts a KEY=VALUE slice (such as os.Environ()) into a map.
func ParseEnvSlice(environ []string) map[string]string {
	values := make(map[string]string, len(environ))
	for _, entry := range environ {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			values[key] = value
		}
	}
	return values
}

// LoadFromFileAndEnv loads WDNS configuration from config.yaml (using
// WDNS_CONFIG if set, otherwise DefaultConfigPath if present), overlays any
// explicitly set environment variables from env, and validates the result.
// It returns the parsed Config and the YAML-derived env map (without secrets
// stripped; callers passing env to child processes should use MergeEnvSlice).
func LoadFromFileAndEnv(env map[string]string) (Config, map[string]string, error) {
	return LoadWithDefaults(env, nil)
}

// LoadWithDefaults resolves service activation before interpreting service
// options. A nil profile retains the standalone configuration parser defaults.
func LoadWithDefaults(env, defaults map[string]string) (Config, map[string]string, error) {
	configPath := DefaultConfigPath
	required := false
	if custom := strings.TrimSpace(env[ConfigPathEnv]); custom != "" {
		configPath = custom
		required = true
	}
	sections, err := loadSections(configPath, required)
	if err != nil {
		return Config{}, nil, err
	}
	merged := make(map[string]string, len(env)+len(sections))
	for key, value := range env {
		if !unsetEnv(key, value) {
			merged[key] = value
		}
	}
	if defaults != nil {
		if err := applyProfile(sections, merged, defaults); err != nil {
			return Config{}, nil, err
		}
	}
	yamlEnv, err := convertParsedYAML(sections)
	if err != nil {
		return Config{}, nil, err
	}
	for key, value := range yamlEnv {
		if _, exists := merged[key]; !exists {
			merged[key] = value
		}
	}
	if defaults != nil {
		for _, section := range serviceSections {
			key := yamlSchema[section][yamlKeyEnabled].envKey
			if strings.TrimSpace(env[key]) == "" {
				yamlEnv[key] = merged[key]
			}
		}
	}
	cfg, err := ParseEnvironment(merged)
	if err != nil {
		return Config{}, nil, err
	}
	return cfg, yamlEnv, nil
}

// unsetEnv reports whether an environment entry counts as unset, so that
// config.yaml and profile defaults apply. The WARP address-family flags are the
// exception: set but empty overrides config.yaml and restores dual-stack.
func unsetEnv(key, value string) bool {
	return strings.TrimSpace(value) == "" && key != "WARP_IPV4_DISABLE" && key != "WARP_IPV6_DISABLE"
}

var serviceSections = [...]string{string(TransportWARP), string(TransportWireGuard), "gost", "hev", "kresd", "dnsproxy"}

// Transport switches are resolved first: deny-all never implicitly enables a
// proxy, but an explicit request is retained for conflict reporting.
func applyProfile(sections map[string]map[string]yamlValue, env, defaults map[string]string) error {
	transport := false
	for _, section := range serviceSections {
		key := yamlSchema[section][yamlKeyEnabled].envKey
		raw, overridden := env[key]
		fields := sections[section]
		if value, ok := fields[yamlKeyEnabled]; ok {
			flag, err := convertYAMLField(section+".enabled", yamlKindBool, value)
			if err != nil {
				return err
			}
			if !overridden {
				raw = flag
			}
		}
		if strings.TrimSpace(raw) == "" {
			raw = defaults[key]
			if !transport && (section == "gost" || section == "hev") {
				raw = yamlBoolFalse
			}
		}
		enabled, err := parseEnvBool(key, raw, section == string(TransportWARP))
		if err != nil {
			return err
		}
		if enabled {
			env[key] = yamlBoolTrue
			transport = transport || section == string(TransportWARP) || section == string(TransportWireGuard)
			continue
		}
		env[key] = yamlBoolFalse
		for field, spec := range yamlSchema[section] {
			if field != yamlKeyEnabled {
				delete(fields, field)
				delete(env, spec.envKey)
			}
		}
	}
	return nil
}

// MergeEnvSlice returns a copy of base augmented with non-secret keys from
// yamlEnv that base leaves unset (absent or blank; a blank entry is replaced).
// Secret keys (WARP_LICENSE_KEY, WireGuard keys, HEV_PASSWORD, HFPZ_PASSWORD)
// are never injected into child process environments.
func MergeEnvSlice(base []string, yamlEnv map[string]string) []string {
	if len(yamlEnv) == 0 {
		return append([]string(nil), base...)
	}
	present := make(map[string]struct{}, len(base))
	for _, entry := range base {
		if key, value, ok := strings.Cut(entry, "="); ok && !unsetEnv(key, value) {
			present[key] = struct{}{}
		}
	}
	keys := make([]string, 0, len(yamlEnv))
	for k := range yamlEnv {
		if k == "WARP_LICENSE_KEY" || k == envWGPrivateKey || k == envWGPresharedKey || k == hevPasswordEnv || k == hfpzPasswordEnv {
			continue
		}
		if _, exists := present[k]; exists {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(base)+len(keys))
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		if _, replaced := slices.BinarySearch(keys, key); !replaced {
			out = append(out, entry)
		}
	}
	for _, k := range keys {
		out = append(out, k+"="+yamlEnv[k])
	}
	return out
}
