package config

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidKnotWorkerLogFile is returned when KNOT_WORKER_LOG_FILE is non-empty and not KnotWorkerLogFilePath.
	ErrInvalidKnotWorkerLogFile = errors.New("invalid KNOT_WORKER_LOG_FILE")
	// ErrInvalidKnotSupervisorLogFile is returned when KNOT_SUPERVISOR_LOG_FILE is non-empty and not KnotSupervisorLogFilePath.
	ErrInvalidKnotSupervisorLogFile = errors.New("invalid KNOT_SUPERVISOR_LOG_FILE")
	// ErrYAMLUnknownSection is returned when config.yaml contains an unknown top-level section.
	ErrYAMLUnknownSection = errYAMLUnknownSection
	// ErrUnsupportedV1Config is returned when a deprecated or invalid V1 configuration option is set.
	ErrUnsupportedV1Config = errUnsupportedV1Config
	// ErrBothTransportsEnabled is returned when both WARP_ENABLED and WIREGUARD_ENABLED are true.
	ErrBothTransportsEnabled = errBothTransportsEnabled

	errUnsupportedV1Config          = errors.New("unsupported V1 configuration")
	errInvalidTransportConfig       = errors.New("invalid transport configuration")
	errBothTransportsEnabled        = fmt.Errorf("%w: WARP_ENABLED and WIREGUARD_ENABLED cannot both be true (dual-tunnel and automatic fallback are not supported); set exactly one", errInvalidTransportConfig)
	errWARPModeRequiresWARP         = errors.New("WARP_MODE applies only when WARP is the transport")
	errWarpIPFamilyConflict         = errors.New("WARP_IPV4_DISABLE and WARP_IPV6_DISABLE cannot both be enabled")
	errInvalidWARPMode              = errors.New("invalid WARP_MODE")
	errInvalidWireGuardConfig       = errors.New("invalid WIREGUARD_CONFIG")
	errInvalidProbeURL              = errors.New("must be an absolute http(s) URL with a host and no credentials")
	errBothResolversEnabled         = errors.New("invalid DNS resolver configuration: KRESD_ENABLED and DNSPROXY_ENABLED cannot both be true (choose at most one DNS resolver)")
	errInvalidEnvBool               = errors.New("invalid boolean environment variable")
	errInvalidEnvDuration           = errors.New("invalid duration environment variable")
	errInvalidEnvInt                = errors.New("invalid integer environment variable")
	errInvalidWANProbeTarget        = errors.New("WAN_PROBE_TARGETS entries must be IP:port literals")
	errWANProbeNonPublicTarget      = errors.New("WAN_PROBE_TARGETS entries must be public IPv4 or IPv6 addresses")
	errWANProbeDisallowedPort       = errors.New("WAN_PROBE_TARGETS port must be 443 to match nftables egress allowlist")
	errWANProbeDisallowedTarget     = errors.New("WAN_PROBE_TARGETS must be drawn from V1 allowlisted independent-AS targets")
	errWANProbeDuplicateTarget      = errors.New("WAN_PROBE_TARGETS must not contain duplicate targets")
	errInvalidWANProbeQuorum        = errors.New("WAN_PROBE_QUORUM exceeds target count")
	errInvalidWANProbeRoundTimeout  = errors.New("WAN_PROBE_ROUND_TIMEOUT must be >= WAN_PROBE_TIMEOUT")
	errInvalidGostAccessLogLevel    = errors.New("invalid GOST_ACCESS_LOG_LEVEL")
	errWARPSleepFinite              = errors.New("WARP_SLEEP must be a finite duration")
	errWARPSleepRange               = errors.New("WARP_SLEEP out of range")
	errInvalidWGTunnelKey           = errors.New("invalid WireGuard key (expected 32-byte base64)")
	errInvalidWGTunnelAddress       = errors.New("invalid WIREGUARD_ADDRESS")
	errInvalidWGTunnelAllowedIPs    = errors.New("invalid WIREGUARD_ALLOWED_IPS")
	errInvalidWGTunnelDNS           = errors.New("invalid WIREGUARD_DNS")
	errInvalidWGTunnelMTU           = errors.New("invalid WIREGUARD_MTU (must be integer in [1280, 9000])")
	errInvalidWGTunnelPort          = errors.New("invalid WireGuard port (must be integer in [0, 65535])")
	errInvalidWGTunnelKeepalive     = errors.New("invalid WIREGUARD_PERSISTENT_KEEPALIVE (must be 'off' or integer in [0, 65535])")
	errInvalidWGTunnelEndpoint      = errors.New("invalid WIREGUARD_ENDPOINT (must be host:port with a DNS hostname or unicast IP literal)")
	errWGTunnelMissingRequired      = errors.New("inline WireGuard configuration missing required field")
	errLocalDomainsRequiresDNS      = fmt.Errorf("%w: WDNS_LOCAL_DOMAINS requires WDNS_LOCAL_DNS", errUnsupportedV1Config)
	errDNSSECCanaryNamesMustDiffer  = fmt.Errorf("%w: DNSSEC canary names must differ", errUnsupportedV1Config)
	errDNSSECCanaryEnforceRequires  = fmt.Errorf("%w: enforce requires KRESD_ENABLED=true and READINESS_ENABLED=true", errUnsupportedV1Config)
	errInvalidDNSSECCanaryReadiness = fmt.Errorf("%w: invalid WDNS_DNSSEC_CANARY_READINESS", errUnsupportedV1Config)

	errYAMLExpectedTopLevelSection = errors.New(`expected top-level section "<name>:"`)
	errYAMLUnknownSection          = errors.New("unknown section")
	errYAMLDuplicateSection        = errors.New("duplicate section")
	errYAMLSectionMustBeMapping    = errors.New("section must be a mapping")
	errYAMLIndentedOutsideSection  = errors.New("indented line outside any section")
	errYAMLUnexpectedListItem      = errors.New("unexpected list item outside a list field")
	errYAMLInconsistentIndent      = errors.New("inconsistent indentation")
	errYAMLExpectedKeyValue        = errors.New(`expected "key: value"`)
	errYAMLUnknownKey              = errors.New("unrecognized key")
	errYAMLDuplicateKey            = errors.New("duplicate key")
	errYAMLMustBeScalar            = errors.New("must be a scalar, not a list")
	errYAMLMustBeBoolean           = errors.New("must be a boolean, not a list")
	errYAMLMustBeList              = errors.New("must be a list")
	errYAMLInvalidBoolean          = errors.New("invalid boolean: use true or false")
	errYAMLTabIndentation          = errors.New("tabs are not allowed for indentation")
	errYAMLUnterminatedQuote       = errors.New("unterminated quoted string")
	errYAMLUnterminatedDoubleQuote = fmt.Errorf("%w: double-quoted", errYAMLUnterminatedQuote)
	errYAMLTrailingEscape          = errors.New("trailing escape in double-quoted string")
	errYAMLUnsupportedEscape       = errors.New("unsupported escape sequence")
	errYAMLUnterminatedSingleQuote = fmt.Errorf("%w: single-quoted", errYAMLUnterminatedQuote)
	errYAMLUnescapedSingleQuote    = errors.New("unescaped single quote in string")
	errYAMLMalformedInlineList     = errors.New("malformed inline list")
	errYAMLUnterminatedListQuote   = fmt.Errorf("%w: inline list", errYAMLUnterminatedQuote)
)

type envConfigError struct {
	key    string
	reason string
	err    error
}

// invalidSetting rejects the value of key. SafeError prints reason, so it must
// never contain operator input; err, the full diagnostic, may.
func invalidSetting(key, reason string, err error) error {
	return &envConfigError{key: key, reason: reason, err: err}
}

func (e *envConfigError) Error() string {
	return e.err.Error()
}

func (e *envConfigError) Unwrap() error {
	return e.err
}

type yamlParseError struct {
	line  int
	field string
	err   error
}

func (e *yamlParseError) Error() string {
	return fmt.Sprintf("config.yaml line %d: %s", e.line, e.err)
}

func (e *yamlParseError) Unwrap() error {
	return e.err
}

// yamlReasons are the parser diagnostics with value-free text.
var yamlReasons = [...]error{
	errYAMLExpectedTopLevelSection, errYAMLUnknownSection, errYAMLDuplicateSection,
	errYAMLSectionMustBeMapping, errYAMLIndentedOutsideSection, errYAMLUnexpectedListItem,
	errYAMLInconsistentIndent, errYAMLExpectedKeyValue, errYAMLUnknownKey, errYAMLDuplicateKey,
	errYAMLMustBeScalar, errYAMLMustBeBoolean, errYAMLMustBeList, errYAMLInvalidBoolean,
	errYAMLTabIndentation, errYAMLUnterminatedDoubleQuote, errYAMLUnterminatedSingleQuote,
	errYAMLUnterminatedListQuote, errYAMLTrailingEscape, errYAMLUnsupportedEscape,
	errYAMLUnescapedSingleQuote, errYAMLMalformedInlineList,
}

func safeYAMLError(e *yamlParseError) string {
	message := fmt.Sprintf("E_CONFIG_INVALID: config.yaml line %d", e.line)
	if isKnownYAMLField(e.field) {
		message += " (" + e.field + ")"
	}
	for _, reason := range yamlReasons {
		if errors.Is(e.err, reason) {
			return message + ": " + reason.Error()
		}
	}
	return message
}

// SafeError returns a concise configuration diagnostic without exposing values
// supplied by the operator. It is suitable for startup output and CLI errors.
func SafeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrBothTransportsEnabled) {
		return "E_CONFIG_INVALID: WARP_ENABLED and WIREGUARD_ENABLED cannot both be true"
	}
	if errors.Is(err, errBothResolversEnabled) {
		return "E_CONFIG_INVALID: KRESD_ENABLED and DNSPROXY_ENABLED cannot both be true"
	}
	if errors.Is(err, errWarpIPFamilyConflict) {
		return "E_CONFIG_INVALID: WARP_IPV4_DISABLE and WARP_IPV6_DISABLE cannot both be true"
	}
	var yamlErr *yamlParseError
	if errors.As(err, &yamlErr) {
		return safeYAMLError(yamlErr)
	}
	var envErr *envConfigError
	if errors.As(err, &envErr) && isKnownEnvKey(envErr.key) {
		switch {
		case envErr.reason == "":
			return "E_CONFIG_INVALID: " + envErr.key
		case strings.HasPrefix(envErr.reason, envErr.key+" "):
			return "E_CONFIG_INVALID: " + envErr.reason
		}
		return "E_CONFIG_INVALID: " + envErr.key + ": " + envErr.reason
	}
	return "E_CONFIG_INVALID"
}

const yamlSectionLoggingComponents = "logging.components"

func isKnownYAMLField(field string) bool {
	if field == yamlSectionLoggingComponents {
		return true
	}
	if strings.HasPrefix(field, "logging.components.") {
		name := strings.TrimPrefix(field, "logging.components.")
		return name != "" && isKnownEnvKey("LOG_COMPONENT_"+strings.ToUpper(name))
	}
	parts := strings.Split(field, ".")
	if len(parts) != 2 {
		return false
	}
	_, ok := yamlSchema[parts[0]][parts[1]]
	return ok
}

func isKnownEnvKey(key string) bool {
	if strings.HasPrefix(key, "LOG_COMPONENT_") {
		name := strings.TrimPrefix(key, "LOG_COMPONENT_")
		if name == "" {
			return false
		}
		for _, r := range name {
			if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' {
				return false
			}
		}
		return true
	}
	if key == "WARP_ENABLE_NAT" || key == "BETA_FIX_HOST_CONNECTIVITY" {
		return true
	}
	for _, section := range yamlSchema {
		for _, spec := range section {
			if spec.envKey == key {
				return true
			}
		}
	}
	return false
}
