package gost

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

var (
	errUnterminatedEscape   = errors.New("unterminated escape")
	errSeparatorNotAllowed  = errors.New("GOST_ARGS must not contain the -- separator")
	errMultipleIPv4Listener = errors.New("IPv4-only GOST_ARGS must contain one listener")
	errMultipleIPv6Listener = errors.New("IPv6-only GOST_ARGS must contain one listener")
	errInvalidListener      = errors.New("invalid GOST listener")
)

type listenerFamily uint8

const (
	listenerFamilyDual listenerFamily = iota
	listenerFamilyIPv4
	listenerFamilyIPv6
)

type Argv struct{ Values []string }

// Spec is the validated, shell-free command contract for one GOST process.
// Values is retained verbatim for the child; RedactedValues is diagnostics
// only and must never be used to start the process.
type Spec struct {
	Values         []string
	Listener       Listener
	RedactedValues []string
}

type Listener struct {
	Network  string
	Protocol string
	Address  string
	Host     string
	Port     int
}

// Parse tokenizes the legacy GOST_ARGS string without invoking a shell. It
// supports whitespace, single/double quotes, and backslash escaping.
func Parse(raw string) (Argv, error) {
	var values []string
	var token strings.Builder
	started := false
	var quote rune
	escaped := false
	for _, r := range raw {
		if escaped {
			token.WriteRune(r)
			started = true
			escaped = false
			continue
		}
		if quote != 0 {
			switch {
			case r == quote:
				quote = 0
			case r == '\\' && quote == '"':
				escaped = true
			default:
				token.WriteRune(r)
			}
			started = true
			continue
		}
		switch {
		case r == '\\':
			escaped = true
			started = true
		case r == '\'' || r == '"':
			quote = r
			started = true
		case unicode.IsSpace(r):
			if started {
				values = append(values, token.String())
				token.Reset()
				started = false
			}
		default:
			token.WriteRune(r)
			started = true
		}
	}
	if escaped {
		return Argv{}, errUnterminatedEscape
	}
	if quote != 0 {
		return Argv{}, fmt.Errorf("unterminated quote")
	}
	if started {
		values = append(values, token.String())
	}
	return Argv{Values: values}, nil
}

// ParseSpec validates the listener contract used by the runtime. GOST's
// documented -L value may be written as a separate argument or with '='.
func ParseSpec(raw string) (Spec, error) {
	return parseSpec(raw, listenerFamilyDual, "")
}

// ParseSpecWithIPv4 applies IPv4-only listener policy before deriving the
// readiness listener, keeping the child argv and probe address consistent.
func ParseSpecWithIPv4(raw string, ipv4Only bool) (Spec, error) {
	if ipv4Only {
		return parseSpec(raw, listenerFamilyIPv4, "127.0.0.1:53")
	}
	return parseSpec(raw, listenerFamilyDual, "")
}

// ParseSpecIPv6Only applies IPv6-only listener policy before deriving the
// readiness listener, keeping the child argv and probe address consistent.
func ParseSpecIPv6Only(raw string) (Spec, error) {
	return parseSpec(raw, listenerFamilyIPv6, "127.0.0.1:53")
}

// ParseSpecIPv6OnlyWithResolver is ParseSpecIPv6Only with an explicit default
// resolver injected when the listener does not already specify one.
func ParseSpecIPv6OnlyWithResolver(raw, defaultResolver string) (Spec, error) {
	return parseSpec(raw, listenerFamilyIPv6, defaultResolver)
}

// ParseSpecWithOptions parses GOST_ARGS, optionally enforces IPv4-only
// listener policy, and injects defaultResolver on the primary -L listener when
// it does not already specify a resolver query parameter.
func ParseSpecWithOptions(raw string, ipv4Only bool, defaultResolver string) (Spec, error) {
	if ipv4Only {
		return parseSpec(raw, listenerFamilyIPv4, defaultResolver)
	}
	return parseSpec(raw, listenerFamilyDual, defaultResolver)
}

func parseSpec(raw string, family listenerFamily, defaultResolver string) (Spec, error) {
	argv, err := Parse(raw)
	if err != nil {
		return Spec{}, err
	}
	if len(argv.Values) == 0 {
		return Spec{}, fmt.Errorf("GOST_ARGS must contain a listener")
	}
	index, prefix, err := findSpecListener(argv.Values, family)
	if err != nil {
		return Spec{}, err
	}
	listenerValue := strings.TrimPrefix(argv.Values[index], prefix)
	network := "tcp"
	switch family {
	case listenerFamilyIPv4:
		listenerValue, err = ipv4ListenerValue(listenerValue, defaultResolver)
		if err != nil {
			return Spec{}, err
		}
		argv.Values[index] = prefix + listenerValue
		network = "tcp4"
	case listenerFamilyIPv6:
		listenerValue, err = ipv6ListenerValue(listenerValue, defaultResolver)
		if err != nil {
			return Spec{}, err
		}
		argv.Values[index] = prefix + listenerValue
		network = "tcp6"
	case listenerFamilyDual:
		if defaultResolver != "" {
			listenerValue, err = withDefaultResolver(listenerValue, defaultResolver)
			if err != nil {
				return Spec{}, err
			}
			argv.Values[index] = prefix + listenerValue
		}
	}
	listener, err := ParseListener(listenerValue)
	if err != nil {
		return Spec{}, err
	}
	listener.Network = network
	return Spec{Values: argv.Values, Listener: listener, RedactedValues: Redact(argv.Values)}, nil
}

func findSpecListener(values []string, family listenerFamily) (index int, prefix string, err error) {
	index = -1
	for i, value := range values {
		// GOST v3 re-executes once per -- group; one controller must
		// supervise one process. GOST v2 stops parsing flags at --.
		if value == "--" {
			return 0, "", errSeparatorNotAllowed
		}
		if value != "-L" && !strings.HasPrefix(value, "-L=") {
			continue
		}
		if index >= 0 {
			switch family {
			case listenerFamilyIPv4:
				return 0, "", errMultipleIPv4Listener
			case listenerFamilyIPv6:
				return 0, "", errMultipleIPv6Listener
			case listenerFamilyDual:
			}
			continue
		}
		index = i
		if value == "-L" {
			if i+1 == len(values) {
				return 0, "", fmt.Errorf("-L requires a listener address")
			}
			index++
		} else {
			prefix = "-L="
		}
	}
	if index < 0 || values[index] == prefix {
		return 0, "", fmt.Errorf("GOST_ARGS must contain -L listener")
	}
	return index, prefix, nil
}

func parseListenerURL(raw string) (protocol, address string, query url.Values, err error) {
	protocol, address = "auto://", raw
	if !strings.Contains(raw, "://") {
		return protocol, address, make(url.Values), nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", nil, fmt.Errorf("invalid GOST listener URL")
	}
	protocol, address = u.Scheme+"://", u.Host
	if u.User != nil {
		protocol += u.User.String() + "@"
	}
	query, queryErr := url.ParseQuery(u.RawQuery)
	if queryErr != nil {
		return "", "", nil, fmt.Errorf("invalid GOST listener query")
	}
	return protocol, address, query, nil
}

func withDefaultResolver(raw, defaultResolver string) (string, error) {
	if defaultResolver == "" {
		return raw, nil
	}
	protocol, address, query, err := parseListenerURL(raw)
	if err != nil {
		return "", err
	}
	if query.Get("resolver") != "" {
		return raw, nil
	}
	query.Set("resolver", defaultResolver)
	return protocol + address + "?" + query.Encode(), nil
}

func ipv4ListenerValue(raw, defaultResolver string) (string, error) {
	protocol, address, query, err := parseListenerURL(raw)
	if err != nil {
		return "", err
	}
	if query.Get("resolver") == "" {
		if defaultResolver == "" {
			defaultResolver = "127.0.0.1:53"
		}
		query.Set("resolver", defaultResolver)
	}
	query.Set("prefer", "ipv4")
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		if strings.HasPrefix(address, ":") {
			host, port = "", strings.TrimPrefix(address, ":")
		} else {
			return "", fmt.Errorf("IPv4-only GOST listener must use an IPv4 address or wildcard")
		}
	}
	portNumber, portErr := strconv.Atoi(port)
	if portErr != nil || portNumber < 1 || portNumber > 65535 {
		return "", fmt.Errorf("IPv4-only GOST listener has invalid port")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			host = ipv4.String()
		} else {
			return "", fmt.Errorf("IPv4-only GOST listener cannot use IPv6 address %q", host)
		}
	} else if host != "" {
		return "", fmt.Errorf("IPv4-only GOST listener must use an IPv4 address or wildcard, got %q", host)
	} else {
		host = "0.0.0.0"
	}
	return protocol + net.JoinHostPort(host, port) + "?" + query.Encode(), nil
}

func ipv6ListenerValue(raw, defaultResolver string) (string, error) {
	protocol, address, query, err := parseListenerURL(raw)
	if err != nil {
		return "", err
	}
	if query.Get("resolver") == "" {
		if defaultResolver == "" {
			defaultResolver = "127.0.0.1:53"
		}
		query.Set("resolver", defaultResolver)
	}
	query.Set("prefer", "ipv6")
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		if strings.HasPrefix(address, ":") {
			host, port = "", strings.TrimPrefix(address, ":")
		} else {
			return "", fmt.Errorf("IPv6-only GOST listener must use an IPv6 address or wildcard")
		}
	}
	portNumber, portErr := strconv.Atoi(port)
	if portErr != nil || portNumber < 1 || portNumber > 65535 {
		return "", fmt.Errorf("IPv6-only GOST listener has invalid port")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil || ip.To16() == nil {
			return "", fmt.Errorf("IPv6-only GOST listener cannot use IPv4 address %q", host)
		}
		host = ip.String()
	} else if host != "" {
		return "", fmt.Errorf("IPv6-only GOST listener must use an IPv6 address or wildcard, got %q", host)
	} else {
		host = "::"
	}
	return protocol + net.JoinHostPort(host, port) + "?" + query.Encode(), nil
}

func ParseListener(raw string) (Listener, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Listener{}, fmt.Errorf("empty GOST listener")
	}
	network := "tcp"
	// A schemeless -L address selects GOST's auto listener, which serves
	// HTTP and SOCKS5 on the same socket (GOST v2 2.12.0, and v3 3.3.3 whose
	// cmd Norm rewrites a schemeless value to auto://): tcp is the
	// transport here, not the application protocol. Label it "auto" so the
	// readiness layer knows the listener speaks both, instead of
	// mislabeling it with a single protocol.
	protocol := "auto"
	address := raw
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return Listener{}, fmt.Errorf("%w %q", errInvalidListener, raw)
		}
		protocol = u.Scheme
		address = u.Host
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		if strings.HasPrefix(address, ":") {
			portText = strings.TrimPrefix(address, ":")
			host = ""
		} else {
			return Listener{}, fmt.Errorf("listener %q must include a port", raw)
		}
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return Listener{}, fmt.Errorf("listener %q has invalid port", raw)
	}
	return Listener{Network: network, Protocol: protocol, Address: address, Host: host, Port: port}, nil
}

// Redact removes URI userinfo and values of credential-bearing options while
// preserving argument shape for useful diagnostics.
func Redact(values []string) []string {
	out := append([]string(nil), values...)
	secretNext := false
	for i, value := range out {
		if secretNext {
			out[i] = "[REDACTED]"
			secretNext = false
			continue
		}
		lower := strings.ToLower(value)
		if lower == "-f" || lower == "--forward" || lower == "--auth" || lower == "--user" || lower == "--password" {
			secretNext = true
			continue
		}
		if strings.Contains(lower, "password=") || strings.Contains(lower, "passwd=") || strings.Contains(lower, "token=") || strings.Contains(lower, "secret=") {
			out[i] = "[REDACTED]"
			continue
		}
		prefix, uriValue := "", value
		if separator := strings.Index(uriValue, "="); separator >= 0 {
			prefix, uriValue = uriValue[:separator+1], uriValue[separator+1:]
		}
		if strings.Contains(uriValue, "://") {
			if u, err := url.Parse(uriValue); err == nil && u.User != nil {
				u.User = url.User("[REDACTED]")
				out[i] = prefix + u.String()
			}
		}
	}
	return out
}

func Default() Argv { return Argv{Values: []string{"-L", ":1080"}} }
