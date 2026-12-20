//go:build linux

package wireguard

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// wgConfMaxBytes bounds the conf read: a legitimate single-peer wg-quick file
// is a few hundred bytes, so anything larger is hostile or a wrong mount.
const wgConfMaxBytes = 64 << 10

const (
	wgTransportMinMTU = 1280
	wgTransportMaxMTU = 9000

	wgKeyAddress    = "address"
	wgKeyAllowedIPs = "allowedips"
	wgKeyDNS        = "dns"
	wgSecInterface  = "interface"
	wgSecPeer       = "peer"
)

// wgUnsupportedDirectives are wg-quick keys the gateway never executes or
// emulates. They fail loudly by NAME (the name comes from this fixed table,
// never from the file; the value is never read into any message).
var wgUnsupportedDirectives = map[string]struct{}{
	"preup": {}, "postup": {}, "predown": {}, "postdown": {},
	"saveconfig": {}, "table": {}, "fwmark": {},
}

var wgInterfaceDirectives = map[string]struct{}{
	"privatekey": {}, wgKeyAddress: {}, "listenport": {}, "mtu": {}, wgKeyDNS: {},
}

var wgPeerDirectives = map[string]struct{}{
	"publickey": {}, "presharedkey": {}, wgKeyAllowedIPs: {}, "endpoint": {}, "persistentkeepalive": {},
}

// wgTransportConf is the validated single-peer transport configuration.
// Key material lives only in unexported fields and every formatting verb
// prints a redaction marker, so the value can never reach a log line by
// accident (the type satisfies fmt.Formatter for %v, %+v, %#v and %s).
type wgTransportConf struct {
	privateKey   string
	presharedKey string
	publicKey    string
	listenPort   string
	keepalive    string
	mtu          int
	addresses    []netip.Prefix
	allowedIPs   []netip.Prefix
	endpoint     netip.AddrPort
	endpointHost string
	endpointPort uint16
	dnsServers   []netip.Addr
	dnsIgnored   bool
}

// String redacts the whole value for %v, %+v and %s.
func (wgTransportConf) String() string { return "wgTransportConf{redacted}" }

// GoString redacts the whole value for %#v.
func (wgTransportConf) GoString() string { return "wgTransportConf{redacted}" }

var (
	errWGConfExceedsLimit     = errors.New("WireGuard configuration exceeds")
	errWGMalformedSection     = errors.New("malformed section header")
	errWGUnsupportedDirective = errors.New("directive is not supported and is never executed")
	errWGUnknownDirective     = errors.New("unknown directive")
	errWGInvalidListenPort    = errors.New("invalid ListenPort")
	errWGInvalidKeepalive     = errors.New("invalid PersistentKeepalive")
	errWGMissingPrivateKey    = errors.New("WireGuard configuration has no PrivateKey")
	errWGMissingPublicKey     = errors.New("WireGuard configuration has no peer PublicKey")
	errWGInvalidAddress       = errors.New("invalid Address")
	errWGInvalidAllowedIPs    = errors.New("invalid AllowedIPs")
	errWGInvalidLine          = errors.New("invalid WireGuard configuration line")
	errWGInvalidPeerEndpoint  = errors.New("invalid WireGuard peer endpoint")
	errWGWriteCleanedConf     = errors.New("write cleaned WireGuard configuration")
	errWGWritePeerNFT         = errors.New("write WireGuard peer nft definition")
	errWGCreateRuntimeDir     = errors.New("create WireGuard runtime directory")
	errWGStageConf            = errors.New("stage WireGuard configuration")
	errWGStagePeerRule        = errors.New("stage WireGuard peer policy fragment")
	errWGStagePeerInRule      = errors.New("stage WireGuard peer ingress policy fragment")
	errWGReadConf             = errors.New("read WireGuard configuration")
	errWGMissingOrStalePolicy = errors.New("WireGuard peer policy fragment is missing or stale: run PrepareTransport and reload the egress policy before bringing the tunnel up")
	errWGOutputWithheld       = errors.New("output withheld")
	errWGHandshakeTimeout     = errors.New("WireGuard handshake timeout must be positive")
	errWGOutsideSection       = errors.New("directive outside a section")
	errWGNotKeyValue          = errors.New("not a key = value pair")
	errWGDuplicateDirective   = errors.New("duplicate directive")
	errWGInvalidMTU           = errors.New("invalid MTU")
	errWGBadKey               = errors.New("invalid WireGuard key")
	errWGMissingSections      = errors.New("WireGuard configuration needs exactly one [Interface] and one [Peer] section")
	errWGMissingEndpoint      = errors.New("WireGuard configuration has no peer Endpoint")
	errWGMultiPeer            = errors.New("WireGuard configuration has multiple [Peer] sections: exactly one peer is supported")
	errWGMultiInterface       = errors.New("WireGuard configuration has multiple [Interface] sections")
	errWGEndpointFormat       = errors.New("endpoint must be host:port with a DNS hostname or unicast IP literal")
	errWGEndpointUnicast      = errors.New("endpoint is not a routable unicast address and port")
	errWGEndpointResolve      = errors.New("resolve WireGuard endpoint hostname")
	errWGUnknownSection       = errors.New("unknown section")
)

// lookupWGEndpoint resolves a WireGuard endpoint hostname. Tests replace it
// to keep hostname behavior hermetic.
var lookupWGEndpoint = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

type wgLineError struct {
	line int
	err  error
}

func (e wgLineError) Error() string {
	return fmt.Sprintf("WireGuard configuration line %d: %v", e.line, e.err)
}

func (e wgLineError) Unwrap() error { return e.err }

// parseWGTransportConf validates data strictly. Every error names a line
// number or a fixed directive name, never a value from the file.
func parseWGTransportConf(data []byte) (wgTransportConf, error) {
	if len(data) > wgConfMaxBytes {
		return wgTransportConf{}, fmt.Errorf("%w %d bytes", errWGConfExceedsLimit, wgConfMaxBytes)
	}
	var conf wgTransportConf
	section := ""
	interfaces, peers := 0, 0
	seen := map[string]struct{}{}
	for index, raw := range strings.Split(string(data), "\n") {
		number := index + 1
		line := strings.TrimSpace(strings.SplitN(raw, "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			next, err := parseWGTransportSection(line, number)
			if err != nil {
				return wgTransportConf{}, err
			}
			switch next {
			case wgSecInterface:
				interfaces++
			case wgSecPeer:
				peers++
			}
			if peers > 1 {
				return wgTransportConf{}, errWGMultiPeer
			}
			if interfaces > 1 {
				return wgTransportConf{}, errWGMultiInterface
			}
			section, seen = next, map[string]struct{}{}
			continue
		}
		if section == "" {
			return wgTransportConf{}, wgLineError{line: number, err: errWGOutsideSection}
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			return wgTransportConf{}, wgLineError{line: number, err: errWGNotKeyValue}
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		if err := applyWGDirective(&conf, section, key, value, number, seen); err != nil {
			return wgTransportConf{}, err
		}
	}
	if interfaces != 1 || peers != 1 {
		return wgTransportConf{}, errWGMissingSections
	}
	if err := conf.complete(); err != nil {
		return wgTransportConf{}, err
	}
	return conf, nil
}

func parseWGTransportSection(line string, number int) (string, error) {
	if !strings.HasSuffix(line, "]") {
		return "", wgLineError{line: number, err: errWGMalformedSection}
	}
	switch name := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1])); name {
	case wgSecInterface, wgSecPeer:
		return name, nil
	default:
		return "", wgLineError{line: number, err: errWGUnknownSection}
	}
}

// applyDirective rejects unsupported and unknown keys before touching the
// value, so a hook command line can never be parsed, echoed or run.
func applyWGDirective(c *wgTransportConf, section, key, value string, number int, seen map[string]struct{}) error {
	if _, bad := wgUnsupportedDirectives[key]; bad {
		return wgLineError{line: number, err: fmt.Errorf("%w: %s", errWGUnsupportedDirective, key)}
	}
	allowed := wgPeerDirectives
	if section == wgSecInterface {
		allowed = wgInterfaceDirectives
	}
	if _, ok := allowed[key]; !ok {
		return wgLineError{line: number, err: fmt.Errorf("%w for [%s]: %s", errWGUnknownDirective, section, key)}
	}
	if _, dup := seen[key]; dup && key != wgKeyAddress && key != wgKeyAllowedIPs {
		return wgLineError{line: number, err: errWGDuplicateDirective}
	}
	seen[key] = struct{}{}
	if err := setWGDirective(c, key, value); err != nil {
		return fmt.Errorf("WireGuard configuration line %d: %w", number, err)
	}
	return nil
}

func setWGDirective(c *wgTransportConf, key, value string) error {
	var err error
	switch key {
	case "privatekey":
		c.privateKey, err = checkWGKey(value, "PrivateKey")
	case "publickey":
		c.publicKey, err = checkWGKey(value, "PublicKey")
	case "presharedkey":
		c.presharedKey, err = checkWGKey(value, "PresharedKey")
	case wgKeyAddress:
		err = appendWGPrefixes(&c.addresses, value, "Address", false)
	case wgKeyAllowedIPs:
		err = appendWGPrefixes(&c.allowedIPs, value, "AllowedIPs", true)
	case "listenport":
		if c.listenPort, err = checkWGNumber(value, "ListenPort", 0, 65535); err != nil {
			err = fmt.Errorf("%w: %w", errWGInvalidListenPort, err)
		}
	case "persistentkeepalive":
		if c.keepalive, err = checkWGKeepalive(value); err != nil {
			err = fmt.Errorf("%w: %w", errWGInvalidKeepalive, err)
		}
	case "mtu":
		var text string
		if text, err = checkWGNumber(value, "MTU", wgTransportMinMTU, wgTransportMaxMTU); err == nil {
			c.mtu, err = strconv.Atoi(text)
		} else {
			err = fmt.Errorf("%w: %w", errWGInvalidMTU, err)
		}
	case "endpoint":
		c.endpoint, c.endpointHost, c.endpointPort, err = parseWGTransportEndpoint(value)
	case wgKeyDNS:
		c.dnsIgnored = true
		for _, token := range strings.Split(value, ",") {
			addrText := strings.TrimSpace(token)
			if addrText == "" {
				continue
			}
			addr, parseErr := netip.ParseAddr(addrText)
			if parseErr != nil {
				continue
			}
			c.dnsServers = appendUniqueAddr(c.dnsServers, addr.Unmap())
		}
	}
	return err
}

func checkWGKey(value, name string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("%w: %s is not a 32-byte base64 key", errWGBadKey, name)
	}
	return value, nil
}

func checkWGNumber(value, name string, lo, hi int) (string, error) {
	number, err := strconv.Atoi(value)
	if err != nil || number < lo || number > hi || strconv.Itoa(number) != value {
		return "", fmt.Errorf("%s outside [%d, %d]", name, lo, hi)
	}
	return value, nil
}

func checkWGKeepalive(value string) (string, error) {
	if strings.EqualFold(value, "off") {
		return "0", nil
	}
	return checkWGNumber(value, "PersistentKeepalive", 0, 65535)
}

// appendWGPrefixes parses a comma list of CIDRs; a bare address means a host
// prefix. masked normalises AllowedIPs host bits the way wg itself does.
func appendWGPrefixes(dst *[]netip.Prefix, value, name string, masked bool) error {
	invalid := func() error {
		if name == "AllowedIPs" {
			return fmt.Errorf("%w entry", errWGInvalidAllowedIPs)
		}
		return fmt.Errorf("%w entry", errWGInvalidAddress)
	}
	for part := range strings.SplitSeq(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "%") {
			return invalid()
		}
		prefix, err := netip.ParsePrefix(part)
		if err != nil {
			addr, addrErr := netip.ParseAddr(part)
			if addrErr != nil {
				return invalid()
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() {
			return invalid()
		}
		if masked {
			prefix = prefix.Masked()
		}
		*dst = append(*dst, prefix)
	}
	return nil
}

// parseWGTransportEndpoint accepts a unicast IP literal or a DNS hostname
// with a port. Hostnames are resolved before policy staging so the firewall
// rule and helper see the same pinned address.
func parseWGTransportEndpoint(value string) (netip.AddrPort, string, uint16, error) {
	if strings.HasPrefix(value, "[") {
		endpoint, err := netip.ParseAddrPort(value)
		if err != nil || endpoint.Addr().Zone() != "" {
			return netip.AddrPort{}, "", 0, errWGEndpointFormat
		}
		if !validWGEndpointAddr(endpoint.Addr()) || endpoint.Port() == 0 {
			return netip.AddrPort{}, "", 0, errWGEndpointUnicast
		}
		return endpoint, "", 0, nil
	}
	if endpoint, err := netip.ParseAddrPort(value); err == nil {
		if !validWGEndpointAddr(endpoint.Addr()) || endpoint.Port() == 0 {
			return netip.AddrPort{}, "", 0, errWGEndpointUnicast
		}
		return endpoint, "", 0, nil
	}
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return netip.AddrPort{}, "", 0, errWGEndpointFormat
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portText {
		return netip.AddrPort{}, "", 0, errWGEndpointFormat
	}
	host = normalizeWGEndpointHostname(host)
	if !validWGEndpointHostname(host) {
		return netip.AddrPort{}, "", 0, errWGEndpointFormat
	}
	return netip.AddrPort{}, host, uint16(port), nil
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

// resolveEndpoint pins a hostname endpoint to one routable address. IPv4 is
// preferred when both families are available, then the lowest address;
// selection is deterministic for a given resolver answer.
func (c wgTransportConf) resolveEndpoint(ctx context.Context) (wgTransportConf, error) {
	if c.endpoint.IsValid() {
		return c, nil
	}
	if c.endpointHost == "" {
		return wgTransportConf{}, errWGMissingEndpoint
	}
	addrs, err := lookupWGEndpoint(ctx, c.endpointHost)
	if err != nil {
		return wgTransportConf{}, fmt.Errorf("%w: %w", errWGEndpointResolve, err)
	}
	chosen, ok := selectWGEndpointAddr(addrs)
	if !ok {
		return wgTransportConf{}, errWGEndpointUnicast
	}
	c.endpoint = netip.AddrPortFrom(chosen, c.endpointPort)
	return c, nil
}

func selectWGEndpointAddr(addrs []netip.Addr) (netip.Addr, bool) {
	var best netip.Addr
	for _, addr := range addrs {
		if !validWGEndpointAddr(addr) {
			continue
		}
		if !best.IsValid() || (addr.Is4() && best.Is6()) || (addr.Is4() == best.Is4() && addr.Less(best)) {
			best = addr
		}
	}
	return best, best.IsValid()
}

func (c wgTransportConf) complete() error {
	if c.privateKey == "" {
		return errWGMissingPrivateKey
	}
	if c.publicKey == "" {
		return errWGMissingPublicKey
	}
	if len(c.addresses) == 0 {
		return fmt.Errorf("%w: missing Interface Address", errWGInvalidAddress)
	}
	if len(c.allowedIPs) == 0 {
		return fmt.Errorf("%w: missing peer AllowedIPs", errWGInvalidAllowedIPs)
	}
	if !c.endpoint.IsValid() && c.endpointHost == "" {
		return errWGMissingEndpoint
	}
	return nil
}

// quickConf renders the validated configuration for the privileged helper,
// with any hostname endpoint already pinned to its resolved address.
func (c wgTransportConf) quickConf() []byte {
	var out strings.Builder
	out.WriteString("[Interface]\nPrivateKey = ")
	out.WriteString(c.privateKey)
	out.WriteByte('\n')
	if len(c.addresses) > 0 {
		out.WriteString("Address = ")
		for index, prefix := range c.addresses {
			if index > 0 {
				out.WriteString(", ")
			}
			out.WriteString(prefix.String())
		}
		out.WriteByte('\n')
	}
	if c.mtu > 0 {
		out.WriteString("MTU = ")
		out.WriteString(strconv.Itoa(c.mtu))
		out.WriteByte('\n')
	}
	if c.listenPort != "" {
		out.WriteString("ListenPort = ")
		out.WriteString(c.listenPort)
		out.WriteByte('\n')
	}
	if len(c.dnsServers) > 0 {
		out.WriteString("DNS = ")
		for index, addr := range c.dnsServers {
			if index > 0 {
				out.WriteString(", ")
			}
			out.WriteString(addr.String())
		}
		out.WriteByte('\n')
	}
	out.WriteString("\n[Peer]\nPublicKey = ")
	out.WriteString(c.publicKey)
	out.WriteByte('\n')
	if c.presharedKey != "" {
		out.WriteString("PresharedKey = ")
		out.WriteString(c.presharedKey)
		out.WriteByte('\n')
	}
	out.WriteString("AllowedIPs = ")
	for index, prefix := range c.allowedIPs {
		if index > 0 {
			out.WriteString(", ")
		}
		out.WriteString(prefix.String())
	}
	out.WriteString("\nEndpoint = ")
	out.WriteString(c.endpoint.String())
	out.WriteByte('\n')
	if c.keepalive != "" {
		out.WriteString("PersistentKeepalive = ")
		out.WriteString(c.keepalive)
		out.WriteByte('\n')
	}
	return []byte(out.String())
}

// setconf renders the wg(8) setconf input from the validated values rather
// than copying lines: nothing the file said beyond the allowlist can reach
// the kernel tool. FwMark rides inside the same atomic setconf so the peer
// exception mark is never absent, even during a live re-apply.
func (c wgTransportConf) setconf() []byte {
	var out strings.Builder
	out.WriteString("[Interface]\nPrivateKey = ")
	out.WriteString(c.privateKey)
	out.WriteByte('\n')
	if c.listenPort != "" {
		out.WriteString("ListenPort = ")
		out.WriteString(c.listenPort)
		out.WriteByte('\n')
	}
	out.WriteString("FwMark = ")
	out.WriteString(wireGuardFwMark)
	out.WriteString("\n\n[Peer]\nPublicKey = ")
	out.WriteString(c.publicKey)
	out.WriteByte('\n')
	if c.presharedKey != "" {
		out.WriteString("PresharedKey = ")
		out.WriteString(c.presharedKey)
		out.WriteByte('\n')
	}
	allowed := make([]string, len(c.allowedIPs))
	for index, prefix := range c.allowedIPs {
		allowed[index] = prefix.String()
	}
	out.WriteString("AllowedIPs = ")
	out.WriteString(strings.Join(allowed, ", "))
	out.WriteString("\nEndpoint = ")
	out.WriteString(c.endpoint.String())
	out.WriteByte('\n')
	if c.keepalive != "" {
		out.WriteString("PersistentKeepalive = ")
		out.WriteString(c.keepalive)
		out.WriteByte('\n')
	}
	return []byte(out.String())
}

// readWGTransportConf reads and validates the conf file with a hard size cap.
func readWGTransportConf(path string) (wgTransportConf, error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return wgTransportConf{}, fmt.Errorf("open WireGuard configuration: %w", err)
	}
	return readWGTransportConfFile(file)
}

func appendUniqueAddr(addrs []netip.Addr, addr netip.Addr) []netip.Addr {
	for _, existing := range addrs {
		if existing == addr {
			return addrs
		}
	}
	return append(addrs, addr)
}

// ExtractTransportDNS returns deduplicated DNS server IPs from a WireGuard
// configuration (inline bytes or file path) without modifying any files.
func ExtractTransportDNS(confPath string, confData []byte) ([]netip.Addr, error) {
	var (
		conf wgTransportConf
		err  error
	)
	switch {
	case len(confData) > 0:
		conf, err = parseWGTransportConf(confData)
	case strings.TrimSpace(confPath) != "":
		conf, err = readWGTransportConf(confPath)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return append([]netip.Addr(nil), conf.dnsServers...), nil
}

func readWGTransportConfFile(file io.ReadCloser) (conf wgTransportConf, err error) {
	defer func() {
		if cerr := file.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close WireGuard configuration: %w", cerr)
		}
	}()
	data, err := io.ReadAll(io.LimitReader(file, wgConfMaxBytes+1))
	if err != nil {
		return wgTransportConf{}, fmt.Errorf("%w: %w", errWGReadConf, err)
	}
	return parseWGTransportConf(data)
}
