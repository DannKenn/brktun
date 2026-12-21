//go:build linux

package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/health"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/warp"
)

type ProxyDataPlaneProbe struct {
	Address     string
	URL         string
	Client      *http.Client
	Timeout     time.Duration
	MaxBodySize int64
	Protocol    string
	// DisableIPv6 keeps the local proxy dial on IPv4. For SOCKS5, domain
	// targets are intentionally sent as domain names and resolved by GOST;
	// the local TCP family does not constrain that remote DNS resolution.
	DisableIPv6 bool
	// DisableIPv4 keeps the local proxy dial on IPv6 (WARP_IPV4_DISABLE).
	DisableIPv4 bool
	// StatusOnly: see HTTPTraceProbe.StatusOnly (same 2xx-only contract,
	// through the GOST listener).
	StatusOnly bool
}

// ProxyProbeProtocol maps a GOST listener scheme to the probe handshake:
// "socks5" speaks SOCKS5, "http" speaks plain HTTP, "auto" (schemeless -L,
// which serves both on one socket under pinned GOST 2.12.0) probes the
// default client path, SOCKS5 — the GOST_PROXY_URL default. Both
// handshakes against an auto listener are covered by
// TestRealPinnedGostAutoServesHttpAndSocks5 on the real binary.
// Anything else is an explicit error, never a silent HTTP fallback.
func ProxyProbeProtocol(listenerProtocol string) (string, error) {
	switch listenerProtocol {
	case "socks5", "auto":
		return "socks5", nil
	case "http":
		return "", nil
	default:
		return "", fmt.Errorf("%w %q for readiness probe (supported: socks5, http, auto)", ErrUnsupportedListenerProtocol, listenerProtocol)
	}
}

func (p ProxyDataPlaneProbe) Probe(ctx context.Context) (contracts.ProbeResult, error) {
	if ctx == nil {
		return contracts.ProbeResult{Status: health.Unknown}, ErrNilContext
	}
	if p.Address == "" {
		return contracts.ProbeResult{Status: health.Unknown}, ErrEmptyListenerAddress
	}
	if p.URL == "" {
		p.URL = "https://cloudflare.com/cdn-cgi/trace"
	}
	if p.Timeout <= 0 {
		p.Timeout = 5 * time.Second
	}
	if p.MaxBodySize <= 0 {
		p.MaxBodySize = 64 * 1024
	}
	address, rewrittenLoopback, err := normalizeProxyListenerAddress(p.Address, p.DisableIPv4, p.DisableIPv6)
	if err != nil {
		return contracts.ProbeResult{Status: health.Unknown}, err
	}
	client := p.Client
	if client == nil {
		client = &http.Client{}
	}
	proxyClient := *client
	proxyTransport := &http.Transport{DisableKeepAlives: true}
	network := contracts.ProbeNetworkFor(p.DisableIPv4, p.DisableIPv6)
	if rewrittenLoopback {
		network = compatibleLoopbackNetwork(network, address)
	}
	if p.Protocol == "socks5" {
		proxyAddr := address
		proxyTransport.DialContext = func(dialCtx context.Context, _, target string) (net.Conn, error) {
			return socks5ConnectNetwork(dialCtx, network, proxyAddr, target)
		}
	} else {
		proxyURL, err := url.Parse("http://" + address)
		if err != nil {
			return contracts.ProbeResult{Status: health.Unknown}, fmt.Errorf("parse proxy URL: %w", err)
		}
		proxyTransport.Proxy = http.ProxyURL(proxyURL)
		dialer := &net.Dialer{}
		proxyTransport.DialContext = func(dialCtx context.Context, _, dialAddress string) (net.Conn, error) {
			return dialer.DialContext(dialCtx, network, dialAddress)
		}
	}
	defer proxyTransport.CloseIdleConnections()
	proxyClient.Transport = proxyTransport
	probeCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, p.URL, nil)
	if err != nil {
		return contracts.ProbeResult{Status: health.Unknown}, fmt.Errorf("create proxy probe request: %w", err)
	}
	resp, err := proxyClient.Do(req)
	if err != nil {
		err = contracts.ProbeRequestError(err, p.StatusOnly)
		return contracts.ProbeResult{Status: health.Unavailable, Detail: err.Error()}, fmt.Errorf("send proxy probe request: %w", err)
	}
	closeBody := func() error { return resp.Body.Close() }
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		label := "proxy trace"
		if p.StatusOnly {
			label = "proxy probe"
		}
		statusErr := fmt.Errorf("%s HTTP status %d", label, resp.StatusCode)
		return contracts.ProbeResult{Status: health.Unavailable, Detail: statusErr.Error()}, errors.Join(statusErr, closeBody())
	}
	if p.StatusOnly {
		if closeErr := closeBody(); closeErr != nil {
			return contracts.ProbeResult{Status: health.Unavailable, Detail: closeErr.Error()}, closeErr
		}
		return contracts.ProbeResult{Status: health.Healthy, Detail: fmt.Sprintf("proxy http status %d", resp.StatusCode)}, nil
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, p.MaxBodySize+1))
	closeErr := closeBody()
	if readErr != nil {
		return contracts.ProbeResult{Status: health.Unavailable, Detail: readErr.Error()}, errors.Join(readErr, closeErr)
	}
	if closeErr != nil {
		return contracts.ProbeResult{Status: health.Unavailable, Detail: closeErr.Error()}, closeErr
	}
	if int64(len(body)) > p.MaxBodySize {
		return contracts.ProbeResult{Status: health.Degraded, Detail: "proxy trace response exceeds size limit"}, errors.New("proxy trace response exceeds size limit")
	}
	trace, err := warp.ParseTrace(string(body))
	if err != nil {
		return contracts.ProbeResult{Status: health.Degraded, Detail: err.Error()}, fmt.Errorf("parse proxy WARP trace: %w", err)
	}
	return contracts.ProbeResult{Status: health.Healthy, Detail: "proxy warp=" + trace.String()}, nil
}

// socks5ConnectRequest builds the SOCKS5 CONNECT request for target host
// and port text. Errors name the invalid field so a misconfigured probe
// target is diagnosable.
func socks5ConnectRequest(host, portText string) ([]byte, error) {
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid SOCKS5 connect port %q", portText)
	}
	request := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			request = append(request, 0x01)
			request = append(request, ipv4...)
		} else {
			request = append(request, 0x04)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid SOCKS5 connect host %q", host)
		}
		request = append(request, 0x03, byte(len(host)&0xFF))
		request = append(request, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port&0xFFFF))
	return append(request, portBytes[:]...), nil
}

// socks5Connect opens target through a SOCKS5 proxy: no-auth handshake
// plus CONNECT. Errors name the failed phase so a healthy listener probed
// with the wrong protocol is diagnosable instead of looking dead.
func socks5Connect(dialCtx context.Context, proxyAddr, target string) (net.Conn, error) {
	return socks5ConnectNetwork(dialCtx, contracts.ProbeNetworkTCP, proxyAddr, target)
}

var (
	errDialSOCKS5Proxy        = errors.New("dial SOCKS5 proxy")
	errSOCKS5HandshakeWrite   = errors.New("SOCKS5 handshake write")
	errSOCKS5HandshakeRefused = errors.New("server refused no-auth")
	errSOCKS5ConnectRead      = errors.New("SOCKS5 connect read")
	errSOCKS5ConnectRefused   = errors.New("server refused CONNECT")
	errSOCKS5UnknownAddrType  = errors.New("server sent unknown address type")
)

func normalizeProxyListenerAddress(address string, disableIPv4, disableIPv6 bool) (string, bool, error) {
	if strings.HasPrefix(address, ":") || strings.HasPrefix(address, "0.0.0.0:") {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return "", false, fmt.Errorf("parse proxy listener address: %w", err)
		}
		loopbackHost := "127.0.0.1"
		if strings.HasPrefix(address, ":") && disableIPv4 && !disableIPv6 {
			loopbackHost = "::1"
		}
		return net.JoinHostPort(loopbackHost, port), true, nil
	}
	if strings.HasPrefix(address, "[::]:") {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return "", false, fmt.Errorf("parse proxy listener address: %w", err)
		}
		return net.JoinHostPort("::1", port), true, nil
	}
	return address, false, nil
}

func compatibleLoopbackNetwork(network, address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return network
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return network
	}
	if ip.To4() != nil {
		if network == "tcp6" {
			return "tcp4"
		}
		return network
	}
	if network == "tcp4" {
		return "tcp6"
	}
	return network
}

func socks5ConnectNetwork(dialCtx context.Context, network, proxyAddr, target string) (net.Conn, error) {
	if dialCtx == nil {
		return nil, errors.New("nil dial context")
	}
	if network == "" {
		network = contracts.ProbeNetworkTCP
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("split proxy target: %w", err)
	}
	request, err := socks5ConnectRequest(host, portText)
	if err != nil {
		return nil, err
	}
	// network selects only the connection to the SOCKS server; a domain target
	// remains a SOCKS5 domain request and is resolved by the proxy.
	conn, err := (&net.Dialer{}).DialContext(dialCtx, network, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errDialSOCKS5Proxy, err)
	}
	return Socks5ConnectConn(dialCtx, conn, request)
}

func Socks5ConnectConn(dialCtx context.Context, conn net.Conn, request []byte) (net.Conn, error) {
	withDeadline := func() error {
		deadline, ok := dialCtx.Deadline()
		if !ok {
			return nil
		}
		if err := conn.SetDeadline(deadline); err != nil {
			return fmt.Errorf("set deadline: %w", err)
		}
		return nil
	}
	failed := func(err error) (net.Conn, error) {
		if closeErr := conn.Close(); closeErr != nil {
			return nil, errors.Join(err, closeErr)
		}
		return nil, err
	}
	if err := withDeadline(); err != nil {
		return failed(fmt.Errorf("SOCKS5 dial: %w", err))
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return failed(fmt.Errorf("%w: %w", errSOCKS5HandshakeWrite, err))
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return failed(fmt.Errorf("SOCKS5 handshake read: %w", err))
	}
	if greeting[0] != 0x05 || greeting[1] != 0x00 {
		return failed(fmt.Errorf("SOCKS5 handshake: %w (ver=%d method=%d)", errSOCKS5HandshakeRefused, greeting[0], greeting[1]))
	}
	if _, err := conn.Write(request); err != nil {
		return failed(fmt.Errorf("SOCKS5 connect write: %w", err))
	}
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return failed(fmt.Errorf("%w: %w", errSOCKS5ConnectRead, err))
	}
	if header[0] != 0x05 || header[1] != 0x00 {
		return failed(fmt.Errorf("SOCKS5 connect: %w (rep=%d)", errSOCKS5ConnectRefused, header[1]))
	}
	rest := 0
	switch header[3] {
	case 0x01:
		rest = net.IPv4len + 2
	case 0x04:
		rest = net.IPv6len + 2
	case 0x03:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return failed(fmt.Errorf("%w: %w", errSOCKS5ConnectRead, err))
		}
		rest = int(length[0]) + 2
	default:
		return failed(fmt.Errorf("SOCKS5 connect: %w %d", errSOCKS5UnknownAddrType, header[3]))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(rest)); err != nil {
		return failed(fmt.Errorf("%w: %w", errSOCKS5ConnectRead, err))
	}
	// Clear the dial deadline before handing the connection up: a stale
	// deadline would fail the TLS handshake and body read that follow.
	// A connection that cannot shed its deadline is broken — never return
	// it as healthy.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return failed(fmt.Errorf("SOCKS5 clear deadline: %w", err))
	}
	return conn, nil
}
