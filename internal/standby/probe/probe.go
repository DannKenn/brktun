// Package probe performs an end-to-end HTTPS check through a SOCKS5 backend.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const maxResponseBody = 4 << 10

var (
	ErrInvalidBackend           = errors.New("invalid SOCKS5 backend address")
	ErrNoAuthentication         = errors.New("SOCKS5 backend does not support no-authentication")
	ErrSOCKS5ConnectFailed      = errors.New("SOCKS5 CONNECT failed")
	ErrInvalidSOCKS5AddressType = errors.New("SOCKS5 backend returned an invalid address type")
)

var closeErrors atomic.Uint64

func closeBestEffort(c io.Closer) {
	if err := c.Close(); err != nil {
		closeErrors.Add(1)
	}
}

// ValidateTarget verifies that target is an absolute HTTPS URL usable by the probe.
func ValidateTarget(target string) error {
	_, err := parseTarget(target)
	return err
}

func parseTarget(target string) (*url.URL, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("parse probe target: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("probe target must be an absolute HTTPS URL with a hostname")
	}
	if u.User != nil || u.Fragment != "" {
		return nil, errors.New("probe target must not contain user information or a fragment")
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("probe target has an invalid port")
		}
	}
	if len(u.Hostname()) > 255 {
		return nil, errors.New("probe target hostname is too long for SOCKS5")
	}
	return u, nil
}

// Check performs a SOCKS5 no-auth CONNECT followed by a verified TLS handshake,
// HTTPS GET, and bounded 200 response-body check.
func Check(ctx context.Context, backend netip.AddrPort, target string) error {
	return check(ctx, backend, target, nil)
}

func check(ctx context.Context, backend netip.AddrPort, target string, roots *x509.CertPool) error {
	u, err := parseTarget(target)
	if err != nil {
		return err
	}
	if !backend.IsValid() || backend.Port() == 0 {
		return ErrInvalidBackend
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	destination := net.JoinHostPort(u.Hostname(), port)
	transport := &httpTransport{backend: backend, tlsConfig: &tls.Config{RootCAs: roots}}
	client := transport.client()
	defer client.CloseIdleConnections()
	request := (&http.Request{Method: http.MethodGet, URL: u, Header: make(http.Header)}).WithContext(ctx)
	// Capture the target explicitly so the SOCKS CONNECT uses its hostname,
	// rather than resolving it locally before connecting to the backend.
	transport.destination = destination
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("HTTPS probe request: %w", err)
	}
	defer closeBestEffort(response.Body)
	if response.StatusCode != 200 {
		return fmt.Errorf("HTTPS probe returned status %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBody+1))
	if err != nil {
		return fmt.Errorf("read HTTPS probe response: %w", err)
	}
	if len(body) > maxResponseBody {
		return fmt.Errorf("HTTPS probe response body exceeds %d bytes", maxResponseBody)
	}
	return nil
}

type httpTransport struct {
	backend     netip.AddrPort
	destination string
	tlsConfig   *tls.Config
}

func (t *httpTransport) client() *http.Client {
	tr := &http.Transport{
		TLSClientConfig:   t.tlsConfig,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialSOCKS5(ctx, t.backend, t.destination)
		},
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return fmt.Errorf("write probe data: %w", err)
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func encodeSOCKS5Destination(destination string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(destination)
	if err != nil {
		return nil, fmt.Errorf("invalid probe destination: %w", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid probe destination port: %w", err)
	}

	request, err := encodeSOCKS5Address(host)
	if err != nil {
		return nil, err
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	return append(request, portBytes[:]...), nil
}

func encodeSOCKS5Address(host string) ([]byte, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		length, lengthErr := strconv.ParseUint(strconv.Itoa(len(host)), 10, 8)
		if lengthErr != nil {
			return nil, errors.New("probe destination hostname is too long for SOCKS5")
		}
		request := make([]byte, 0, 7+len(host))
		request = append(request, 5, 1, 0, 3, byte(length))
		return append(request, host...), nil
	}
	if addr.Is4() {
		value := addr.As4()
		return append([]byte{5, 1, 0, 1}, value[:]...), nil
	}
	value := addr.As16()
	return append([]byte{5, 1, 0, 4}, value[:]...), nil
}

func dialSOCKS5(ctx context.Context, backend netip.AddrPort, destination string) (net.Conn, error) {
	return dialSOCKS5WithDial(ctx, destination, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", backend.String())
	})
}

func dialSOCKS5WithDial(ctx context.Context, destination string, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	conn, err := dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("dial SOCKS5 backend: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() { closeBestEffort(conn) })
	ok := false
	defer func() {
		stopCancel()
		if !ok {
			closeBestEffort(conn)
		}
	}()
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set SOCKS5 deadline: %w", err)
		}
	}
	if err := writeAll(conn, []byte{5, 1, 0}); err != nil {
		return nil, fmt.Errorf("write SOCKS5 greeting: %w", err)
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		return nil, fmt.Errorf("read SOCKS5 method: %w", err)
	}
	if method != [2]byte{5, 0} {
		return nil, ErrNoAuthentication
	}
	request, err := encodeSOCKS5Destination(destination)
	if err != nil {
		return nil, err
	}
	if err := writeAll(conn, request); err != nil {
		return nil, fmt.Errorf("write SOCKS5 CONNECT: %w", err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return nil, fmt.Errorf("read SOCKS5 CONNECT reply: %w", err)
	}
	if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
		return nil, fmt.Errorf("%w with reply %d", ErrSOCKS5ConnectFailed, reply[1])
	}
	var addrLen int
	switch reply[3] {
	case 1:
		addrLen = net.IPv4len
	case 4:
		addrLen = net.IPv6len
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return nil, fmt.Errorf("read SOCKS5 bound address: %w", err)
		}
		addrLen = int(n[0])
	default:
		return nil, ErrInvalidSOCKS5AddressType
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrLen+2)); err != nil {
		return nil, fmt.Errorf("read SOCKS5 bound address: %w", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear SOCKS5 deadline: %w", err)
	}
	ok = true
	return conn, nil
}
