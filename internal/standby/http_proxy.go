package standby

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	httpResponseBadRequest         = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	httpResponseForbidden          = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	httpResponseBadGateway         = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
	httpResponseConnectEstablished = "HTTP/1.1 200 Connection Established\r\n\r\n"
	defaultHTTPPort                = uint16(80)
)

// ServeHTTPProxy owns the supplied listener, accepts HTTP and HTTPS (CONNECT)
// proxy requests, translates them to SOCKS5 CONNECT frames for the configured
// backends, and waits for all admitted sessions on return.
func (s *Server) ServeHTTPProxy(ctx context.Context, ln net.Listener) error {
	return s.serveListener(ctx, ln, s.serveHTTPProxyConn)
}

func (s *Server) serveHTTPProxyConn(parent context.Context, client net.Conn, acceptedAt time.Time) {
	clientClose := context.AfterFunc(parent, func() { closeBestEffort(client) })
	defer clientClose()
	deadline := acceptedAt.Add(s.cfg.SetupTimeout)
	dialDeadline := deadline.Add(-failureReplyBudget(s.cfg.SetupTimeout))
	if client.SetReadDeadline(dialDeadline) != nil || client.SetWriteDeadline(deadline) != nil {
		return
	}
	setupCtx, cancelSetup := context.WithDeadline(parent, dialDeadline)
	defer cancelSetup()

	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		discardBestEffortError(writeAll(client, []byte(httpResponseBadRequest)))
		return
	}
	host, port, isConnect, err := parseHTTPProxyTarget(req)
	if err != nil {
		discardBestEffortError(writeAll(client, []byte(httpResponseBadRequest)))
		return
	}
	socksReq, err := buildSOCKSConnectRequest(host, port)
	if err != nil {
		discardBestEffortError(writeAll(client, []byte(httpResponseBadRequest)))
		return
	}
	if setupCtx.Err() != nil || (!s.cfg.PrimaryEnabled && !s.cfg.StandbyEnabled) {
		discardBestEffortError(writeAll(client, []byte(httpResponseBadGateway)))
		return
	}

	plan := s.plan(time.Now())
	result := s.race(setupCtx, cancelSetup, dialDeadline, socksReq, plan)
	if result.conn == nil {
		if result.denied {
			discardBestEffortError(writeAll(client, []byte(httpResponseForbidden)))
		} else {
			discardBestEffortError(writeAll(client, []byte(httpResponseBadGateway)))
		}
		return
	}

	winner := result.conn
	defer closeBestEffort(winner)
	if parent.Err() != nil {
		return
	}
	if isConnect {
		if writeAll(client, []byte(httpResponseConnectEstablished)) != nil {
			return
		}
	}
	if result.alternate {
		s.metrics.recordRecovery(time.Now())
	}
	if client.SetDeadline(time.Time{}) != nil || winner.SetDeadline(time.Time{}) != nil {
		return
	}
	stop := context.AfterFunc(parent, func() { closeBestEffort(winner) })
	defer stop()

	if isConnect {
		if n := br.Buffered(); n != 0 {
			buffered, peekErr := br.Peek(n)
			if peekErr != nil || writeAll(winner, buffered) != nil {
				return
			}
		}
		relay(client, winner)
		return
	}
	forwardHTTPRequest(client, winner, req)
}

func parseHTTPProxyTarget(req *http.Request) (string, uint16, bool, error) {
	if req.Method == http.MethodConnect {
		target := req.Host
		if target == "" {
			target = req.RequestURI
		}
		host, port, err := splitHostPortRequired(target)
		if err != nil {
			return "", 0, true, err
		}
		return host, port, true, nil
	}
	if !strings.EqualFold(req.URL.Scheme, "http") {
		return "", 0, false, errors.New("unsupported proxy request scheme")
	}
	target := req.URL.Host
	if target == "" {
		target = req.Host
	}
	host, port, err := splitHostPortOptional(target, defaultHTTPPort)
	if err != nil {
		return "", 0, false, err
	}
	return host, port, false, nil
}

func splitHostPortRequired(raw string) (string, uint16, error) {
	host, portRaw, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", 0, fmt.Errorf("split host and port: %w", err)
	}
	if host == "" {
		return "", 0, errors.New("empty target host")
	}
	port, err := parsePort(portRaw)
	if err != nil {
		return "", 0, err
	}
	return host, port, nil
}

func splitHostPortOptional(raw string, fallback uint16) (string, uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, errors.New("empty target host")
	}
	if host, portRaw, err := net.SplitHostPort(raw); err == nil {
		if host == "" {
			return "", 0, errors.New("empty target host")
		}
		port, portErr := parsePort(portRaw)
		if portErr != nil {
			return "", 0, portErr
		}
		return host, port, nil
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		inner := raw[1 : len(raw)-1]
		if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() {
			return inner, fallback, nil
		}
		return "", 0, errors.New("invalid bracketed IPv6 host")
	}
	if strings.Contains(raw, ":") {
		return "", 0, errors.New("invalid host:port")
	}
	return raw, fallback, nil
}

func parsePort(raw string) (uint16, error) {
	port, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || port == 0 {
		return 0, errors.New("target port must be in 1..65535")
	}
	return uint16(port), nil
}

func buildSOCKSConnectRequest(host string, port uint16) ([]byte, error) {
	if host == "" {
		return nil, errors.New("empty target host")
	}
	if port == 0 {
		return nil, errors.New("zero target port")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4() {
			ip4 := addr.As4()
			frame := make([]byte, 4+4+2)
			frame[0], frame[1], frame[2], frame[3] = 5, 1, 0, 1
			copy(frame[4:8], ip4[:])
			binary.BigEndian.PutUint16(frame[8:10], port)
			return frame, nil
		}
		ip6 := addr.As16()
		frame := make([]byte, 4+16+2)
		frame[0], frame[1], frame[2], frame[3] = 5, 1, 0, 4
		copy(frame[4:20], ip6[:])
		binary.BigEndian.PutUint16(frame[20:22], port)
		return frame, nil
	}
	hostLen := len(host)
	if hostLen > math.MaxUint8 {
		return nil, errors.New("target domain exceeds 255 bytes")
	}
	frame := make([]byte, 4+1+hostLen+2)
	frame[0], frame[1], frame[2], frame[3] = 5, 1, 0, 3
	frame[4] = uint8(hostLen)
	copy(frame[5:5+hostLen], host)
	binary.BigEndian.PutUint16(frame[5+hostLen:], port)
	return frame, nil
}

func forwardHTTPRequest(client, winner net.Conn, req *http.Request) {
	stripHopByHopHeaders(req.Header)
	req.Close = true
	if req.Write(winner) != nil {
		return
	}
	_, err := io.Copy(client, winner)
	discardBestEffortError(err)
}

func stripHopByHopHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			if name := strings.TrimSpace(token); name != "" {
				header.Del(name)
			}
		}
	}
	for _, name := range []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"TE",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
	} {
		header.Del(name)
	}
}
