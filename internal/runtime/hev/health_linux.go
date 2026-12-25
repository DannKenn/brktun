//go:build linux

package hev

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/logging"
)

const (
	probeTimeout = time.Second
	wireVersion  = 5
	wireIPv4     = 1
	wireIPv6     = 4
	wireUDPInTCP = 5
	wireNoAuth   = 0
	wireUserPass = 2
	// wireAuthVersion is the RFC 1929 subnegotiation version.
	wireAuthVersion = 1
	// maxAuthField is the RFC 1929 length limit enforced by configuration.
	maxAuthField = 0xff
	probeSend    = 0xa5
	probeReply   = 0x5a
)

var (
	errProbeHealth            = errors.New("probe Hev UDP-over-TCP health")
	errNegotiate              = errors.New("negotiate Hev UDP-in-TCP")
	errExchangeDatagram       = errors.New("exchange UDP-in-TCP datagram")
	errUnexpectedMethodReply  = errors.New("unexpected SOCKS5 method response")
	errAuthRejected           = errors.New("SOCKS5 authentication rejected")
	errUnexpectedCommandReply = errors.New("unexpected Hev command response")
	errNonUDPAddress          = errors.New("probe socket does not have a UDP address")
	errUnexpectedUDPDatagram  = errors.New("unexpected UDP probe datagram")
	errUnexpectedRelayReply   = errors.New("unexpected UDP-in-TCP relay response")
)

func (s *Service) monitor(ctx context.Context, cfg config.HevConfig, done <-chan struct{}, logger *slog.Logger) error {
	return s.monitorWith(ctx, cfg, done, logger, func(ctx context.Context, address netip.AddrPort) error {
		return probeRelay(ctx, address, cfg.Auth)
	})
}

func (s *Service) monitorWith(ctx context.Context, cfg config.HevConfig, done <-chan struct{}, logger *slog.Logger,
	probe func(context.Context, netip.AddrPort) error,
) error {
	address := probeAddress(cfg.Listen)
	ticker := time.NewTicker(probeInterval)
	defer ticker.Stop()
	failures := 0
	for {
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("monitor Hev health: %w", ctx.Err())
		case <-ticker.C:
			var doneErr error
			failures, doneErr = s.handleProbeResult(ctx, logger, failures, probe(ctx, address))
			if doneErr != nil {
				return doneErr
			}
		}
	}
}

func (s *Service) handleProbeResult(ctx context.Context, logger *slog.Logger, failures int, err error) (int, error) {
	if err == nil {
		if !s.ready.Swap(true) {
			logging.Emit(ctx, logger, slog.LevelInfo, logging.Record{Action: logging.EventHevReady, Outcome: logging.OutcomeSuccess})
		}
		return 0, nil
	}
	if ctx.Err() != nil {
		return failures, fmt.Errorf("monitor Hev health: %w", ctx.Err())
	}
	if s.ready.Swap(false) {
		logging.Emit(ctx, logger, slog.LevelWarn, logging.Record{
			Action: logging.EventHevProbeFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_HEV_PROBE",
		})
	}
	failures++
	if failures == probeFailureLimit {
		return failures, fmt.Errorf("%w: %w", errProbeHealth, err)
	}
	return failures, nil
}

func probeAddress(listen netip.AddrPort) netip.AddrPort {
	if listen.Addr().IsUnspecified() {
		ip := netip.AddrFrom4([4]byte{127, 0, 0, 1})
		if listen.Addr().Is6() {
			ip = netip.IPv6Loopback()
		}
		return netip.AddrPortFrom(ip, listen.Port())
	}
	return listen
}

// probeRelay exercises the actual Hev command and framing against an ephemeral
// loopback UDP socket. It deliberately does not claim to prove tunnel egress.
func probeRelay(parent context.Context, address netip.AddrPort, auth config.BasicCredentials) error {
	return probeRelayWith(parent, address, auth, new(net.Dialer).DialContext, func() (probeUDPSocket, error) {
		if address.Addr().Is6() {
			return net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		}
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	})
}

type probeUDPSocket interface {
	LocalAddr() net.Addr
	SetDeadline(deadline time.Time) error
	ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort(p []byte, addr netip.AddrPort) (int, error)
	Close() error
}

func probeRelayWith(parent context.Context, address netip.AddrPort, auth config.BasicCredentials,
	dial func(context.Context, string, string) (net.Conn, error), listenUDP func() (probeUDPSocket, error),
) (retErr error) {
	ctx, cancel := context.WithTimeout(parent, probeTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	tcp, err := dial(ctx, "tcp", address.String())
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, tcp.Close()) }()
	if err := tcp.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set Hev TCP probe deadline: %w", err)
	}
	if err := negotiate(tcp, auth); err != nil {
		return fmt.Errorf("%w: %w", errNegotiate, err)
	}
	udp, err := listenUDP()
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, udp.Close()) }()
	if err := udp.SetDeadline(deadline); err != nil {
		return fmt.Errorf("set Hev UDP probe deadline: %w", err)
	}
	if err := relayRoundTrip(tcp, udp); err != nil {
		return fmt.Errorf("%w: %w", errExchangeDatagram, err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("hev probe context: %w", err)
	}
	return nil
}

func negotiate(tcp net.Conn, auth config.BasicCredentials) error {
	method := byte(wireNoAuth)
	if auth.Enabled() {
		method = wireUserPass
	}
	if _, err := tcp.Write([]byte{wireVersion, 1, method}); err != nil {
		return fmt.Errorf("write SOCKS5 method request: %w", err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(tcp, reply[:2]); err != nil {
		return fmt.Errorf("read SOCKS5 method response: %w", err)
	}
	if reply[0] != wireVersion || reply[1] != method {
		return fmt.Errorf("%w %x", errUnexpectedMethodReply, reply[:2])
	}
	if auth.Enabled() {
		if err := authenticate(tcp, auth); err != nil {
			return err
		}
	}
	request := [10]byte{wireVersion, wireUDPInTCP, 0, wireIPv4}
	if _, err := tcp.Write(request[:]); err != nil {
		return fmt.Errorf("write Hev relay request: %w", err)
	}
	if _, err := io.ReadFull(tcp, reply[:]); err != nil {
		return fmt.Errorf("read Hev relay response: %w", err)
	}
	if reply[0] != wireVersion || reply[1] != 0 || reply[2] != 0 || reply[3] != wireIPv4 {
		return fmt.Errorf("%w %x", errUnexpectedCommandReply, reply[:4])
	}
	return nil
}

// authenticate runs the RFC 1929 username/password subnegotiation.
func authenticate(tcp net.Conn, auth config.BasicCredentials) error {
	password := auth.Password.Reveal()
	// 513 is the largest request: version, two lengths and two 255-byte fields.
	request := make([]byte, 0, 513)
	request = append(request, wireAuthVersion, byte(len(auth.Username)&maxAuthField))
	request = append(request, auth.Username...)
	request = append(request, byte(len(password)&maxAuthField))
	request = append(request, password...)
	if _, err := tcp.Write(request); err != nil {
		return fmt.Errorf("write SOCKS5 authentication request: %w", err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(tcp, reply[:]); err != nil {
		return fmt.Errorf("read SOCKS5 authentication response: %w", err)
	}
	if reply[0] != wireAuthVersion || reply[1] != 0 {
		return fmt.Errorf("%w %x", errAuthRejected, reply[:])
	}
	return nil
}

func probeFrame(ap netip.AddrPort) []byte {
	ip := ap.Addr().Unmap()
	if ip.Is6() {
		// DATLEN(2) HDRLEN(1) ATYP(1) ADDR(16) PORT(2) DATA(1).
		frame := make([]byte, 23)
		frame[1] = 1
		frame[2] = 22
		frame[3] = wireIPv6
		addr := ip.As16()
		copy(frame[4:20], addr[:])
		binary.BigEndian.PutUint16(frame[20:22], ap.Port())
		frame[22] = probeSend
		return frame
	}
	// DATLEN(2) HDRLEN(1) ATYP(1) ADDR(4) PORT(2) DATA(1).
	frame := [11]byte{0, 1, 10, wireIPv4, 127, 0, 0, 1, 0, 0, probeSend}
	binary.BigEndian.PutUint16(frame[8:10], ap.Port())
	return frame[:]
}

func relayRoundTrip(tcp net.Conn, udp probeUDPSocket) error {
	addr, ok := udp.LocalAddr().(*net.UDPAddr)
	if !ok {
		return errNonUDPAddress
	}
	frame := probeFrame(addr.AddrPort())
	if _, err := tcp.Write(frame); err != nil {
		return fmt.Errorf("write probe frame: %w", err)
	}
	var packet [2]byte // A longer datagram must not match the one-byte probe.
	n, source, err := udp.ReadFromUDPAddrPort(packet[:])
	if err != nil {
		return fmt.Errorf("read UDP probe: %w", err)
	}
	if n != 1 || packet[0] != probeSend || !source.Addr().IsLoopback() {
		return errUnexpectedUDPDatagram
	}
	packet[0] = probeReply
	if _, err := udp.WriteToUDPAddrPort(packet[:1], source); err != nil {
		return fmt.Errorf("write UDP probe reply: %w", err)
	}
	frame[len(frame)-1] = probeReply
	response := make([]byte, len(frame))
	if _, err := io.ReadFull(tcp, response); err != nil {
		return fmt.Errorf("read probe frame reply: %w", err)
	}
	if string(frame) != string(response) {
		return errUnexpectedRelayReply
	}
	return nil
}
