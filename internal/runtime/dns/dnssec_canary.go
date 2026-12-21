//go:build linux

package dns

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

const unknownText = "unknown"

const (
	// DefaultDNSSECCanaryInterval bounds validation-blindness: a dead
	// validator is noticed within about a minute. Two small queries per
	// interval is negligible load; every tick would abuse the roots.
	DefaultDNSSECCanaryInterval = 60 * time.Second
	// DNSSECCanaryFailThreshold counts consecutive failing rounds before
	// alarming: a single boot-flake stays silent, a real death alarms
	// within two intervals. Healing always closes on first success.
	DNSSECCanaryFailThreshold = 2
	// CanaryPositiveName is the root NS RRset: always signed, always
	// present, small enough for UDP, validated against the managed root
	// trust anchor with no third-party zone dependency.
	CanaryPositiveName  = "."
	canaryPositiveQtype = uint16(2)
	// DefaultCanaryNegativeName is the standard validator-tripwire zone: its
	// chain is broken by design, so a validating resolver MUST SERVFAIL.
	// NOERROR here means the validator stopped rejecting (open). It is a
	// public zone: hermetic deployments override it with a locally served
	// deliberately-broken signed name (see CanaryNames).
	DefaultCanaryNegativeName = "dnssec-failed.org."
	canaryNegativeQtype       = uint16(1)
	// CanaryQueryTimeout bounds one canary exchange; the round runs on
	// the recovery tick, never on the hot path.
	CanaryQueryTimeout = 2 * time.Second
	// canaryRoundTimeout caps the entire classic canary round (including
	// retries and TCP fallback) so the reconcile loop is never blocked.
	// canaryPerQueryBudget caps each of the two classic queries so the
	// first query cannot starve the second.
	CanaryRoundTimeout   = 10 * time.Second
	CanaryPerQueryBudget = 5 * time.Second
	// canaryQueryMaxAttempts bounds in-round retries for classic canary
	// queries to tolerate cold-cache startup stalls.
	canaryQueryMaxAttempts = 3
	canaryRetryPause       = 250 * time.Millisecond
	// DNSSECCanaryUnknownAlarmAfter bounds prolonged unknown state before
	// alarming while keeping startup/transient skips silent.
	DNSSECCanaryUnknownAlarmAfter = 5 * time.Minute
)

// CanaryQueryFunc exchanges one DNS query and reports rcode, the AD flag and
// the RFC 8914 Extended DNS Error info-codes of the answer (kresd attaches
// them to SERVFAIL; they tell an unreachable authority from a validation
// failure). Transport failures return err; answered queries never do.
type CanaryQueryFunc func(ctx context.Context, address, name string, qtype uint16) (rcode int, ad bool, ede []int, err error)

// queryDNSSEC asks address with the DO bit set and reports the AD flag.
// Truncated (TC) answers cannot be judged without TCP reassembly, so they
// return errTruncated and the round skips silently: no judgment, no alarm.
func queryDNSSEC(ctx context.Context, address, name string, qtype uint16) (int, bool, []int, error) {
	if ctx == nil {
		return 0, false, nil, errors.New("nil DNSSEC canary context")
	}
	query := dnsQuery(name, qtype)
	if len(query) == 0 {
		return 0, false, nil, errors.New("invalid DNSSEC canary query name")
	}
	packet := appendCanaryOPT(query)
	resp, err := exchangeCanaryUDP(ctx, address, packet)
	if err != nil {
		return 0, false, nil, err
	}
	return parseCanaryAnswer(packet, resp)
}

func queryDNSSECTCP(ctx context.Context, address, name string, qtype uint16) (int, bool, []int, error) {
	if ctx == nil {
		return 0, false, nil, errors.New("nil DNSSEC canary context")
	}
	query := dnsQuery(name, qtype)
	if len(query) == 0 {
		return 0, false, nil, errors.New("invalid DNSSEC canary query name")
	}
	packet := appendCanaryOPT(query)
	tcpCtx, cancel := context.WithTimeout(ctx, CanaryQueryTimeout)
	defer cancel()
	resp, err := exchangeDNSTCP(tcpCtx, address, packet, net.Conn.Close)
	if err != nil {
		return 0, false, nil, err
	}
	return parseCanaryAnswer(packet, resp)
}

// parseCanaryAnswer is parseCanaryResponse plus the answer's EDE codes.
func parseCanaryAnswer(query, response []byte) (int, bool, []int, error) {
	rcode, ad, err := parseCanaryResponse(query, response)
	if err != nil {
		return 0, false, nil, err
	}
	return rcode, ad, parseCanaryEDE(response), nil
}

// queryDNSSECWithRetry retries transient UDP transport failures up to
// canaryQueryMaxAttempts and falls back to TCP on truncation or final
// UDP failure, bounded by ctx.
func QueryDNSSECWithRetry(ctx context.Context, address, name string, qtype uint16) (int, bool, []int, error) {
	var lastErr error
	for attempt := range canaryQueryMaxAttempts {
		if attempt > 0 {
			timer := time.NewTimer(canaryRetryPause)
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, false, nil, errors.Join(ctx.Err(), lastErr)
			case <-timer.C:
			}
		}
		rcode, ad, ede, err := queryDNSSEC(ctx, address, name, qtype)
		if err == nil {
			return rcode, ad, ede, nil
		}
		if errors.Is(err, errCanaryTruncated) {
			return queryDNSSECTCP(ctx, address, name, qtype)
		}
		lastErr = err
	}
	rcode, ad, ede, tcpErr := queryDNSSECTCP(ctx, address, name, qtype)
	if tcpErr == nil {
		return rcode, ad, ede, nil
	}
	return 0, false, nil, errors.Join(lastErr, tcpErr)
}

// exchangeCanaryUDP sends one DNS query with a bounded read deadline.
// Transport failures are caller-visible so the round can skip silently.
func exchangeCanaryUDP(ctx context.Context, address string, packet []byte) ([]byte, error) {
	return exchangeCanaryUDPWithDeadline(ctx, address, packet, CanaryQueryTimeout)
}

func exchangeCanaryUDPWithDeadline(ctx context.Context, address string, packet []byte, fallbackTimeout time.Duration) ([]byte, error) {
	dialer := net.Dialer{}
	udp, err := dialer.DialContext(ctx, "udp", address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errDialCanaryDNSUDP, err)
	}
	deadline := time.Now().Add(fallbackTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	return exchangeCanaryUDPConnWithDeadline(udp, packet, deadline)
}

func exchangeCanaryUDPConn(udp net.Conn, packet []byte) ([]byte, error) {
	return exchangeCanaryUDPConnWithDeadline(udp, packet, time.Now().Add(CanaryQueryTimeout))
}

func exchangeCanaryUDPConnWithDeadline(udp net.Conn, packet []byte, deadline time.Time) ([]byte, error) {
	if _, err := udp.Write(packet); err != nil {
		if closeErr := udp.Close(); closeErr != nil {
			return nil, errors.Join(fmt.Errorf("write canary DNS UDP query: %w", err), fmt.Errorf("close canary DNS UDP after write failure: %w", closeErr))
		}
		return nil, fmt.Errorf("write canary DNS UDP query: %w", err)
	}
	response := make([]byte, 4096)
	if err := udp.SetReadDeadline(deadline); err != nil {
		if closeErr := udp.Close(); closeErr != nil {
			return nil, errors.Join(fmt.Errorf("set canary DNS UDP deadline: %w", err), fmt.Errorf("close canary DNS UDP after deadline failure: %w", closeErr))
		}
		return nil, fmt.Errorf("set canary DNS UDP deadline: %w", err)
	}
	n, readErr := udp.Read(response)
	closeErr := udp.Close()
	if readErr != nil || closeErr != nil {
		var errs []error
		if readErr != nil {
			errs = append(errs, fmt.Errorf("%w: %w", errReadCanaryDNSUDPResponse, readErr))
		}
		if closeErr != nil {
			errs = append(errs, fmt.Errorf("close canary DNS UDP: %w", closeErr))
		}
		return nil, errors.Join(errs...)
	}
	return response[:n], nil
}

// appendCanaryOPT adds an empty OPT record with the DO bit, requesting
// DNSSEC metadata (RRSIGs, AD flag). Constants only: no narrowing
// conversions, so gosec stays quiet without suppressions.
//
// LOCKED WIRE INVARIANTS (do not alter):
//  1. ARCOUNT (bytes 10:12) MUST be incremented; leaving ARCOUNT=0 causes
//     strict parsers like Knot Resolver to drop the packet as trailing garbage.
//  2. The 32-bit OPT TTL field MUST be 0x00008000 per RFC 6891 §6.1.3
//     (extRCODE=0, version=0, DO=1 in bit 15 of the lower 16-bit flags word).
//     Writing 0x80000000 sets extRCODE=128 with DO=0, yielding AD=0.
func appendCanaryOPT(query []byte) []byte {
	return appendCanaryOPTWithPayload(query, 1232)
}

func appendCanaryOPTWithPayload(query []byte, udpPayload uint16) []byte {
	if len(query) >= 12 {
		arcount := binary.BigEndian.Uint16(query[10:12])
		binary.BigEndian.PutUint16(query[10:12], arcount+1)
	}
	query = append(query, 0)
	query = binary.BigEndian.AppendUint16(query, 41)
	query = binary.BigEndian.AppendUint16(query, udpPayload)
	query = binary.BigEndian.AppendUint32(query, 0x00008000)
	query = binary.BigEndian.AppendUint16(query, 0)
	return query
}

// errCanaryTruncated marks a TC answer: judgeable only over TCP, which
// this canary deliberately does not speak (UDP-only by design, see the
// package note on root NS size). The round skips silently.
var errCanaryTruncated = errors.New("canary DNS response truncated")

func parseCanaryResponse(query, response []byte) (int, bool, error) {
	if len(response) < 12 || len(query) < 2 || binary.BigEndian.Uint16(response[:2]) != binary.BigEndian.Uint16(query[:2]) {
		return 0, false, errors.New("invalid canary DNS response identity")
	}
	flags := binary.BigEndian.Uint16(response[2:4])
	if flags&0x8000 == 0 {
		return 0, false, errors.New("canary DNS response is not a response")
	}
	if flags&0x0200 != 0 {
		return 0, false, errCanaryTruncated
	}
	return int(flags & 0x000f), flags&0x0020 != 0, nil
}

// skipCanaryName walks one possibly-compressed name, returning the offset
// after it or -1 on malformed input. Bounds-checked: no conversion of
// untrusted sizes, only widening reads.
func skipCanaryName(packet []byte, off int) int {
	for range len(packet) {
		if off < 0 || off >= len(packet) {
			return -1
		}
		ln := int(packet[off])
		if ln&0xC0 == 0xC0 {
			if off+1 >= len(packet) {
				return -1
			}
			return off + 2
		}
		if ln&0xC0 != 0 {
			return -1
		}
		off++
		if ln == 0 {
			return off
		}
		off += ln
	}
	return -1
}

// canaryBytes returns the n bytes at off, or false when the packet ends
// before them (off must not be negative).
func canaryBytes(packet []byte, off, n int) ([]byte, bool) {
	field := make([]byte, n)
	_, err := io.ReadFull(bytes.NewReader(packet[min(off, len(packet)):]), field)
	return field, err == nil
}

// parseCanaryEDE extracts RFC 8914 Extended DNS Error info-codes from the
// additional section. Malformed packets yield what parsed so far, never
// an error: EDE is diagnostic, not decisive (rcode+AD decide).
func parseCanaryEDE(response []byte) []int {
	var ede []int
	header, ok := canaryBytes(response, 0, 12)
	if !ok {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(header[4:6]))
	records := int(binary.BigEndian.Uint16(header[6:8])) + int(binary.BigEndian.Uint16(header[8:10])) + int(binary.BigEndian.Uint16(header[10:12]))
	off := 12
	for range qd {
		// Past the end skipCanaryName fails, which ends the walk below.
		off = skipCanaryName(response, off)
		if off == -1 {
			return ede
		}
		off += 4
	}
	for range records {
		off = skipCanaryName(response, off)
		if off == -1 {
			return ede
		}
		fixed, ok := canaryBytes(response, off, 10)
		if !ok {
			return ede
		}
		rtype := binary.BigEndian.Uint16(fixed[:2])
		rdlen := int(binary.BigEndian.Uint16(fixed[8:10]))
		off += 10
		rdata, ok := canaryBytes(response, off, rdlen)
		if !ok {
			return ede
		}
		if rtype == 41 {
			ede = append(ede, canaryOPTEDECodes(rdata)...)
		}
		off += rdlen
	}
	return ede
}

// canaryOPTEDECodes lists the EDE info-codes among the options of one OPT
// record; a truncated option ends the list.
func canaryOPTEDECodes(rdata []byte) []int {
	var codes []int
	options := bytes.NewReader(rdata)
	for {
		var option [4]byte
		if _, err := io.ReadFull(options, option[:]); err != nil {
			return codes
		}
		code := binary.BigEndian.Uint16(option[:2])
		data := make([]byte, binary.BigEndian.Uint16(option[2:]))
		if _, err := io.ReadFull(options, data); err != nil {
			return codes
		}
		if code == 15 && len(data) >= 2 {
			codes = append(codes, int(binary.BigEndian.Uint16(data[:2])))
		}
	}
}

const (
	// MLDSAProofName is the public alg-18-only test zone
	// (mldsa44.frankenmodel.com): static valid chain, ML-DSA-44 signatures,
	// multi-KB answers that force TCP. External dependency by design (no
	// local alg-18 traffic exists anywhere); unreachable answers skip,
	// never fail.
	MLDSAProofName  = "host1.mldsa44.frankenmodel.com."
	MLDSAProofQtype = uint16(1)
	// DefaultKresdQueryTimeout is Knot Resolver's internal resolution deadline
	// (~11s on stalled upstream TCP connections); defined in one place and
	// overridable via ControllerConfig.KresdQueryTimeout.
	DefaultKresdQueryTimeout = 11 * time.Second
	// MLDSAProofMargin provides headroom above kresd's own deadline so kresd's
	// response/SERVFAIL arrives before the controller-side context expires.
	MLDSAProofMargin = 4 * time.Second
	// MLDSAProofTimeout caps each ML-DSA proof attempt (UDP + TCP fallback).
	// Healthy cold-chain answers complete in ~0.4-2.1s, whereas stalled
	// non-RFC-7766 upstream TCP sockets hang until kresd's 11s deadline, so
	// cutting at 4s lets retries move to another worker/NS IP quickly.
	MLDSAProofTimeout     = 4 * time.Second
	MLDSAProofMaxAttempts = 5
	MLDSAProofRetryBase   = 500 * time.Millisecond
)

// MLDSAProofQuery exchanges one ML-DSA proof query; nil selects the
// production UDP-then-TCP query. Overridable in tests (same precedent
// as dnssecCanaryQuery).
type MLDSAProofQuery func(ctx context.Context, address string) (rcode int, ad bool, ede []int, err error)

// queryMLDSAProof validates one ML-DSA-44 answer through address: UDP
// first, TCP on truncation OR UDP failure (PMTU case: big answers die
// on UDP but pass on TCP). Transport failure is err (skip); answered
// queries always return a verdict.
func QueryMLDSAProof(ctx context.Context, address string) (int, bool, []int, error) {
	return QueryMLDSAProofForName(ctx, address, MLDSAProofName)
}

func QueryMLDSAProofForName(ctx context.Context, address, name string) (int, bool, []int, error) {
	if ctx == nil {
		return 0, false, nil, errors.New("nil ML-DSA proof context")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = MLDSAProofName
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	query := dnsQuery(name, MLDSAProofQtype)
	if len(query) == 0 {
		return 0, false, nil, errInvalidMLDSAProofQueryName
	}
	packet := appendCanaryOPTWithPayload(query, 4096)
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, MLDSAProofTimeout)
		defer cancel()
	}
	// UDP attempt shares the caller's MLDSAProofTimeout budget (not the 2s
	// classic CanaryQueryTimeout) so cold recursive resolution in kresd
	// completes without premature UDP timeout; TCP fallback uses any
	// remaining time in ctx.
	resp, udpErr := exchangeCanaryUDPWithDeadline(ctx, address, packet, MLDSAProofTimeout)
	if udpErr == nil {
		if rcode, ad, perr := parseCanaryResponse(packet, resp); perr == nil {
			return rcode, ad, parseCanaryEDE(resp), nil
		} else if !errors.Is(perr, errCanaryTruncated) {
			return 0, false, nil, perr
		}
	}
	resp, terr := exchangeDNSTCP(ctx, address, packet, net.Conn.Close)
	if terr != nil {
		if udpErr != nil {
			// A silent UDP attempt consumes the whole attempt budget, so the
			// TCP fallback then fails on the spent context; report both or
			// the log blames the TCP dial for what was an unanswered query.
			return 0, false, nil, fmt.Errorf("%w: %w; %w: %w", errMLDSAProofUDP, udpErr, errMLDSAProofTCPFallback, terr)
		}
		return 0, false, nil, terr
	}
	rcode, ad, perr := parseCanaryResponse(packet, resp)
	if perr != nil {
		return 0, false, nil, perr
	}
	return rcode, ad, parseCanaryEDE(resp), nil
}

// MLDSAACapability reports whether this image carries the ML-DSA-44
// validation stack: OpenSSL provider algorithm, overlaid libdnssec, and
// kresd linked against it. Deployment guard, not live proof (the proof
// leg + CI matrix own liveness): a base image without libdnssec (kresd
// 6.5 class) shows up here as missing "linked" at boot instead of
// silently dropping the feature. Best-effort: any failure is "unknown".
func MLDSAACapability(ctx context.Context) string {
	return mldsaCapabilityFromRunner(ctx, supervisor.ProcessRunner{})
}

func mldsaCapabilityFromRunner(ctx context.Context, runner supervisor.CommandRunner) string {
	ssl, sslErr := runCapabilityOutput(ctx, runner, "/usr/bin/openssl", "list", "-signature-algorithms")
	lib, libErr := runCapabilityOutput(ctx, runner, "/sbin/ldconfig", "-p")
	link, linkErr := runCapabilityOutput(ctx, runner, "/usr/bin/ldd", "/usr/sbin/kresd")
	if sslErr != nil || libErr != nil || linkErr != nil {
		return unknownText
	}
	return parseMLDSAACapability(ssl, lib, link)
}

func runCapabilityOutput(ctx context.Context, runner supervisor.CommandRunner, path string, args ...string) (string, error) {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := runner.RunCommand(runCtx, supervisor.CommandSpec{Path: path, Args: args, Component: "mldsa-capability"}, 10*time.Second)
	if err != nil || result.Exit.Code != 0 {
		if err == nil {
			err = errors.New("nonzero exit")
		}
		return "", err
	}
	return result.Exit.Stdout, nil
}

// parseMLDSAACapability folds three presence checks into one greppable
// value: provider algorithm, library file, kresd linkage. Missing parts
// are simply absent, so "provider+libdnssec" without "linked" is the
// exact signature of a libdnssec-less base image.
func parseMLDSAACapability(sslOut, ldOut, lddOut string) string {
	parts := make([]string, 0, 3)
	if strings.Contains(sslOut, "ML-DSA-44") {
		parts = append(parts, "provider")
	}
	if strings.Contains(ldOut, "libdnssec.so.10") {
		parts = append(parts, "libdnssec")
	}
	if strings.Contains(lddOut, "libdnssec") {
		parts = append(parts, "linked")
	}
	if len(parts) == 0 {
		return unknownText
	}
	return strings.Join(parts, "+")
}

// CanaryCause is the operator-readable verdict of one classic canary leg. It
// separates a validator that is broken ("open:*", "closed:*", "unexpected:*")
// from a canary name the resolver could not resolve at all ("unresolvable:*"),
// which says nothing about validation: the name is missing from the
// environment (hermetic or offline world) or its authority is unreachable.
type CanaryCause string

const (
	// CanaryCauseOK: the leg behaved like a validating resolver.
	CanaryCauseOK CanaryCause = "ok"
	// CanaryCauseOpenNoAD: the positive leg answered without AD (validation off).
	CanaryCauseOpenNoAD CanaryCause = "open:no-ad"
	// CanaryCauseOpenAcceptedBogus: the negative leg accepted a broken chain.
	CanaryCauseOpenAcceptedBogus CanaryCause = "open:accepted-bogus"
	// CanaryCauseUnresolvableNXDomain: the configured name does not exist.
	CanaryCauseUnresolvableNXDomain CanaryCause = "unresolvable:nxdomain"
	// CanaryCauseUnresolvableNoAuthority: SERVFAIL with EDE 22 and no DNSSEC
	// code, no authority of the name's zone could be reached (kresd's only
	// reachability error; it never emits EDE 23).
	CanaryCauseUnresolvableNoAuthority CanaryCause = "unresolvable:no-reachable-authority"
)

// canaryClosedCause is a SERVFAIL (or other rcode) on a leg that must succeed.
// EDE codes, when the resolver attached any, are kept: they name the bogus
// reason (RFC 8914 codes 6-10 and so on).
func canaryClosedCause(rcode int, ede []int) CanaryCause {
	if len(ede) == 0 {
		return CanaryCause(fmt.Sprintf("closed:rcode=%d", rcode))
	}
	return CanaryCause(fmt.Sprintf("closed:rcode=%d:ede=%v", rcode, ede))
}

// canaryUnexpectedCause is an rcode the negative leg must never return.
func canaryUnexpectedCause(rcode int) CanaryCause {
	return CanaryCause(fmt.Sprintf("unexpected:rcode=%d", rcode))
}

// Unresolvable reports whether the leg failed because its name could not be
// resolved rather than because validation misbehaved.
func (c CanaryCause) Unresolvable() bool {
	return strings.HasPrefix(string(c), "unresolvable:")
}

// edeNoReachableAuthority is the RFC 8914 info-code kresd sets when every
// name server of a delegation failed.
const edeNoReachableAuthority = 22

// edeDNSSEC reports whether code names a DNSSEC validation failure: 1/2
// unsupported DNSKEY/DS algorithm, 5 indeterminate, 6-12 bogus, expired,
// not-yet-valid, missing DNSKEY/RRSIG/zone-key bit/NSEC, 25 expired before
// valid, 27 unsupported NSEC3 iterations.
func edeDNSSEC(code int) bool {
	return code == 1 || code == 2 || (code >= 5 && code <= 12) || code == 25 || code == 27
}

// canaryUnresolvableServfail classifies a SERVFAIL carrying EDE 22 and no
// DNSSEC code. A DNSSEC code beside it means validation rejected the data, so
// the failure stays a validation verdict.
func canaryUnresolvableServfail(ede []int) (CanaryCause, bool) {
	found := false
	for _, code := range ede {
		if edeDNSSEC(code) {
			return "", false
		}
		if code == edeNoReachableAuthority {
			found = true
		}
	}
	return CanaryCauseUnresolvableNoAuthority, found
}

// classifyCanaryPositive judges the positive leg (must answer NOERROR + AD).
func classifyCanaryPositive(rcode int, ad bool, ede []int) (ok bool, cause CanaryCause) {
	if rcode == 0 && ad {
		return true, CanaryCauseOK
	}
	if rcode == 0 {
		return false, CanaryCauseOpenNoAD
	}
	if rcode == 3 {
		return false, CanaryCauseUnresolvableNXDomain
	}
	if rcode == 2 {
		if cause, found := canaryUnresolvableServfail(ede); found {
			return false, cause
		}
	}
	return false, canaryClosedCause(rcode, ede)
}

// classifyCanaryNegative judges the negative leg (must SERVFAIL because its
// chain is broken). A SERVFAIL that only says "no authority reachable" is no
// validation verdict, and NXDOMAIN means the name is absent from the world
// being queried.
func classifyCanaryNegative(rcode int, ede []int) (ok bool, cause CanaryCause) {
	switch rcode {
	case 2:
		if cause, found := canaryUnresolvableServfail(ede); found {
			return false, cause
		}
		return true, CanaryCauseOK
	case 0:
		return false, CanaryCauseOpenAcceptedBogus
	case 3:
		return false, CanaryCauseUnresolvableNXDomain
	default:
		return false, canaryUnexpectedCause(rcode)
	}
}

// CanaryFailureKind says why an unhealthy round failed, for the log line and
// dashboards: the resolver could not resolve a canary name (an environment
// problem, nothing is proven either way) or validation itself misbehaved.
type CanaryFailureKind string

const (
	// CanaryFailureNone: the round is healthy.
	CanaryFailureNone CanaryFailureKind = ""
	// CanaryFailureUnresolvable: every failing leg could not resolve its name.
	CanaryFailureUnresolvable CanaryFailureKind = "unresolvable"
	// CanaryFailureValidation: at least one leg shows broken validation.
	CanaryFailureValidation CanaryFailureKind = "validation"
)

// DNSSECCanaryResult is one round: classic halves plus the ML-DSA leg.
// Details are operator-readable open/closed directions.
type DNSSECCanaryResult struct {
	PositiveOK     bool
	PositiveDetail CanaryCause
	NegativeOK     bool
	NegativeDetail CanaryCause
	MLDSAChecked   bool
	MLDSAOK        bool
	MLDSADetail    string
}

func (r DNSSECCanaryResult) Healthy() bool {
	return r.PositiveOK && r.NegativeOK && (!r.MLDSAChecked || r.MLDSAOK)
}

// FailureKind classifies an unhealthy round; a validation-shaped failing leg
// outranks unresolvable ones.
func (r DNSSECCanaryResult) FailureKind() CanaryFailureKind {
	if r.Healthy() {
		return CanaryFailureNone
	}
	if (r.MLDSAChecked && !r.MLDSAOK) ||
		(!r.PositiveOK && !r.PositiveDetail.Unresolvable()) ||
		(!r.NegativeOK && !r.NegativeDetail.Unresolvable()) {
		return CanaryFailureValidation
	}
	return CanaryFailureUnresolvable
}

func (r DNSSECCanaryResult) Describe() string {
	desc := "which=positive cause=" + string(r.PositiveDetail) + "; which=negative cause=" + string(r.NegativeDetail)
	if r.MLDSAChecked && !r.MLDSAOK {
		desc += "; which=mldsa44 cause=" + r.MLDSADetail
	}
	return desc
}

// DNSSECCanaryTickEvent is the canary visibility line. It is logged on state
// changes and failing rounds, never as a healthy per-round heartbeat: healthy
// steady state stays silent (a 60s metronome is noise, not signal), while
// proof success, first failure, skip enter/exit, and recovery each leave
// exactly one line and a long failing streak is rate-limited by the
// controller. Alarms keep their own event.
const DNSSECCanaryTickEvent = "dnssec.canary_tick"

// Outcome latch values for the visibility line.
const (
	CanaryOutcomeHealthy = "healthy"
	CanaryOutcomeFailing = "failing"
	CanaryOutcomeSkipped = "skipped"
)

// Three-state DNSSEC health values emitted on dnssec.health.
const (
	CanaryHealthHealthy   = "healthy"
	CanaryHealthUnhealthy = "unhealthy"
	CanaryHealthUnknown   = "unknown"
)

var CanarySkipBackoffSchedule = []time.Duration{
	2 * time.Second,
	5 * time.Second,
	15 * time.Second,
	30 * time.Second,
	60 * time.Second,
}

func CanarySkipBackoffDelay(step int, maxInterval time.Duration, jitterFn func(base, maxInterval time.Duration) time.Duration) time.Duration {
	step = min(max(step, 0), len(CanarySkipBackoffSchedule)-1)
	base := CanarySkipBackoffSchedule[step]
	if maxInterval > 0 {
		base = min(base, maxInterval)
	}
	if jitterFn != nil {
		return jitterFn(base, maxInterval)
	}
	return AddCanaryJitter(base, maxInterval)
}

// AddCanaryJitter adds 0..20% positive jitter to base while clamping the
// final delay to maxInterval (so the 60s cap is never exceeded).
func AddCanaryJitter(base, maxInterval time.Duration) time.Duration {
	return addCanaryJitterFrom(rand.Reader, base, maxInterval)
}

// addCanaryJitterFrom is AddCanaryJitter drawing its randomness from source;
// an unreadable source leaves the delay unjittered.
func addCanaryJitterFrom(source io.Reader, base, maxInterval time.Duration) time.Duration {
	if max(base, 0) == 0 {
		return 0
	}
	var b [2]byte
	if _, err := io.ReadFull(source, b[:]); err != nil {
		return base
	}
	return jitterCanaryDelay(base, maxInterval, binary.BigEndian.Uint16(b[:]))
}

// jitterCanaryDelay adds 0..20% (random mod 21 percent) to base and clamps
// the result to maxInterval when one is set.
func jitterCanaryDelay(base, maxInterval time.Duration, random uint16) time.Duration {
	pct := int64(random % 21)
	jittered := base + (base*time.Duration(pct))/100
	if maxInterval > 0 {
		jittered = min(jittered, maxInterval)
	}
	return jittered
}

func CanaryHealth(skipped bool, res DNSSECCanaryResult) string {
	if skipped {
		return CanaryHealthUnknown
	}
	if res.Healthy() {
		return CanaryHealthHealthy
	}
	return CanaryHealthUnhealthy
}

// canaryTickLine classifies one executed round for the visibility line:
// it returns the log line (empty when steady state stays silent) and the
// outcome latch value ("healthy", "failing", or "skipped"). Failing rounds
// always produce a line here; the controller demotes repeated ones in a
// long streak to DEBUG (canaryFailLogSchedule). Healthy and skipped rounds
// log only on transition. The fails argument is the
// streak position the round will hold (pass canaryConsecFails+1 before the
// increment). Pure for table tests; the latch lives on the Controller.
func CanaryTickLine(skipped bool, res DNSSECCanaryResult, proven bool, lastOutcome string, fails int) (string, string) {
	mldsaStatus := "unchecked"
	if proven {
		mldsaStatus = "proven"
	} else if res.MLDSAChecked {
		mldsaStatus = "ok"
		if !res.MLDSAOK {
			mldsaStatus = res.MLDSADetail
		}
	}
	outcome := CanaryOutcomeHealthy
	if skipped {
		outcome = CanaryOutcomeSkipped
	} else if !res.Healthy() {
		outcome = CanaryOutcomeFailing
	}
	if outcome == lastOutcome && outcome != CanaryOutcomeFailing {
		return "", outcome
	}
	switch outcome {
	case CanaryOutcomeSkipped:
		return DNSSECCanaryTickEvent + " skipped=true", outcome
	case CanaryOutcomeHealthy:
		return fmt.Sprintf("%s healthy=true mldsa=%s", DNSSECCanaryTickEvent, mldsaStatus), outcome
	default:
		return fmt.Sprintf("%s healthy=false fails=%d mldsa=%s", DNSSECCanaryTickEvent, fails, mldsaStatus), outcome
	}
}

// CanaryNames selects the two classic canary query names. Empty fields
// select the built-in defaults (CanaryPositiveName, DefaultCanaryNegativeName).
// Positive is queried for its NS RRset, so it must be a signed zone apex that
// validates; Negative is queried for A and must be broken by design so a
// validating resolver answers SERVFAIL.
type CanaryNames struct {
	Positive string
	Negative string
}

// Resolved returns the names with defaults substituted for empty fields.
func (n CanaryNames) Resolved() CanaryNames {
	if n.Positive == "" {
		n.Positive = CanaryPositiveName
	}
	if n.Negative == "" {
		n.Negative = DefaultCanaryNegativeName
	}
	return n
}

// runDNSSECCanary probes validator health in both directions: the
// positive half must validate (AD), the negative half must reject
// (SERVFAIL). Transport failures skip the round silently: kresd liveness
// is kresd's own events, the canary judges validation only. A name the
// resolver could not resolve fails its leg with an "unresolvable:*" cause so
// a missing canary zone reads differently from a broken validator.
func RunDNSSECCanary(ctx context.Context, address string, names CanaryNames, query CanaryQueryFunc) (DNSSECCanaryResult, bool) {
	var res DNSSECCanaryResult
	names = names.Resolved()
	prcode, pad, pede, perr := query(ctx, address, names.Positive, canaryPositiveQtype)
	if perr != nil {
		return res, true
	}
	nrcode, _, nede, nerr := query(ctx, address, names.Negative, canaryNegativeQtype)
	if nerr != nil {
		return res, true
	}
	res.PositiveOK, res.PositiveDetail = classifyCanaryPositive(prcode, pad, pede)
	res.NegativeOK, res.NegativeDetail = classifyCanaryNegative(nrcode, nede)
	return res, false
}
