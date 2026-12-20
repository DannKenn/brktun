package hfp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dannkenn/brktun/internal/warp"
)

type Target struct {
	URL       string
	Address   netip.AddrPort
	EchoNonce bool // Check a fresh X-WDNS-Probe-Nonce echo if the target supports it.
}

const nonceHeader = "X-Wdns-Probe-Nonce"

var (
	errHFPNonceMismatch      = errors.New("HFP nonce missing or mismatched")
	errUnsupportedValidation = errors.New("unsupported validation mode")
)

type ValidationMode uint8

const (
	// ValidateWARPTrace requires the target's trace body to report warp=on or warp=plus.
	ValidateWARPTrace ValidationMode = iota
	// ValidateHTTPResponse accepts any bounded body after a successful verified HTTPS response.
	ValidateHTTPResponse
)

type Config struct {
	Interface      string
	Target         Target
	Timeout        time.Duration
	Roots          *x509.CertPool
	ValidationMode ValidationMode
}
type Observation struct {
	ObservedAt           time.Time `json:"observed_at"`
	Healthy              bool      `json:"healthy"`
	ConsecutiveSuccesses uint32    `json:"consecutive_successes"`
	ConsecutiveFailures  uint32    `json:"consecutive_failures"`
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.Interface) == "" {
		return errors.New("interface is required")
	}
	if c.Timeout <= 0 || c.Timeout > time.Minute {
		return errors.New("timeout must be in (0,1m]")
	}
	if c.ValidationMode != ValidateWARPTrace && c.ValidationMode != ValidateHTTPResponse {
		return errUnsupportedValidation
	}
	return validateTarget(c.Target)
}

func validateTarget(t Target) error {
	u, e := url.Parse(t.URL)
	if e != nil {
		return fmt.Errorf("parse HFP target URL: %w", e)
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!t.Address.IsValid() || t.Address.Addr().Unmap().IsUnspecified() || t.Address.Port() == 0 {
		return errors.New("must use HTTPS URL and numeric address:port")
	}
	return nil
}

func Probe(ctx context.Context, c Config) (bool, error) {
	if err := c.Validate(); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	err := probeTarget(ctx, c.Interface, c.Roots, c.Target, c.ValidationMode)
	return err == nil, err
}

func probeTarget(ctx context.Context, iface string, roots *x509.CertPool, t Target, mode ValidationMode) (retErr error) {
	const maxTraceBytes = 8 << 10
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{}
		d.Control = func(_, _ string, raw syscall.RawConn) error {
			var inner error
			e := raw.Control(func(fd uintptr) {
				inner = syscall.SetsockoptString(int(fd&math.MaxInt), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			})
			if e != nil {
				return fmt.Errorf("control HFP probe socket: %w", e)
			}
			if inner != nil {
				return fmt.Errorf("bind HFP probe interface: %w", inner)
			}
			return nil
		}
		return d.DialContext(ctx, "tcp", t.Address.String())
	}}
	defer tr.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if e != nil {
		return fmt.Errorf("create HFP probe request: %w", e)
	}
	req.Header.Set("Cache-Control", "no-cache, no-store")
	var nonce string
	if t.EchoNonce {
		nonce = rand.Text()
		req.Header.Set(nonceHeader, nonce)
	}
	resp, e := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if e != nil {
		return fmt.Errorf("send HFP probe request: %w", e)
	}
	defer func() { retErr = errors.Join(retErr, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HFP probe returned HTTP %d", resp.StatusCode)
	}
	if t.EchoNonce {
		echo := resp.Header.Values(nonceHeader)
		if len(echo) != 1 || echo[0] != nonce {
			return errHFPNonceMismatch
		}
	}
	body, e := io.ReadAll(io.LimitReader(resp.Body, maxTraceBytes+1))
	if e != nil {
		return fmt.Errorf("read HFP probe response: %w", e)
	}
	if len(body) > maxTraceBytes {
		return errors.New("HFP response exceeds response limit")
	}
	if mode == ValidateHTTPResponse {
		return nil
	}
	if _, e = warp.ParseTrace(string(body)); e != nil {
		return fmt.Errorf("parse HFP WARP trace: %w", e)
	}
	return nil
}

var discardedBestEffortErrors atomic.Uint64

func discardBestEffortError(err error) {
	if err != nil {
		discardedBestEffortErrors.Add(1)
	}
}

func WriteObservation(path string, o Observation) error {
	if path == "" {
		return errors.New("state path is required")
	}
	b, e := json.Marshal(o)
	if e != nil {
		return fmt.Errorf("encode HFP observation: %w", e)
	}
	return writeTempAndRename(path, b)
}

func writeTempAndRename(path string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".hfp-*")
	if e != nil {
		return fmt.Errorf("create HFP observation file: %w", e)
	}
	return finalizeTempFile(f, path, b)
}

func finalizeTempFile(f io.WriteCloser, path string, b []byte) error {
	type namedTemp interface{ Name() string }
	name := ""
	if named, ok := f.(namedTemp); ok {
		name = named.Name()
		defer func() { discardBestEffortError(os.Remove(name)) }()
	}
	if _, e := f.Write(b); e != nil {
		return errors.Join(e, f.Close())
	}
	if e := f.Close(); e != nil {
		return fmt.Errorf("close HFP observation file: %w", e)
	}
	if e := os.Rename(name, path); e != nil {
		return fmt.Errorf("publish HFP observation: %w", e)
	}
	return nil
}

func ReadObservation(path string, now time.Time, maxAge time.Duration) (Observation, bool, error) {
	var o Observation
	root, e := os.OpenRoot(filepath.Dir(path))
	if errors.Is(e, os.ErrNotExist) {
		return o, false, nil
	}
	if e != nil {
		return o, false, fmt.Errorf("open HFP observation directory: %w", e)
	}
	b, readErr := root.ReadFile(filepath.Base(path))
	e = errors.Join(readErr, root.Close())
	if errors.Is(e, os.ErrNotExist) {
		return o, false, nil
	}
	if e != nil {
		return o, false, e
	}
	return DecodeObservation(b, now, maxAge)
}

// DecodeObservation parses a JSON-encoded HFP Observation and enforces
// freshness and streak invariants shared across file and HTTP polling.
func DecodeObservation(b []byte, now time.Time, maxAge time.Duration) (Observation, bool, error) {
	var o Observation
	if e := json.Unmarshal(b, &o); e != nil {
		return o, false, fmt.Errorf("decode HFP observation: %w", e)
	}
	age := now.Sub(o.ObservedAt)
	if o.ObservedAt.IsZero() || age < 0 || maxAge <= 0 || age > maxAge {
		return Observation{}, false, nil
	}
	if o.Healthy && (o.ConsecutiveSuccesses == 0 || o.ConsecutiveFailures != 0) ||
		!o.Healthy && (o.ConsecutiveFailures == 0 || o.ConsecutiveSuccesses != 0) {
		return Observation{}, false, errors.New("invalid HFP observation streak")
	}
	return o, true, nil
}

// ValidateHTTPURL verifies an HFP HTTP endpoint URL served by brktun (/hfpz).
func ValidateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("parse HFP observation URL: %w", err)
	}
	if u.Scheme != "http" || u.Hostname() == "" || u.User != nil {
		return errors.New("HFP URL must use http://host[:port]/path without credentials")
	}
	return nil
}

// ReadObservationURL fetches an HFP observation from brktun's /hfpz endpoint.
func ReadObservationURL(ctx context.Context, client *http.Client, rawURL string, nowFn func() time.Time, maxAge time.Duration) (Observation, bool, error) {
	const maxBody = 8 << 10
	if ctx == nil || client == nil || nowFn == nil {
		return Observation{}, false, errors.New("context, HTTP client, and clock are required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return Observation{}, false, fmt.Errorf("create HFP observation request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return Observation{}, false, fmt.Errorf("fetch HFP observation: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	closeErr := resp.Body.Close()
	if readErr != nil || closeErr != nil {
		return Observation{}, false, errors.Join(readErr, closeErr)
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		return Observation{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return Observation{}, false, fmt.Errorf("HFP HTTP status %d", resp.StatusCode)
	}
	if len(body) > maxBody {
		return Observation{}, false, errors.New("HFP response exceeds size limit")
	}
	return DecodeObservation(body, nowFn(), maxAge)
}

type Lane uint8

const (
	Primary Lane = iota
	Standby
	Unavailable
)

// Preference chooses a lane only for subsequent requests; workers count probe streaks.
type Preference struct {
	Preferred                    Lane
	FailoverAfter, FailbackAfter uint32
}

func NewPreference(primaryEnabled, standbyEnabled bool, failoverAfter, failbackAfter uint32) Preference {
	p := Preference{FailoverAfter: failoverAfter, FailbackAfter: failbackAfter}
	if !primaryEnabled && standbyEnabled {
		p.Preferred = Standby
	} else if !primaryEnabled {
		p.Preferred = Unavailable
	}
	return p
}

func (p *Preference) Observe(primaryEnabled, standbyEnabled bool, primary Observation, primaryFresh bool, standbyHealthy bool) Lane {
	if !primaryEnabled {
		if standbyEnabled {
			p.Preferred = Standby
		} else {
			p.Preferred = Unavailable
		}
		return p.Preferred
	}
	if !standbyEnabled {
		p.Preferred = Primary
		return p.Preferred
	}
	if !primaryFresh {
		return p.Preferred
	}
	switch p.Preferred {
	case Primary:
		if !primary.Healthy && standbyHealthy && p.FailoverAfter > 0 && primary.ConsecutiveFailures >= p.FailoverAfter {
			p.Preferred = Standby
		}
	case Standby:
		if primary.Healthy && p.FailbackAfter > 0 && primary.ConsecutiveSuccesses >= p.FailbackAfter {
			p.Preferred = Primary
		}
	case Unavailable:
		p.Preferred = Primary
	default:
		p.Preferred = Primary
	}
	return p.Preferred
}
