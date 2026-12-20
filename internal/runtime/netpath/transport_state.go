//go:build linux

package netpath

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"time"

	appconfig "github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/recovery"
)

// Transport lifecycle (WARP_ENABLED / WIREGUARD_ENABLED).
//
// One Controller serves three mutually exclusive transports, selected once
// at construction and never changed at runtime (no failover, no fallback):
//
//   - warp: the original lifecycle in controller.go, untouched.
//   - wireguard: wg0 from a user-supplied conf is the ONLY egress. The
//     egress-wgonly.nft policy is loaded before anything else, the tunnel
//     must show a verified handshake and a working data plane before GOST or
//     kresd start, and recovery only ever re-establishes the same tunnel
//     under the same (or an identical re-loaded) policy.
//   - none: the deny-all policy is loaded, nothing else runs; the process
//     stays up (PID 1) in the static safe-disabled phase.

const (
	// DefaultTransportStateDir / DefaultTransportStatePath locate the state
	// file the health checks read (see TransportState).
	DefaultTransportStateDir  = "/run/wdns"
	DefaultTransportStatePath = DefaultTransportStateDir + "/transport-state.json"

	defaultWGHandshakeTimeout      = 30 * time.Second
	defaultWGHandshakeMaxAge       = 3 * time.Minute
	defaultWGProbeTimeout          = 60 * time.Second
	defaultWGProbePoll             = time.Second
	defaultWGStatusRefreshInterval = 30 * time.Second

	// wgBackoffMinAttempts / wgBackoffMaxAttempts bound the repair attempt
	// count derived by wgBackoffAttempts.
	wgBackoffMinAttempts = 5
	wgBackoffMaxAttempts = 32

	// DefaultWGProbeFailureThreshold is the number of consecutive data-plane
	// probe failures required before recoverWireGuardTick marks the tunnel
	// degraded and triggers repairWireGuard while wg0 is present.
	DefaultWGProbeFailureThreshold = 3
)

// TransportPhase is the coarse lifecycle phase published to the health
// checks.
type TransportPhase string

const (
	TransportPhaseStarting     TransportPhase = "starting"
	TransportPhaseReady        TransportPhase = "ready"
	TransportPhaseDegraded     TransportPhase = "degraded"
	TransportPhaseSafeDisabled TransportPhase = "safe-disabled"
)

// TransportPolicyLabel names the egress table that is (about to be) active.
type TransportPolicyLabel string

const (
	TransportPolicyBootstrap TransportPolicyLabel = "bootstrap"
	TransportPolicyStrict    TransportPolicyLabel = "strict"
	TransportPolicyWGOnly    TransportPolicyLabel = "wgonly"
	TransportPolicyDenyAll   TransportPolicyLabel = "deny-all"
)

// TransportState is the JSON document at DefaultTransportStatePath. Detail
// is a short fixed phrase: never an error text, a path argument or any
// configuration content.
type TransportState struct {
	Transport   appconfig.Transport  `json:"transport"`
	Phase       TransportPhase       `json:"phase"`
	Policy      TransportPolicyLabel `json:"policy"`
	Detail      string               `json:"detail"`
	UpdatedUnix int64                `json:"updated_unix"`
}

// TransportStateWriter persists a state document.
type TransportStateWriter interface {
	WriteTransportState(state TransportState) error
}

// stateDirClass names the permission classes of directories this package
// creates; each class owns its mode in stateDirModes.
type stateDirClass uint8

// stateDirHealthReadable is the transport state directory: it holds only
// non-secret phase text and must stay readable by the unprivileged health user.
const stateDirHealthReadable stateDirClass = iota

var stateDirModes = [...]os.FileMode{stateDirHealthReadable: 0o755}

// FileTransportStateWriter writes the state atomically (temp file in the
// same directory, then rename) with mode 0644 so the unprivileged health
// checks can read it.
type FileTransportStateWriter struct {
	Path   string
	remove func(string) error
}

// WriteTransportState implements TransportStateWriter.
func (w FileTransportStateWriter) WriteTransportState(state TransportState) error {
	return w.writeTransportState(state, (*os.File).Write, (*os.File).Close)
}

func (w FileTransportStateWriter) writeTransportState(state TransportState, write func(*os.File, []byte) (int, error), closeFile func(*os.File) error) (err error) {
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode transport state: %w", err)
	}
	dir := filepath.Dir(w.Path)
	// The directory is created by the image; this covers dev/test layouts.
	// World-readable on purpose: the state holds no secrets.
	if err := os.MkdirAll(dir, stateDirModes[stateDirHealthReadable]); err != nil {
		return fmt.Errorf("create transport state directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".transport-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create transport state temp file: %w", err)
	}
	committed := false
	remove := w.remove
	if remove == nil {
		remove = os.Remove
	}
	defer func() {
		if committed {
			return
		}
		if rmErr := removeTransportTempFile(tmp.Name(), remove); rmErr != nil {
			err = errors.Join(err, rmErr)
		}
	}()
	if _, err := write(tmp, append(data, '\n')); err != nil {
		return errors.Join(fmt.Errorf("write transport state: %w", err), closeFile(tmp))
	}
	if err := tmp.Chmod(0o644); err != nil {
		return errors.Join(fmt.Errorf("%w: %w", errChmodTransportState, err), closeFile(tmp))
	}
	if err := closeFile(tmp); err != nil {
		return fmt.Errorf("close transport state: %w", err)
	}
	if err := os.Rename(tmp.Name(), w.Path); err != nil {
		return fmt.Errorf("%w: %w", errCommitTransportState, err)
	}
	committed = true
	return nil
}

func removeTransportTempFile(path string, remove func(string) error) error {
	if err := remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove transport state temp file: %w", err)
	}
	return nil
}

// WireGuardTransportConfig tunes the wireguard-mode lifecycle. Zero values
// select the defaults.
type WireGuardTransportConfig struct {
	// HandshakeTimeout bounds the wait for the first verified handshake.
	HandshakeTimeout time.Duration
	// HandshakeMaxAge is the staleness threshold: a latest handshake older
	// than this marks the tunnel degraded (WireGuard rekeys every ~2m under
	// traffic, and the recovery probe generates traffic every tick).
	HandshakeMaxAge time.Duration
	// ProbeTimeout/ProbePoll bound the startup wait for the data-plane
	// probe through wg0.
	ProbeTimeout time.Duration
	ProbePoll    time.Duration
	// ProbeFailureThreshold is the number of consecutive data-plane probe
	// failures required before triggering tunnel repair; zero selects
	// DefaultWGProbeFailureThreshold.
	ProbeFailureThreshold int
	// StatusRefreshInterval bounds how often Status() is polled on healthy
	// data-plane probe ticks to verify handshake freshness; zero selects 30s.
	StatusRefreshInterval time.Duration
	// Backoff spaces repair attempts (the last step repeats: the controller
	// never gives up on the one tunnel it owns, it only slows down).
	Backoff recovery.BackoffPolicy
}

func (t WireGuardTransportConfig) WithDefaults() WireGuardTransportConfig {
	if t.HandshakeTimeout <= 0 {
		t.HandshakeTimeout = defaultWGHandshakeTimeout
	}
	if t.HandshakeMaxAge <= 0 {
		t.HandshakeMaxAge = defaultWGHandshakeMaxAge
	}
	if t.ProbeTimeout <= 0 {
		t.ProbeTimeout = defaultWGProbeTimeout
	}
	if t.ProbePoll <= 0 {
		t.ProbePoll = defaultWGProbePoll
	}
	if t.ProbeFailureThreshold <= 0 {
		t.ProbeFailureThreshold = DefaultWGProbeFailureThreshold
	}
	if t.StatusRefreshInterval <= 0 {
		t.StatusRefreshInterval = defaultWGStatusRefreshInterval
	}
	if t.Backoff.Attempts <= 0 {
		initial := t.Backoff.Initial
		if initial <= 0 {
			initial = time.Second
		}
		maximum := t.Backoff.Maximum
		if maximum <= 0 {
			maximum = 30 * time.Second
		}
		t.Backoff = recovery.BackoffPolicy{
			Initial:  initial,
			Maximum:  maximum,
			Attempts: wgBackoffAttempts(initial, maximum),
		}
	}
	return t
}

// RepairDelay is the minimum spacing before repair attempt number attempt
// (zero based); beyond the policy's attempts the last delay repeats.
func (t WireGuardTransportConfig) RepairDelay(attempt int) time.Duration {
	if attempt >= t.Backoff.Attempts {
		attempt = t.Backoff.Attempts - 1
	}
	return t.Backoff.Delay(attempt)
}

// wgBackoffAttempts returns at least 5 attempts and enough doubling steps
// from initial to reach maximum so an operator-raised WDNS_WG_BACKOFF_MAX
// (up to 300s) is actually reached rather than capping early at 16s. The
// first attempt waits initial, so reaching maximum takes one attempt plus
// ceil(log2(maximum/initial)) doublings, bounded to wgBackoffMaxAttempts.
func wgBackoffAttempts(initial, maximum time.Duration) int {
	if initial <= 0 {
		return wgBackoffMinAttempts
	}
	doublings := bits.Len64(uint64(max((max(maximum, initial)-1)/initial, 0)))
	return min(max(1+doublings, wgBackoffMinAttempts), wgBackoffMaxAttempts)
}
