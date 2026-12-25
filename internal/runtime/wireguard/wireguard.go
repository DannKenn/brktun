//go:build linux

package wireguard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

// WireGuardBringer manages the wg0 interface lifecycle. nil = WG disabled.
// All methods must be safe to call from the controller goroutine.
type WireGuardBringer interface {
	// BringUp creates and configures the wg0 interface if it does not exist.
	// Idempotent: returns nil immediately if wg0 already exists.
	BringUp(ctx context.Context) error
	// TearDown removes the wg0 interface. Called during controller shutdown
	// after all supervised children have stopped.
	TearDown(ctx context.Context) error
	// Alive reports whether the wg0 interface currently exists in the kernel.
	Alive(ctx context.Context) (bool, error)
}

// wireGuardFwMark tags every packet WireGuard emits to the underlay
// (handshake, keepalive, transport data). The nftables peer exception matches
// on this mark together with the underlay interface and the peer endpoint, so
// no other process can use the exception for its own traffic. Fixed value,
// applied by the staged setconf; no ip rule ever selects on it, so it has no
// routing side effects.
const (
	wireGuardFwMark = "1001"
	wgInterfaceName = "wg0"
)

// WGIfaceBringer implements WireGuardBringer using ip(8) and wg(8).
// It does NOT use wg-quick; commands are issued individually via sudo
// with pinned arguments matching the sudoers alias (no wildcards).
type WGIfaceBringer struct {
	ConfPath string
	Env      []string
	Logger   *slog.Logger
	Runner   supervisor.CommandRunner // nil → ProcessRunner{}
	// ConfData holds an optional rendered wg-quick configuration sourced from
	// config.yaml instead of reading ConfPath from disk.
	ConfData []byte
	// StubOwnsDNS indicates the built-in stub resolver consumes WireGuard DNS
	// entries when kresd and dnsproxy are disabled, suppressing the ignored
	// directive warning.
	StubOwnsDNS bool
	// DNSOwnerName names the resolver owning DNS when StubOwnsDNS is false
	// (e.g. "kresd" or "dnsproxy"). Defaults to "kresd" (or "stub").
	DNSOwnerName string
	// RuntimeDir overrides where staged copies live ("" = /run/wg). Tests only.
	RuntimeDir string
}

// wgSysfsNetClass is the sysfs directory Alive probes for the wg0 entry.
// A variable (not a const) so tests point it at a tempdir; production
// always uses the real /sys/class/net.
var wgSysfsNetClass = "/sys/class/net"

// SysfsNetClassPtr and HandshakePollPtr expose the package's test seams to
// controller-level tests that cannot reach the unexported variables.
func SysfsNetClassPtr() *string { return &wgSysfsNetClass }

// ProcNetRoutePtr and ProcNetIPv6RoutePtr return the routing-table path seams.
func ProcNetRoutePtr() *string { return &wgProcNetRoute }

// ProcNetIPv6RoutePtr returns the IPv6 routing-table path seam.
func ProcNetIPv6RoutePtr() *string { return &wgProcNetIPv6Route }

// HandshakePollPtr returns the handshake poll interval seam.
func HandshakePollPtr() *time.Duration { return &wgHandshakePoll }

// EndpointLookupPtr exposes the endpoint resolver seam to controller-level tests.
func EndpointLookupPtr() *func(context.Context, string) ([]netip.Addr, error) {
	return &lookupWGEndpoint
}

// WireGuardFwMark is the fwmark the bringer pins on wg0.
const WireGuardFwMark = wireGuardFwMark

// StageAppliedConfRecord writes the persisted applied-conf record for the
// configured conf as a previous controller process would have left it.
func (w WGIfaceBringer) StageAppliedConfRecord(ifindex string) error {
	conf, err := w.readResolvedTransportConf(context.Background())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(w.RuntimeDir, 0o700); err != nil {
		return fmt.Errorf("create WireGuard runtime directory: %w", err)
	}
	if err := os.WriteFile(w.runtimePath(wgAppliedHashName), formatAppliedConfRecord(sha256.Sum256(conf.setconf()), ifindex), 0o600); err != nil {
		return fmt.Errorf("write applied WireGuard configuration record: %w", err)
	}
	return nil
}

func (w WGIfaceBringer) runner() supervisor.CommandRunner {
	if w.Runner != nil {
		return w.Runner
	}
	return supervisor.ProcessRunner{}
}

func (w WGIfaceBringer) cleanupAfterBringUpFailure(ctx context.Context, original error) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if teardownErr := w.runWGCommand(cleanupCtx, wgSetupHelperPath, "--transport-teardown"); teardownErr != nil && w.Logger != nil {
		logging.Emit(cleanupCtx, w.Logger, slog.LevelError, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "WireGuard route cleanup failed",
			Err:       teardownErr,
			ErrorCode: contracts.CodeWireGuard,
			Attrs: []slog.Attr{
				slog.Group("interface", slog.String("name", wgInterfaceName)),
				slog.String("stage", "endpoint_routes"),
			},
		})
	}
	if cleanupErr := w.runWGCommand(cleanupCtx, "/usr/sbin/ip", "link", "del", "wg0"); cleanupErr != nil && w.Logger != nil {
		logging.Emit(cleanupCtx, w.Logger, slog.LevelError, logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardCleanupFailed,
			Outcome:   logging.OutcomeFailure,
			Message:   "WireGuard interface cleanup failed",
			Err:       cleanupErr,
			ErrorCode: contracts.CodeWireGuard,
			Attrs: []slog.Attr{
				slog.Group("interface", slog.String("name", wgInterfaceName)),
				slog.String("stage", "interface"),
			},
		})
	}
	return original
}

func (w WGIfaceBringer) Alive(ctx context.Context) (bool, error) {
	// Existence probe via sysfs, never via child: the recovery loop calls
	// Alive every tick, and spawning `ip link show` for the answer would cost a
	// sudo fork per tick and log `Device "wg0" does not exist.` while wg0 is
	// down.
	if _, err := os.Stat(filepath.Join(wgSysfsNetClass, "wg0")); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("inspect WireGuard interface: %w", err)
	}
	return true, nil
}

// ReadTransferCounters reads wg0 RX/TX byte counters directly from sysfs
// without spawning a subprocess.
func (w WGIfaceBringer) ReadTransferCounters(context.Context) (rxBytes, txBytes int64, err error) {
	rxBytes, err = readSysfsInt64(filepath.Join(wgSysfsNetClass, "wg0", "statistics", "rx_bytes"))
	if err != nil {
		return 0, 0, err
	}
	txBytes, err = readSysfsInt64(filepath.Join(wgSysfsNetClass, "wg0", "statistics", "tx_bytes"))
	if err != nil {
		return 0, 0, err
	}
	return rxBytes, txBytes, nil
}

func readSysfsInt64(path string) (int64, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return 0, fmt.Errorf("read WireGuard counter: %w", err)
	}
	value, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse WireGuard counter: %w", err)
	}
	return value, nil
}

// WGStatus is the read-only `wdns-wg-setup --status` snapshot for the
// startup dossier: presence, addresses, peer endpoint, latest-handshake
// epoch and transfer counters. Absence is data (retired-by-design), never
// an error; only tool failures and malformed output error.
type WGStatus struct {
	Interface            string   `json:"interface"`
	Present              bool     `json:"present"`
	Up                   bool     `json:"up"`
	PeerConfigured       bool     `json:"peer_configured"`
	Addresses            []string `json:"addresses"`
	PeerEndpoint         string   `json:"peer_endpoint"`
	LatestHandshakeEpoch int64    `json:"latest_handshake_epoch"`
	TransferRxBytes      int64    `json:"transfer_rx_bytes"`
	TransferTxBytes      int64    `json:"transfer_tx_bytes"`
}

// ParseWGStatus decodes helper output strictly: the helper and the
// gateway ship in one image, so drift fails loudly instead of silently
// misreading a reshaped snapshot.
func ParseWGStatus(data []byte) (WGStatus, error) {
	var status WGStatus
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&status); err != nil {
		return WGStatus{}, fmt.Errorf("decode wg0 status: %w", err)
	}
	if status.Interface != "wg0" {
		return WGStatus{}, fmt.Errorf("decode wg0 status: interface %q", status.Interface)
	}
	if status.Addresses == nil {
		status.Addresses = []string{}
	}
	return status, nil
}

// Status runs the pinned read-only helper verb and parses its snapshot.
// A nonzero helper exit is a tool failure (loud); interface absence
// arrives as Present=false with nil error.
func (w WGIfaceBringer) Status(ctx context.Context) (WGStatus, error) {
	result, err := w.runner().RunCommand(ctx, supervisor.CommandSpec{
		Path:      "/usr/bin/sudo",
		Args:      []string{"/usr/local/bin/wdns-wg-setup", "--status"},
		Env:       w.Env,
		Component: "wireguard",
		Logger:    w.Logger,
	}, 10*time.Second)
	if err != nil {
		return WGStatus{}, fmt.Errorf("inspect WireGuard status: %w", err)
	}
	if result.Exit.Code != 0 {
		return WGStatus{}, fmt.Errorf("wg0 status inspection failed: %s", result.Exit.Stderr)
	}
	return ParseWGStatus([]byte(result.Exit.Stdout))
}

// FormatHandshakeAgo renders a handshake epoch for the dossier ("12s
// ago", "never" for epoch 0). Future epochs clamp to "0s ago": clock
// skew must not print negative durations.
func FormatHandshakeAgo(epoch int64, now time.Time) string {
	if epoch <= 0 {
		return "never"
	}
	ago := max(now.Unix()-epoch, 0)
	if ago < 60 {
		return fmt.Sprintf("%ds ago", ago)
	}
	if ago < 3600 {
		return fmt.Sprintf("%dm ago", ago/60)
	}
	return fmt.Sprintf("%dh ago", ago/3600)
}

func (w WGIfaceBringer) runWGCommand(ctx context.Context, args ...string) error {
	result, err := w.runner().RunCommand(ctx, supervisor.CommandSpec{
		Path:      "/usr/bin/sudo",
		Args:      args,
		Env:       w.Env,
		Component: "wireguard",
		Logger:    w.Logger,
	}, 10*time.Second)
	if err != nil {
		return fmt.Errorf("run WireGuard command: %w", err)
	}
	if result.Exit.Code != 0 {
		return fmt.Errorf("WireGuard command %q failed: %s", args, result.Exit.Stderr)
	}
	return nil
}
