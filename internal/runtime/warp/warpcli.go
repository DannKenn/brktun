//go:build linux

package warp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/runtime/supervisor"
	"github.com/dannkenn/brktun/internal/warp"
)

type StatusReader interface {
	ReadStatus(ctx context.Context) (warp.ConnectionState, supervisor.CommandResult, error)
}

type WarpCLIConfig struct {
	Path   string
	Env    []string
	Dir    string
	Grace  time.Duration
	Logger *slog.Logger
	// DaemonSocket is the daemon IPC path for readiness waits (empty =
	// unknown; waiters keep spawning). Set from the state dir.
	DaemonSocket string
}

type WarpCLI struct {
	runner supervisor.CommandRunner
	config WarpCLIConfig
}

func NewWarpCLI(runner supervisor.CommandRunner, config WarpCLIConfig) (*WarpCLI, error) {
	if runner == nil {
		return nil, errors.New("nil warp-cli runner")
	}
	if config.Path == "" {
		config.Path = "warp-cli"
	}
	if config.Env == nil {
		config.Env = os.Environ()
	}
	if config.Grace <= 0 {
		config.Grace = supervisor.DefaultGrace
	}
	return &WarpCLI{runner: runner, config: config}, nil
}

func (c *WarpCLI) command(ctx context.Context, args ...string) (supervisor.CommandResult, error) {
	argv := append([]string{"--accept-tos"}, args...)
	result, err := c.runner.RunCommand(ctx, supervisor.CommandSpec{Path: c.config.Path, Args: argv, Env: c.config.Env, Dir: c.config.Dir, Component: "warp-cli", Logger: c.config.Logger}, c.config.Grace)
	if err != nil {
		return result, fmt.Errorf("execute warp-cli command: %w", err)
	}
	if result.Exit.Class != supervisor.ExitCode || result.Exit.Code != 0 {
		return result, &CommandError{Args: argv, Exit: result.Exit}
	}
	return result, nil
}

// ControlReady verifies that warp-cli can successfully query the daemon. It
// deliberately does not parse connection state; readiness observes IPC only.
func (c *WarpCLI) ControlReady(ctx context.Context) error {
	_, err := c.command(ctx, "status")
	return err
}

type CommandError struct {
	Args []string
	Exit supervisor.Exit
}

// redactedArgs returns a log-safe copy: the license value in
// `registration license <secret>` is replaced and never logged.
// Args itself keeps the real value for testability and execution; only
// Error() (the log-safe projection) may be emitted to logs.
func (e *CommandError) redactedArgs() []string {
	out := append([]string(nil), e.Args...)
	for i := range out {
		if out[i] == "registration" && i+2 < len(out) && out[i+1] == "license" {
			out[i+2] = "[REDACTED]"
		}
	}
	for i, arg := range out {
		if redacted, ok := redactSecretArg(arg); ok {
			out[i] = redacted
		}
	}
	return out
}

func redactSecretArg(arg string) (string, bool) {
	for _, marker := range []string{"WARP_LICENSE_KEY=", "token=", "password="} {
		if idx := indexFold(arg, marker); idx >= 0 {
			return arg[:idx+len(marker)] + "[REDACTED]", true
		}
	}
	return arg, false
}

func indexFold(haystack, needle string) int {
	lh, ln := len(haystack), len(needle)
	if ln == 0 || lh < ln {
		return -1
	}
	for i := 0; i+ln <= lh; i++ {
		match := true
		for j := 0; j < ln; j++ {
			c1, c2 := haystack[i+j], needle[j]
			if 'A' <= c1 && c1 <= 'Z' {
				c1 += 'a' - 'A'
			}
			if 'A' <= c2 && c2 <= 'Z' {
				c2 += 'a' - 'A'
			}
			if c1 != c2 {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("warp-cli %s failed: %s (stdout=%q stderr=%q)", strings.Join(e.redactedArgs(), " "), e.Exit.Class, e.Exit.Stdout, e.Exit.Stderr)
}

func (c *WarpCLI) Register(ctx context.Context) (supervisor.CommandResult, error) {
	return c.command(ctx, "registration", "new")
}

func (c *WarpCLI) ApplyLicense(ctx context.Context, license string) (supervisor.CommandResult, error) {
	if license == "" {
		return supervisor.CommandResult{}, errors.New("empty WARP license")
	}
	return c.command(ctx, "registration", "license", license)
}

// RegisteredLicense reports the license key attached to the current
// registration, or "" when the daemon shows none.
func (c *WarpCLI) RegisteredLicense(ctx context.Context) (string, error) {
	result, err := c.command(ctx, "registration", "show")
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(result.Exit.Stdout) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "License:"); ok {
			return strings.TrimSpace(value), nil
		}
	}
	return "", nil
}

func (c *WarpCLI) Connect(ctx context.Context) (supervisor.CommandResult, error) {
	return c.command(ctx, "connect")
}

func (c *WarpCLI) Disconnect(ctx context.Context) (supervisor.CommandResult, error) {
	return c.command(ctx, "disconnect")
}

func (c *WarpCLI) ReadStatus(ctx context.Context) (warp.ConnectionState, supervisor.CommandResult, error) {
	result, err := c.command(ctx, "status")
	if err != nil {
		return warp.StatusUnknown, result, err
	}
	state := warp.ParseStatus(result.Exit.Stdout)
	if state == warp.StatusUnknown {
		return state, result, errors.New("warp-cli status output is malformed or unknown")
	}
	return state, result, nil
}

func (c *WarpCLI) SetQLog(ctx context.Context, enabled bool) (supervisor.CommandResult, error) {
	value := "disable"
	if enabled {
		value = "enable"
	}
	return c.command(ctx, "debug", "qlog", value)
}

func (c *WarpCLI) SetMode(ctx context.Context, mode string) (supervisor.CommandResult, error) {
	if mode != "tunnel_only" && mode != "warp" && mode != "proxy" {
		return supervisor.CommandResult{}, fmt.Errorf("unsupported WARP mode %q", mode)
	}
	return c.command(ctx, "mode", mode)
}

// SetTunnelProtocol selects the tunnel protocol; "" returns to the daemon
// default, dropping an override persisted by an earlier run.
func (c *WarpCLI) SetTunnelProtocol(ctx context.Context, protocol string) (supervisor.CommandResult, error) {
	if protocol == "" {
		return c.command(ctx, "tunnel", "protocol", "reset")
	}
	if protocol != "MASQUE" && protocol != "WireGuard" {
		return supervisor.CommandResult{}, fmt.Errorf("unsupported WARP tunnel protocol %q", protocol)
	}
	return c.command(ctx, "tunnel", "protocol", "set", protocol)
}

// DaemonSocketPath reports the daemon IPC socket for readiness waits
// (empty = unknown; waiters keep spawning). The socket appears when the
// daemon starts listening, well before it answers status commands.
func (c *WarpCLI) DaemonSocketPath() string {
	return c.config.DaemonSocket
}
