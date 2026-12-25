//go:build linux

package netpath

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	appconfig "github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
	"github.com/dannkenn/brktun/internal/runtime/wireguard"
)

const (
	DefaultIPPath           = "/usr/sbin/ip"
	defaultRouteTimeout     = 10 * time.Second
	defaultProcNetRoutePath = "/proc/net/route"
	underlayResolveAttempts = 3
	underlayResolveRetryGap = 200 * time.Millisecond
)

// RouteApplier installs the configured default and extra routes, restoring
// any that are missing. The controller calls it at startup and on every
// recovery round.
type RouteApplier interface {
	ApplyRoutes(ctx context.Context) error
}

// RouteApplierFunc adapts a function to RouteApplier.
type RouteApplierFunc func(context.Context) error

func (f RouteApplierFunc) ApplyRoutes(ctx context.Context) error { return f(ctx) }

// RouteConfig configures static route installation via `ip route replace`.
type RouteConfig struct {
	IPPath         string
	SudoPath       string
	DefaultGateway string
	ExtraRoutes    []appconfig.ExtraRoute
	// ProcNetDir holds the kernel route tables; empty selects /proc/net.
	ProcNetDir string
	Env        []string
	Sudo       bool
	Timeout    time.Duration
	Logger     *slog.Logger
	Runner     supervisor.CommandRunner
}

func (c RouteConfig) normalized() RouteConfig {
	if c.IPPath == "" {
		c.IPPath = DefaultIPPath
	}
	if c.ProcNetDir == "" {
		c.ProcNetDir = defaultProcNetDir
	}
	if c.SudoPath == "" {
		c.SudoPath = supervisor.DefaultSudoPath
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultRouteTimeout
	}
	if c.Env == nil {
		c.Env = os.Environ()
	}
	if c.Runner == nil {
		c.Runner = supervisor.ProcessRunner{}
	}
	return c
}

// ApplyRoutes validates and installs WDNS_DEFAULT_GATEWAY and WDNS_EXTRA_ROUTES
// using `ip route replace` with a fixed argv and no shell. Routes already in
// the main table are left alone.
func ApplyRoutes(ctx context.Context, cfg RouteConfig) error {
	if ctx == nil {
		return errNilRouteContext
	}
	cfg = cfg.normalized()
	gw, err := appconfig.ParseDefaultGateway(cfg.DefaultGateway)
	if err != nil {
		return fmt.Errorf("parse default gateway: %w", err)
	}
	var specs [][]string
	if gw != "" {
		specs = append(specs, []string{"route", "replace", "default", "via", gw})
	}
	for _, route := range cfg.ExtraRoutes {
		validated, err := appconfig.ValidateExtraRoute(route)
		if err != nil {
			return fmt.Errorf("invalid extra route %q: %w", route.String(), err)
		}
		specs = append(specs, []string{"route", "replace", validated.Destination, "via", validated.Gateway})
	}
	for _, routeArgs := range specs {
		if routeInstalled(cfg.ProcNetDir, routeArgs[2], routeArgs[4]) {
			continue
		}
		cmdPath := cfg.IPPath
		cmdArgs := routeArgs
		if cfg.Sudo {
			cmdPath = cfg.SudoPath
			cmdArgs = append([]string{cfg.IPPath}, routeArgs...)
		}
		spec := supervisor.CommandSpec{
			Path:      cmdPath,
			Args:      cmdArgs,
			Env:       cfg.Env,
			Dir:       "/",
			Component: "route",
			Logger:    cfg.Logger,
		}
		result, err := cfg.Runner.RunCommand(ctx, spec, cfg.Timeout)
		if err != nil {
			return fmt.Errorf("%w %q: %w", errApplyRoute, strings.Join(routeArgs, " "), err)
		}
		if result.Exit.Class != supervisor.ExitCode || result.Exit.Code != 0 {
			return fmt.Errorf("%w %q: %w", errApplyRoute, strings.Join(routeArgs, " "), formatRouteExitError(result.Exit))
		}
	}
	return nil
}

func formatRouteExitError(exit supervisor.Exit) error {
	detail := strings.TrimSpace(exit.Stderr)
	if detail == "" {
		detail = strings.TrimSpace(exit.Stdout)
	}
	var msg strings.Builder
	fmt.Fprintf(&msg, "exit class %s code %d", exit.Class, exit.Code)
	if exit.Signal != 0 {
		fmt.Fprintf(&msg, " signal %s", exit.Signal)
	}
	if detail != "" {
		fmt.Fprintf(&msg, ": %s", detail)
	}
	if exit.Err != nil {
		return fmt.Errorf("%s: %w", msg.String(), exit.Err)
	}
	return errors.New(msg.String())
}

func IsVirtualOrTunnelIface(iface string) bool {
	switch iface {
	case "", "lo", "dummy0", "CloudflareWARP":
		return true
	}
	if strings.HasPrefix(iface, "wg") && len(iface) > 2 {
		allDigits := true
		for i := 2; i < len(iface); i++ {
			if iface[i] < '0' || iface[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	return false
}

// ParsePhysicalUnderlayDevice selects the lowest-metric UP IPv4 default-route
// device from /proc/net/route content, excluding loopback, dummy, and tunnel
// interfaces (lo, dummy0, wg0, CloudflareWARP). Reading /proc directly avoids
// spawning `ip route`, which could race the adopted-child reaper.
func ParsePhysicalUnderlayDevice(routeTable []byte) (string, error) {
	best := ""
	bestMetric := ^uint64(0)
	found := false
	for line := range strings.Lines(string(routeTable)) {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		iface := fields[0]
		if len(iface) > 15 || IsVirtualOrTunnelIface(iface) {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&1 == 0 {
			continue
		}
		metric, err := strconv.ParseUint(fields[6], 16, 32)
		if err != nil {
			continue
		}
		if !found || metric < bestMetric {
			best, bestMetric, found = iface, metric, true
		}
	}
	if !found {
		return "", errors.New("no physical IPv4 default route device in route table")
	}
	return best, nil
}

// ResolvePhysicalUnderlayDevice resolves the current physical IPv4 underlay
// interface from /proc/net/route with bounded retries for transient route updates.
func ResolvePhysicalUnderlayDevice(ctx context.Context) (string, error) {
	return resolvePhysicalUnderlayDeviceFromPath(ctx, defaultProcNetRoutePath)
}

func resolvePhysicalUnderlayDeviceFromPath(ctx context.Context, path string) (string, error) {
	if ctx == nil {
		return "", errNilContext
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("resolve physical underlay: %w", err)
	}
	var lastErr error
	for attempt := range underlayResolveAttempts {
		var data []byte
		data, lastErr = os.ReadFile(filepath.Clean(path))
		if lastErr == nil {
			var device string
			device, lastErr = ParsePhysicalUnderlayDevice(data)
			if lastErr == nil {
				return device, nil
			}
		}
		if attempt+1 == underlayResolveAttempts {
			break
		}
		if err := wireguard.WaitWGUnderlay(ctx, underlayResolveRetryGap); err != nil {
			return "", fmt.Errorf("wait to retry underlay discovery: %w", err)
		}
	}
	return "", fmt.Errorf("read default route: %w", lastErr)
}
