//go:build linux

package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/dannkenn/brktun/internal/runtime/supervisor"
	runtimewarp "github.com/dannkenn/brktun/internal/runtime/warp"
	"github.com/dannkenn/brktun/internal/warp"
)

const (
	DefaultDBusPath    = "dbus-daemon"
	DefaultDBusConfig  = "/usr/share/dbus-1/system.conf"
	DefaultDBusSocket  = "/run/dbus/system_bus_socket"
	DefaultWarpSvcPath = "warp-svc"
)

type DBusConfig struct {
	Path       string
	ConfigFile string
	SocketPath string
	PIDPath    string
	Env        []string
	Dir        string
	Grace      time.Duration
	Poll       time.Duration
	Sudo       bool
	Logger     *slog.Logger
}

type DBus struct {
	process *supervisor.Process
	config  DBusConfig
}

func (c DBusConfig) normalized() DBusConfig {
	if c.Path == "" {
		c.Path = DefaultDBusPath
	}
	if c.ConfigFile == "" {
		c.ConfigFile = DefaultDBusConfig
	}
	if c.SocketPath == "" {
		c.SocketPath = DefaultDBusSocket
	}
	if c.PIDPath == "" {
		c.PIDPath = filepath.Join(filepath.Dir(c.SocketPath), "pid")
	}
	if c.Env == nil {
		c.Env = os.Environ()
	}
	if c.Grace <= 0 {
		c.Grace = supervisor.DefaultGrace
	}
	if c.Poll <= 0 {
		c.Poll = 25 * time.Millisecond
	}
	return c
}

func (c DBusConfig) spec() supervisor.CommandSpec {
	c = c.normalized()
	path := c.Path
	args := []string{"--nofork", "--config-file=" + c.ConfigFile}
	if c.Sudo {
		args = append([]string{c.Path}, args...)
		path = supervisor.DefaultSudoPath
	}
	return supervisor.CommandSpec{Path: path, Args: args, Env: c.Env, Dir: c.Dir, Component: "dbus-daemon", Logger: c.Logger}
}

func prepareDBusState(ctx context.Context, config DBusConfig, probe func(context.Context, string) error) error {
	if ctx == nil {
		return errNilDBusCleanupContext
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare D-Bus state: %w", err)
	}
	if err := probe(ctx, config.SocketPath); err == nil {
		return errDBusAlreadyUsable
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare D-Bus state after probe: %w", err)
	}
	if err := removeDBusStatePath(ctx, config, config.SocketPath); err != nil {
		return err
	}
	return removeDBusStatePath(ctx, config, config.PIDPath)
}

func removeDBusStatePath(ctx context.Context, config DBusConfig, path string) error {
	return removeDBusStatePathWith(ctx, config, path, os.Remove, runPrivilegedDBusRemove)
}

func removeDBusStatePathWith(ctx context.Context, config DBusConfig, path string, remove func(string) error, sudoRemove func(context.Context, DBusConfig, string) error) error {
	if path == "" {
		return nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w %q: %w", errInspectStaleDBusPath, path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%w %q", errRefuseRemoveDBusDirectory, path)
	}
	if err := remove(path); err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	} else if !config.Sudo {
		return fmt.Errorf("remove stale D-Bus path %q: %w", path, err)
	}
	if err := sudoRemove(ctx, config, path); err != nil {
		return fmt.Errorf("remove stale D-Bus path %q failed: %w", path, err)
	}
	return nil
}

func runPrivilegedDBusRemove(ctx context.Context, config DBusConfig, path string) error {
	spec := supervisor.CommandSpec{Path: supervisor.DefaultSudoPath, Args: []string{"/bin/rm", "-f", path}, Env: config.Env, Dir: config.Dir, Component: "dbus-cleanup", Logger: config.Logger}
	process, err := supervisor.Start(ctx, spec, config.Grace)
	return dbusRemoveStartResult(process, err)
}

func dbusRemoveStartResult(process *supervisor.Process, startErr error) error {
	if startErr != nil {
		return fmt.Errorf("start stale D-Bus cleanup: %w", startErr)
	}
	return dbusRemoveExitError(process.Wait())
}

func dbusRemoveExitError(exit supervisor.Exit) error {
	if exit.Class != supervisor.ExitCode || exit.Code != 0 {
		return fmt.Errorf("sudo rm failed: %s", exit.Class)
	}
	return nil
}

func StartDBus(ctx context.Context, config DBusConfig) (*DBus, error) {
	config = config.normalized()
	if err := prepareDBusState(ctx, config, systemBusUsable); err != nil {
		return nil, fmt.Errorf("prepare D-Bus state: %w", err)
	}
	p, err := supervisor.Start(ctx, config.spec(), config.Grace)
	if err != nil {
		return nil, fmt.Errorf("start D-Bus: %w", err)
	}
	d := &DBus{process: p, config: config}
	if err := waitSystemBus(ctx, p, config.SocketPath, config.Poll); err != nil {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), config.Grace)
		stopErr := p.StopWithClass(stopCtx, config.Grace, supervisor.ExitCanceled)
		cancel()
		return nil, errors.Join(err, stopErr)
	}
	return d, nil
}

func (d *DBus) Process() *supervisor.Process { return d.process }
func (d *DBus) Ready(ctx context.Context) error {
	if d == nil || d.process == nil {
		return errors.New("dbus is not started")
	}
	return systemBusUsable(ctx, d.config.SocketPath)
}

func (d *DBus) Done() <-chan struct{} {
	if d == nil || d.process == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return d.process.Done()
}

func (d *DBus) Stop(ctx context.Context) error {
	if d == nil || d.process == nil {
		return errors.New("dbus is not started")
	}
	if err := d.process.Stop(ctx, d.config.Grace); err != nil {
		return fmt.Errorf("stop D-Bus: %w", err)
	}
	return nil
}

func waitSystemBus(ctx context.Context, p *supervisor.Process, socket string, poll time.Duration) error {
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		if err := systemBusUsable(ctx, socket); err == nil {
			return nil
		}
		select {
		case <-p.Done():
			return errors.New("dbus exited before system bus became usable")
		case <-ctx.Done():
			return fmt.Errorf("wait for system bus: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func systemBusUsable(ctx context.Context, socket string) error {
	if ctx == nil {
		return errors.New("nil context")
	}
	info, err := os.Stat(socket)
	if err != nil {
		return fmt.Errorf("inspect system bus socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("system bus path is not a socket")
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return fmt.Errorf("connect to system bus: %w", err)
	}
	return errors.Join(conn.Close())
}

type WarpServiceConfig struct {
	Path                string
	Env                 []string
	Dir                 string
	Grace               time.Duration
	Sudo                bool
	Logger              *slog.Logger
	WarpStatsLogDisable bool
}

type WarpService struct {
	process *supervisor.Process
	config  WarpServiceConfig
}

func (c WarpServiceConfig) normalized() WarpServiceConfig {
	if c.Path == "" {
		c.Path = DefaultWarpSvcPath
	}
	if c.Env == nil {
		c.Env = os.Environ()
	}
	if c.Grace <= 0 {
		c.Grace = supervisor.DefaultGrace
	}
	return c
}

func (c WarpServiceConfig) spec() supervisor.CommandSpec {
	c = c.normalized()
	path := c.Path
	args := []string{"--accept-tos"}
	if c.Sudo {
		args = append([]string{c.Path}, args...)
		path = supervisor.DefaultSudoPath
	}
	return supervisor.CommandSpec{Path: path, Args: args, Env: c.Env, Dir: c.Dir, Component: "warp-svc", Logger: c.Logger, WarpStatsLogDisable: c.WarpStatsLogDisable}
}

func StartWarpService(ctx context.Context, config WarpServiceConfig) (*WarpService, error) {
	config = config.normalized()
	p, err := supervisor.Start(ctx, config.spec(), config.Grace)
	if err != nil {
		return nil, fmt.Errorf("start WARP service: %w", err)
	}
	return &WarpService{process: p, config: config}, nil
}

func (s *WarpService) Process() *supervisor.Process { return s.process }
func (s *WarpService) Done() <-chan struct{}        { return s.process.Done() }
func (s *WarpService) Exit() supervisor.Exit        { return s.process.Wait() }

// ControlReady observes control-plane usability through warp-cli status. It
// intentionally does not reconnect or mutate daemon state.
func (s *WarpService) ControlReady(ctx context.Context, status runtimewarp.StatusReader) (warp.ConnectionState, error) {
	if s == nil || s.process == nil {
		return warp.StatusUnknown, errors.New("warp service is not started")
	}
	select {
	case <-s.process.Done():
		return warp.StatusUnknown, errors.New("warp service exited before status observation")
	default:
	}
	if status == nil {
		return warp.StatusUnknown, errNilStatusReader
	}
	state, _, err := status.ReadStatus(ctx)
	if err != nil {
		return state, fmt.Errorf("read WARP control status: %w", err)
	}
	return state, nil
}

func (s *WarpService) Stop(ctx context.Context) error {
	if s == nil || s.process == nil {
		return errors.New("warp service is not started")
	}
	if err := s.process.Stop(ctx, s.config.Grace); err != nil {
		return fmt.Errorf("stop WARP service: %w", err)
	}
	return nil
}

// DefaultWARPRunSocket is the live daemon IPC path. NOTE: this is NOT
// under the state dir — warp-svc serves IPC from the runtime dir
// (/run/cloudflare-warp, live-proven via ss); ServiceSocket(stateDir)
// below is a different (non-listening) location. Do not confuse them.
const DefaultWARPRunSocket = "/run/cloudflare-warp/warp_service"

// ServiceSocket returns the conventional daemon IPC path, useful for control
// readiness diagnostics without treating its existence as daemon health.
func ServiceSocket(stateDir string) string {
	return filepath.Join(stateDir, "warp_service")
}
