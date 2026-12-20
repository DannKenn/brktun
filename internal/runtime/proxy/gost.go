//go:build linux

package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/dannkenn/brktun/internal/gost"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

const DefaultGostPath = "gost"

type GostConfig struct {
	Path    string
	Args    gost.Spec
	Env     []string
	Dir     string
	Grace   time.Duration
	Timeout time.Duration
	Retries int
	Poll    time.Duration
	Logger  *slog.Logger
}

// ProductionGostListenerTimeout, ProductionGostListenerRetries and
// ProductionGostListenerPoll bound the production GOST TCP readiness wait
// (see cmd/brktun assembly). The effective budget is 30s: measured
// spawn-to-bind latency of the pinned GOST 2.12.0 binary is 49–354ms on an
// unloaded host, so 30s carries ample headroom for cold starts and loaded
// windows while staying bounded — a genuinely broken listener still fails
// fast enough for the container restart loop. The GostConfig zero value
// keeps the historical tight budget for unit-test speed; production must
// use these constants.
const (
	ProductionGostListenerTimeout time.Duration = 30e9 // 30s
	ProductionGostListenerRetries               = 300
	ProductionGostListenerPoll    time.Duration = 100e6 // 100ms
)

type Gost struct {
	process *supervisor.Process
	config  GostConfig
	spec    gost.Spec
}

func NewTestGost(p *supervisor.Process) *Gost {
	return &Gost{process: p}
}

func (c GostConfig) normalized() GostConfig {
	if c.Path == "" {
		c.Path = DefaultGostPath
	}
	if c.Env == nil {
		c.Env = os.Environ()
	}
	if c.Dir == "" {
		c.Dir = "/"
	}
	if c.Grace <= 0 {
		c.Grace = supervisor.DefaultGrace
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if c.Retries <= 0 {
		c.Retries = 20
	}
	if c.Poll <= 0 {
		c.Poll = 25 * time.Millisecond
	}
	return c
}

func StartGost(ctx context.Context, config GostConfig) (*Gost, error) {
	g, err := LaunchGost(ctx, config)
	if err != nil {
		return nil, err
	}
	if err := g.WaitListener(ctx); err != nil {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.config.Grace)
		defer cancel()
		return nil, errors.Join(err, g.process.StopWithClass(stopCtx, g.config.Grace, supervisor.ExitCanceled))
	}
	return g, nil
}

var (
	// ErrNilContext is returned when a nil context is passed to a GOST helper.
	ErrNilContext = errors.New("nil context")
	// ErrEmptyListenerAddress is returned when ProxyDataPlaneProbe has an empty Address.
	ErrEmptyListenerAddress = errors.New("empty GOST listener address")
	// ErrListenerNoPort is returned when a GOST listener has port 0.
	ErrListenerNoPort = errors.New("GOST listener has no port")
	// ErrGostExitedBeforeReady is returned when GOST exits before its listener becomes ready.
	ErrGostExitedBeforeReady = errors.New("gost exited before listener became ready")
	// ErrListenerNotReady is returned when GOST's listener does not become ready within retries.
	ErrListenerNotReady = errors.New("gost listener did not become ready")
	// ErrUnsupportedListenerProtocol is returned when a GOST listener protocol is unsupported for readiness probing.
	ErrUnsupportedListenerProtocol = errors.New("unsupported GOST listener protocol")
)

// LaunchGost starts the child without waiting for its listener or data plane.
func LaunchGost(ctx context.Context, config GostConfig) (*Gost, error) {
	if ctx == nil {
		return nil, ErrNilContext
	}
	config = config.normalized()
	if len(config.Args.Values) == 0 {
		return nil, errors.New("empty GOST argv")
	}
	p, err := supervisor.Start(ctx, supervisor.CommandSpec{Path: config.Path, Args: config.Args.Values, Env: config.Env, Dir: config.Dir, Component: string(logging.ComponentGost), Logger: config.Logger}, config.Grace)
	if err != nil {
		return nil, fmt.Errorf("launch GOST: %w", err)
	}
	return &Gost{process: p, config: config, spec: config.Args}, nil
}

func (g *Gost) WaitListener(ctx context.Context) error {
	return WaitGostListener(ctx, g.process, g.spec.Listener, g.config.Timeout, g.config.Retries, g.config.Poll)
}

func WaitGostListener(ctx context.Context, p *supervisor.Process, listener gost.Listener, timeout time.Duration, retries int, poll time.Duration) error {
	dialer := net.Dialer{}
	return waitGostListenerWithDial(ctx, p, listener, timeout, retries, poll, dialer.DialContext)
}

func waitGostListenerWithDial(ctx context.Context, p *supervisor.Process, listener gost.Listener, timeout time.Duration, retries int, poll time.Duration, dial func(context.Context, string, string) (net.Conn, error)) error {
	if ctx == nil {
		return ErrNilContext
	}
	if listener.Port == 0 {
		return ErrListenerNoPort
	}
	address := listener.Address
	if listener.Host == "" || listener.Host == "0.0.0.0" {
		address = net.JoinHostPort("127.0.0.1", strconv.Itoa(listener.Port))
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for range retries {
		select {
		case <-p.Done():
			return ErrGostExitedBeforeReady
		default:
		}
		conn, err := dial(probeCtx, listener.Network, address)
		if err == nil {
			if closeErr := conn.Close(); closeErr != nil {
				return fmt.Errorf("close GOST listener probe: %w", closeErr)
			}
			select {
			case <-p.Done():
				return ErrGostExitedBeforeReady
			default:
				return nil
			}
		}
		select {
		case <-p.Done():
			return ErrGostExitedBeforeReady
		case <-probeCtx.Done():
			return fmt.Errorf("wait for GOST listener: %w", probeCtx.Err())
		case <-time.After(poll):
		}
	}
	return ErrListenerNotReady
}

func (g *Gost) Process() *supervisor.Process { return g.process }
func (g *Gost) Done() <-chan struct{}        { return g.process.Done() }
func (g *Gost) Exit() supervisor.Exit        { return g.process.Wait() }
func (g *Gost) Spec() gost.Spec              { return g.spec }
func (g *Gost) Stop(ctx context.Context) error {
	if g == nil || g.process == nil {
		return errors.New("gost is not started")
	}
	if err := g.process.Stop(ctx, g.config.Grace); err != nil {
		return fmt.Errorf("stop GOST: %w", err)
	}
	return nil
}
