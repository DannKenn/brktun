package recovery

import "time"

type State uint8

const (
	Starting State = iota
	Registering
	Connecting
	Ready
	Degraded
	Recovering
	Stopping
	Stopped
	Failed
)

func (s State) String() string {
	switch s {
	case Starting:
		return "starting"
	case Registering:
		return "registering"
	case Connecting:
		return "connecting"
	case Ready:
		return "ready"
	case Degraded:
		return "degraded"
	case Recovering:
		return "recovering"
	case Stopping:
		return "stopping"
	case Stopped:
		return "stopped"
	case Failed:
		return "failed"
	default:
		return "unknown"
	}
}

type Fault uint8

const (
	NoFault Fault = iota
	WANUnavailable
	DBusUnavailable
	WarpDaemonUnavailable
	WarpTunnelUnavailable
	DataPlaneUnavailable
	ProxyUnavailable
	KresdUnavailable
)

func (f Fault) String() string {
	switch f {
	case NoFault:
		return "none"
	case WANUnavailable:
		return "wan-unavailable"
	case DBusUnavailable:
		return "dbus-unavailable"
	case WarpDaemonUnavailable:
		return "warp-daemon-unavailable"
	case WarpTunnelUnavailable:
		return "warp-tunnel-unavailable"
	case DataPlaneUnavailable:
		return "data-plane-unavailable"
	case ProxyUnavailable:
		return "proxy-unavailable"
	case KresdUnavailable:
		return "kresd-unavailable"
	}
	return "unknown"
}

type Event struct {
	Fault             Fault
	StopRequested     bool
	RegistrationReady bool
	ConnectionReady   bool
}

func Next(current State, event Event) State {
	if event.StopRequested {
		if current == Stopped {
			return Stopped
		}
		return Stopping
	}
	if event.Fault != NoFault {
		if event.Fault == WANUnavailable || event.Fault == KresdUnavailable {
			return Degraded
		}
		if current == Starting || current == Registering || current == Connecting {
			return Failed
		}
		return Recovering
	}
	switch current {
	case Starting:
		if event.RegistrationReady {
			return Registering
		}
		return Starting
	case Registering:
		if event.ConnectionReady {
			return Connecting
		}
		return Registering
	case Connecting:
		if event.ConnectionReady {
			return Ready
		}
		return Connecting
	case Ready:
		return Ready
	case Recovering, Degraded:
		if event.ConnectionReady {
			return Ready
		}
		return Degraded
	case Stopping:
		return Stopped
	case Stopped:
		return Stopped
	case Failed:
		return Failed
	}
	return Failed
}

type Action uint8

const (
	ReportDegraded Action = iota
	RestartDBus
	RestartWarpDaemon
	ReconnectWarp
	RestartProxy
)

func (a Action) String() string {
	switch a {
	case ReportDegraded:
		return "report-degraded"
	case RestartDBus:
		return "restart-dbus"
	case RestartWarpDaemon:
		return "restart-warp-daemon"
	case ReconnectWarp:
		return "reconnect-warp"
	case RestartProxy:
		return "restart-proxy"
	default:
		return "unknown"
	}
}

// Plan returns a finite dependency-ordered plan. It intentionally has no
// container-restart action: an unavailable WAN is an external condition.
func Plan(fault Fault) []Action {
	switch fault {
	case NoFault:
		return nil
	case WANUnavailable:
		return []Action{ReportDegraded}
	case KresdUnavailable:
		return []Action{ReportDegraded}
	case DBusUnavailable:
		return []Action{RestartDBus, ReconnectWarp}
	case WarpDaemonUnavailable:
		return []Action{RestartWarpDaemon, ReconnectWarp}
	case WarpTunnelUnavailable, DataPlaneUnavailable:
		return []Action{ReconnectWarp}
	case ProxyUnavailable:
		return []Action{RestartProxy}
	}
	return []Action{ReportDegraded}
}

type BackoffPolicy struct {
	Initial  time.Duration
	Maximum  time.Duration
	Attempts int
}

const DefaultMaximumBackoff = 30 * time.Second

func (p BackoffPolicy) Delay(attempt int) time.Duration {
	if attempt < 0 || p.Attempts <= 0 || attempt >= p.Attempts || p.Initial <= 0 {
		return 0
	}
	maximum := p.Maximum
	if maximum <= 0 {
		maximum = DefaultMaximumBackoff
	}
	delay := p.Initial
	if delay > maximum {
		return maximum
	}
	for i := 0; i < attempt && delay < maximum; i++ {
		if delay > maximum/2 {
			delay = maximum
			break
		}
		delay *= 2
	}
	return delay
}
