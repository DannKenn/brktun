package health

import "time"

type Status uint8

const (
	Unknown Status = iota
	Healthy
	Degraded
	Unavailable
)

func (s Status) String() string {
	switch s {
	case Unknown:
		return "unknown"
	case Healthy:
		return "healthy"
	case Degraded:
		return "degraded"
	case Unavailable:
		return "unavailable"
	}
	return "unknown"
}

type WAN struct {
	Status Status
	Detail string
}
type DBus struct {
	Status Status
	Detail string
}
type WARPDaemon struct {
	Status Status
	Detail string
}
type WARPTunnel struct {
	Status Status
	Detail string
}
type WARPDataPlane struct {
	Status Status
	Trace  WarpTrace
}
type Proxy struct {
	Status Status
	Detail string
}

type Kresd struct {
	Process            Status
	Listener           Status
	LocalDNS           Status
	ExternalResolution Status
}
type DNS struct{ Kresd Kresd }

type Snapshot struct {
	At         time.Time
	WAN        WAN
	DBus       DBus
	WARPDaemon WARPDaemon
	WARPTunnel WARPTunnel
	DataPlane  WARPDataPlane
	Proxy      Proxy
	DNS        DNS
}

func (s Snapshot) Overall() Status {
	core := []Status{s.WAN.Status, s.DBus.Status, s.WARPDaemon.Status, s.WARPTunnel.Status, s.DataPlane.Status, s.Proxy.Status}
	for _, status := range core {
		if status == Unavailable {
			return Unavailable
		}
	}
	for _, status := range core {
		if status == Degraded || status == Unknown {
			return Degraded
		}
	}
	if s.DNS.Kresd.Process != Healthy || s.DNS.Kresd.Listener != Healthy || s.DNS.Kresd.LocalDNS != Healthy {
		return Degraded
	}
	if s.DNS.Kresd.ExternalResolution != Healthy {
		return Degraded
	}
	return Healthy
}

type WarpTrace struct{ Warp string }
