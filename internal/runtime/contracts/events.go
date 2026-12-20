//go:build linux

package contracts

import (
	"time"

	"github.com/dannkenn/brktun/internal/recovery"
)

const unknownText = "unknown"

type EventType uint8

const (
	EventDBusStarted EventType = iota
	EventWarpServiceStarted
	EventRegistrationObserved
	EventRegistrationCorrupt
	EventWANUnavailable
	EventRegistered
	EventLicenseApplied
	EventConnected
	EventControlReady
	EventDataPlaneReady
	EventReady
	EventGostStarted
	EventGostListenerReady
	EventGostProxyReady
	EventGostExited
	EventKresdStarted
	EventKresdListenerReady
	EventKresdLocalDNSReady
	EventKresdExternalDNSReady
	EventKresdExited
	EventKresdRecoveryExhausted
	EventRecoveryObserved
	EventRecoveryEscalated
	EventEgressPolicyApplied
	EventStubReady
	EventShutdown
	EventResolverPhaseViolation
	EventRecovered
	EventKresdTreeRestarted
	EventResolverWarpOverwrite
	EventRecoveryPoll
	EventDNSSECCanaryFailed
	EventWireGuard
	EventLocalEgressPolicyApplied
	EventDnsproxyStarted
	EventDnsproxyListenerReady
	EventDnsproxyLocalDNSReady
	EventDnsproxyExternalDNSReady
	EventDnsproxyExited
	EventDnsproxyRecoveryExhausted
)

var eventNames = [...]string{
	"dbus.start",
	"warp.start",
	"registration.observed",
	"registration.corrupt",
	"wan.unavailable",
	"warp.registered",
	"warp.license_applied",
	"warp.connected",
	"warp.control_ready",
	"warp.data_plane_ready",
	"controller.ready",
	"gost.start",
	"gost.listener_ready",
	"gost.proxy_ready",
	"gost.exit",
	"kresd.start",
	"kresd.listener_ready",
	"kresd.local_ready",
	"kresd.external_ready",
	"kresd.exit",
	"kresd.recovery_exhausted",
	"recovery.observed",
	"recovery.escalated",
	"egress_policy.applied",
	"stub.ready",
	"shutdown.complete",
	"resolver.phase_violation",
	"recovered",
	"kresd.tree_restarted",
	"resolver.warp_overwrite",
	"recovery.poll",
	"dnssec.canary_failed",
	"wireguard.transport",
	"egress.local_policy.applied",
	"dnsproxy.start",
	"dnsproxy.listener_ready",
	"dnsproxy.local_ready",
	"dnsproxy.external_ready",
	"dnsproxy.exit",
	"dnsproxy.recovery_exhausted",
}

func (t EventType) String() string {
	if t < EventType(len(eventNames)) {
		return eventNames[t]
	}
	return unknownText
}

type Event struct {
	Type   EventType
	Detail string
	Action recovery.Action
	Err    error
	// Heartbeat marks a repeat observation of a standing condition that
	// was already reported (the episode's first event is the alert).
	// EventLevel demotes only the wan.unavailable heartbeat to DEBUG;
	// on every other type the flag is inert, so a mis-set heartbeat can
	// never hide a critical alarm.
	Heartbeat bool
	// Code is the stable error_code (E_*). Empty means derive from Type via
	// CodeOrDefault when Err is present; success events leave it empty.
	Code string
	// At is the observation time (event_time). Zero means unrecorded, in
	// which case logEvents omits event_time/lag_ms. Emitters set it so
	// readers can tell log order from event order (batch emission skews
	// both).
	At time.Time
}
