//go:build linux

package contracts

import (
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/dannkenn/brktun/internal/logging"
)

// Stable error codes. Only codes relevant to actual controller behavior are
// defined here: every code maps to a real EventType or to a real best-effort
// cleanup path. Success logs carry no error_code; failure logs always do.
const (
	CodeDBusStart               = "E_DBUS_START"
	CodeWarpSvcStart            = "E_WARP_SVC_START"
	CodeRegObserve              = "E_REG_OBSERVE"
	CodeRegCorrupt              = "E_REG_CORRUPT"
	CodeWANUnavailable          = "E_WAN_UNAVAILABLE"
	CodeWarpRegister            = "E_WARP_REGISTER"
	CodeLicenseApply            = "E_LICENSE_APPLY"
	CodeWarpConnect             = "E_WARP_CONNECT"
	CodeWarpControl             = "E_WARP_CONTROL"
	CodeDataPlane               = "E_DATA_PLANE"
	CodeControllerReady         = "E_CONTROLLER_READY"
	CodeGostStart               = "E_GOST_START"
	CodeGostListener            = "E_GOST_LISTENER"
	CodeGostProxy               = "E_GOST_PROXY"
	CodeGostExit                = "E_GOST_EXIT"
	CodeKresdStart              = "E_KRESD_START"
	CodeKresdListener           = "E_KRESD_LISTENER"
	CodeKresdLocal              = "E_KRESD_LOCAL"
	CodeKresdExternal           = "E_KRESD_EXTERNAL"
	CodeKresdExit               = "E_KRESD_EXIT"
	CodeKresdRecoveryExhaust    = "E_KRESD_RECOVERY_EXHAUSTED"
	CodeDnsproxyStart           = "E_DNSPROXY_START"
	CodeDnsproxyListener        = "E_DNSPROXY_LISTENER"
	CodeDnsproxyLocal           = "E_DNSPROXY_LOCAL"
	CodeDnsproxyExternal        = "E_DNSPROXY_EXTERNAL"
	CodeDnsproxyExit            = "E_DNSPROXY_EXIT"
	CodeDnsproxyRecoveryExhaust = "E_DNSPROXY_RECOVERY_EXHAUSTED"
	CodeRecoveryObserved        = "E_RECOVERY_OBSERVED"
	CodeRecoveryEscalated       = "E_RECOVERY_ESCALATED"
	CodeEgressApply             = "E_EGRESS_APPLY"
	CodeStubReady               = "E_STUB_READY"
	CodeControllerShutdown      = "E_CONTROLLER_SHUTDOWN"
	CodeResolverPhase           = "E_RESOLVER_PHASE"
	CodeRecovered               = "E_RECOVERED"
	CodeKresdTreeRestarted      = "E_RESOLVER_TREE_RESTARTED"
	CodeTreeRestartUnobserved   = "E_RESOLVER_TREE_RESTARTED_UNOBSERVED"
	CodeResolverWarpOverwrite   = "E_RESOLVER_WARP_OVERWRITE"
	CodeRecoveryPoll            = "E_RECOVERY_POLL"
	CodeDNSSECCanary            = "E_DNSSEC_CANARY"
	CodeWireGuard               = "E_WIREGUARD"
	CodeLocalEgressApply        = "E_LOCAL_EGRESS_APPLY"
	CodeLocalDNSProbe           = "E_LOCAL_DNS_PROBE"
	CodeUnknownEvent            = "E_UNKNOWN_EVENT"

	// Non-event cleanup/config codes. Each maps to a real path that must
	// never fail silently; all are logged once with component + error_code.
	CodeConfigInvalid   = "E_CONFIG_INVALID"
	CodeConfigDotenv    = "E_CONFIG_DOTENV_READ"
	CodeAssemble        = "E_CONTROLLER_ASSEMBLE"
	CodeControllerStart = "E_CONTROLLER_START"
	CodeRecoveryTick    = "E_CONTROLLER_RECOVERY"
	CodeEgressResetSkip = "E_EGRESS_RESET_SKIP"
	CodeStubClose       = "E_STUB_CLOSE"
	CodeStubDeadline    = "E_STUB_DEADLINE"
	CodeStubCleanup     = "E_STUB_CLEANUP"
	CodeChildPipe       = "E_CHILD_PIPE"
	CodeProcessOrphan   = "E_PROCESS_ORPHAN"
	CodeProcessStop     = "E_PROCESS_STOP"

	componentWireGuard = string(logging.ComponentWireGuard)
	wgInterfaceName    = "wg0"
	stateHealthy       = "healthy"
	stateDegraded      = "degraded"
)

// Component returns the stable component for an event type. Single source of
// truth so component identity stays accurate across events and failures.
func (t EventType) Component() string {
	switch t {
	case EventDBusStarted:
		return string(logging.ComponentDBus)
	case EventWarpServiceStarted, EventControlReady, EventDataPlaneReady, EventConnected,
		EventRegistrationObserved, EventRegistrationCorrupt, EventRegistered, EventLicenseApplied:
		return string(logging.ComponentWarp)
	case EventGostStarted, EventGostListenerReady, EventGostProxyReady, EventGostExited:
		return string(logging.ComponentGost)
	case EventStubReady:
		return string(logging.ComponentStub)
	case EventKresdStarted, EventKresdListenerReady, EventKresdLocalDNSReady,
		EventKresdExternalDNSReady, EventKresdExited, EventKresdRecoveryExhausted,
		EventKresdTreeRestarted, EventDNSSECCanaryFailed:
		return string(logging.ComponentKresd)
	case EventDnsproxyStarted, EventDnsproxyListenerReady, EventDnsproxyLocalDNSReady,
		EventDnsproxyExternalDNSReady, EventDnsproxyExited, EventDnsproxyRecoveryExhausted:
		return string(logging.ComponentDnsproxy)
	case EventWireGuard:
		return componentWireGuard
	case EventEgressPolicyApplied, EventLocalEgressPolicyApplied:
		return string(logging.ComponentEgress)
	case EventReady, EventWANUnavailable, EventRecoveryObserved, EventRecoveryEscalated,
		EventShutdown, EventResolverPhaseViolation, EventRecovered,
		EventResolverWarpOverwrite, EventRecoveryPoll:
		return string(logging.ComponentController)
	}
	return string(logging.ComponentController)
}

// errorCodeByType maps every event type to its stable failure code.
// Table-driven (not a switch) so cyclomatic-complexity gates stay quiet;
// completeness is enforced by the eventmeta-exhaustive analyzer.
var errorCodeByType = map[EventType]string{
	EventDBusStarted:               CodeDBusStart,
	EventWarpServiceStarted:        CodeWarpSvcStart,
	EventRegistrationObserved:      CodeRegObserve,
	EventRegistrationCorrupt:       CodeRegCorrupt,
	EventWANUnavailable:            CodeWANUnavailable,
	EventRegistered:                CodeWarpRegister,
	EventLicenseApplied:            CodeLicenseApply,
	EventConnected:                 CodeWarpConnect,
	EventControlReady:              CodeWarpControl,
	EventDataPlaneReady:            CodeDataPlane,
	EventReady:                     CodeControllerReady,
	EventGostStarted:               CodeGostStart,
	EventGostListenerReady:         CodeGostListener,
	EventGostProxyReady:            CodeGostProxy,
	EventGostExited:                CodeGostExit,
	EventKresdStarted:              CodeKresdStart,
	EventKresdListenerReady:        CodeKresdListener,
	EventKresdLocalDNSReady:        CodeKresdLocal,
	EventKresdExternalDNSReady:     CodeKresdExternal,
	EventKresdExited:               CodeKresdExit,
	EventKresdRecoveryExhausted:    CodeKresdRecoveryExhaust,
	EventDnsproxyStarted:           CodeDnsproxyStart,
	EventDnsproxyListenerReady:     CodeDnsproxyListener,
	EventDnsproxyLocalDNSReady:     CodeDnsproxyLocal,
	EventDnsproxyExternalDNSReady:  CodeDnsproxyExternal,
	EventDnsproxyExited:            CodeDnsproxyExit,
	EventDnsproxyRecoveryExhausted: CodeDnsproxyRecoveryExhaust,
	EventRecoveryObserved:          CodeRecoveryObserved,
	EventRecoveryEscalated:         CodeRecoveryEscalated,
	EventEgressPolicyApplied:       CodeEgressApply,
	EventStubReady:                 CodeStubReady,
	EventShutdown:                  CodeControllerShutdown,
	EventResolverPhaseViolation:    CodeResolverPhase,
	EventRecovered:                 CodeRecovered,
	EventKresdTreeRestarted:        CodeTreeRestartUnobserved,
	EventResolverWarpOverwrite:     CodeResolverWarpOverwrite,
	EventRecoveryPoll:              CodeRecoveryPoll,
	EventDNSSECCanaryFailed:        CodeDNSSECCanary,
	EventWireGuard:                 CodeWireGuard,
	EventLocalEgressPolicyApplied:  CodeLocalEgressApply,
}

// ErrorCode returns the stable failure code for an event type.
// Unmapped types explicitly yield CodeUnknownEvent.
func (t EventType) ErrorCode() string {
	if code, ok := errorCodeByType[t]; ok {
		return code
	}
	return CodeUnknownEvent
}

// Security reports whether a failure of this type is a security-relevant
// violation (identity integrity, credential application, fail-closed
// enforcement).
func (t EventType) Security() bool {
	switch t {
	case EventRegistrationCorrupt, EventLicenseApplied, EventEgressPolicyApplied,
		EventResolverPhaseViolation, EventLocalEgressPolicyApplied:
		return true
	case EventDBusStarted, EventWarpServiceStarted, EventRegistrationObserved,
		EventWANUnavailable, EventRegistered, EventConnected, EventControlReady,
		EventDataPlaneReady, EventReady, EventGostStarted, EventGostListenerReady,
		EventGostProxyReady, EventGostExited, EventKresdStarted, EventKresdListenerReady,
		EventKresdLocalDNSReady, EventKresdExternalDNSReady, EventKresdExited,
		EventKresdRecoveryExhausted, EventRecoveryObserved, EventRecoveryEscalated,
		EventStubReady, EventShutdown, EventRecovered, EventKresdTreeRestarted,
		EventResolverWarpOverwrite, EventRecoveryPoll, EventDNSSECCanaryFailed, EventWireGuard,
		EventDnsproxyStarted, EventDnsproxyListenerReady, EventDnsproxyLocalDNSReady,
		EventDnsproxyExternalDNSReady, EventDnsproxyExited, EventDnsproxyRecoveryExhausted:
		return false
	}
	return false
}

// FailureLevel maps a failed event to ERROR (fail-closed enforcement or
// security violation, needs immediate alert) or WARN (degraded/transient).
func (t EventType) FailureLevel() slog.Level {
	if t.Security() {
		return slog.LevelError
	}
	switch t {
	case EventEgressPolicyApplied, EventLocalEgressPolicyApplied, EventGostExited, EventKresdExited,
		EventKresdRecoveryExhausted, EventRecoveryEscalated,
		EventResolverPhaseViolation, EventKresdTreeRestarted,
		EventRegistrationCorrupt, EventLicenseApplied,
		EventDnsproxyExited, EventDnsproxyRecoveryExhausted:
		return slog.LevelError
	case EventDBusStarted, EventWarpServiceStarted, EventRegistrationObserved,
		EventWANUnavailable, EventRegistered,
		EventConnected, EventControlReady,
		EventDataPlaneReady, EventReady, EventGostStarted, EventGostListenerReady,
		EventGostProxyReady, EventKresdStarted, EventKresdListenerReady,
		EventKresdLocalDNSReady, EventKresdExternalDNSReady, EventRecoveryObserved,
		EventStubReady, EventShutdown, EventRecovered, EventResolverWarpOverwrite,
		EventRecoveryPoll, EventDNSSECCanaryFailed, EventWireGuard,
		EventDnsproxyStarted, EventDnsproxyListenerReady,
		EventDnsproxyLocalDNSReady, EventDnsproxyExternalDNSReady:
		return slog.LevelWarn
	}
	return slog.LevelWarn
}

var eventLevels = map[EventType]slog.Level{
	EventReady:                     slog.LevelInfo,
	EventConnected:                 slog.LevelInfo,
	EventGostProxyReady:            slog.LevelInfo,
	EventKresdExternalDNSReady:     slog.LevelInfo,
	EventDnsproxyExternalDNSReady:  slog.LevelInfo,
	EventStubReady:                 slog.LevelInfo,
	EventRecovered:                 slog.LevelInfo,
	EventDBusStarted:               slog.LevelInfo,
	EventWarpServiceStarted:        slog.LevelInfo,
	EventRegistered:                slog.LevelInfo,
	EventLicenseApplied:            slog.LevelInfo,
	EventKresdStarted:              slog.LevelInfo,
	EventDnsproxyStarted:           slog.LevelInfo,
	EventEgressPolicyApplied:       slog.LevelInfo,
	EventLocalEgressPolicyApplied:  slog.LevelInfo,
	EventWANUnavailable:            slog.LevelWarn,
	EventKresdExited:               slog.LevelWarn,
	EventDnsproxyExited:            slog.LevelWarn,
	EventResolverWarpOverwrite:     slog.LevelWarn,
	EventDNSSECCanaryFailed:        slog.LevelWarn,
	EventRecoveryEscalated:         slog.LevelWarn,
	EventKresdRecoveryExhausted:    slog.LevelError,
	EventDnsproxyRecoveryExhausted: slog.LevelError,
	EventResolverPhaseViolation:    slog.LevelError,
	EventRegistrationCorrupt:       slog.LevelError,
	EventKresdTreeRestarted:        slog.LevelError,
	EventGostStarted:               slog.LevelDebug,
	EventGostListenerReady:         slog.LevelDebug,
	EventGostExited:                slog.LevelWarn,
	EventKresdListenerReady:        slog.LevelDebug,
	EventKresdLocalDNSReady:        slog.LevelDebug,
	EventDnsproxyListenerReady:     slog.LevelDebug,
	EventDnsproxyLocalDNSReady:     slog.LevelDebug,
	EventShutdown:                  slog.LevelDebug,
	EventRegistrationObserved:      slog.LevelDebug,
	EventControlReady:              slog.LevelDebug,
	EventDataPlaneReady:            slog.LevelDebug,
	EventRecoveryPoll:              slog.LevelDebug,
	EventRecoveryObserved:          slog.LevelDebug,
	EventWireGuard:                 slog.LevelInfo,
}

// EventLevel resolves the log level for an event.
func EventLevel(e Event) slog.Level {
	if e.Heartbeat && e.Type == EventWANUnavailable {
		return slog.LevelDebug
	}
	if e.Type == EventRecoveryObserved && e.Err == nil && e.Detail == "wireguard repaired" {
		return slog.LevelInfo
	}
	lvl, ok := eventLevels[e.Type]
	if !ok {
		lvl = slog.LevelWarn
	}
	if e.Err != nil {
		lvl = max(lvl, e.Type.FailureLevel())
	}
	return lvl
}

// CodeOrDefault returns the explicit Code when set, otherwise the stable
// default for failures. Success events carry no error_code.
func (e Event) CodeOrDefault() string {
	if e.Code != "" {
		return e.Code
	}
	if e.Err == nil {
		return ""
	}
	return e.Type.ErrorCode()
}

// IsSecurityViolation reports a tagged security failure: a security-type
// event carrying an error.
func (e Event) IsSecurityViolation() bool {
	return e.Err != nil && e.Type.Security()
}

// EventToLogRecord converts a runtime Event into a Logging Schema Contract v1 record.
func EventToLogRecord(e Event) logging.Record {
	rec := eventBaseRecord(e)
	if !e.At.IsZero() {
		lag := max(time.Since(e.At), 0)
		rec.Attrs = append(rec.Attrs, slog.Group("event_timing",
			slog.String("observed_at", e.At.UTC().Format(time.RFC3339Nano)),
			slog.Int64("lag_ms", lag.Milliseconds()),
		))
	}
	if rec.ErrorCode == "" {
		rec.ErrorCode = e.CodeOrDefault()
	}
	if e.IsSecurityViolation() {
		rec.Security = true
		if rec.ErrorType == "" {
			rec.ErrorType = logging.ErrTypeSecurityViolation
		}
	}
	return rec
}

const detailRecovered = "recovered"

type eventRecordBuilder func(logging.Component, Event) logging.Record

func simpleOutcomeRecord(okAction, failAction logging.EventAction, okMsg, failMsg string) eventRecordBuilder {
	return func(comp logging.Component, e Event) logging.Record {
		if e.Err != nil {
			return logging.Record{Component: comp, Action: failAction, Outcome: logging.OutcomeFailure, Message: failMsg, Err: e.Err}
		}
		return logging.Record{Component: comp, Action: okAction, Outcome: logging.OutcomeSuccess, Message: okMsg}
	}
}

func detailGroupOutcomeRecord(group, key string, okAction, failAction logging.EventAction, okMsg, failMsg string) eventRecordBuilder {
	return func(comp logging.Component, e Event) logging.Record {
		var attrs []slog.Attr
		if e.Detail != "" {
			attrs = append(attrs, slog.Group(group, slog.String(key, e.Detail)))
		}
		if e.Err != nil {
			return logging.Record{Component: comp, Action: failAction, Outcome: logging.OutcomeFailure, Message: failMsg, Err: e.Err, Attrs: attrs}
		}
		return logging.Record{Component: comp, Action: okAction, Outcome: logging.OutcomeSuccess, Message: okMsg, Attrs: attrs}
	}
}

func daemonStartRecord(failAction, okAction logging.EventAction, failMsg, startMsg, recoveredMsg string) eventRecordBuilder {
	return func(comp logging.Component, e Event) logging.Record {
		if e.Err != nil {
			return logging.Record{Component: comp, Action: failAction, Outcome: logging.OutcomeFailure, Message: failMsg, Err: e.Err}
		}
		msg := startMsg
		if e.Detail == detailRecovered {
			msg = recoveredMsg
		}
		return logging.Record{Component: comp, Action: okAction, Outcome: logging.OutcomeSuccess, Message: msg}
	}
}

func detailGroupFailureRecord(group, key string, action logging.EventAction, msg string, processExit bool) eventRecordBuilder {
	return func(comp logging.Component, e Event) logging.Record {
		var attrs []slog.Attr
		if e.Detail != "" {
			attrs = append(attrs, slog.Group(group, slog.String(key, e.Detail)))
		}
		rec := logging.Record{Component: comp, Action: action, Outcome: logging.OutcomeFailure, Message: msg, Err: e.Err, Attrs: attrs}
		if processExit {
			rec.ErrorType = classifyProcessError(e.Err)
		}
		return rec
	}
}

var eventRecordBuilders = map[EventType]eventRecordBuilder{
	EventDBusStarted: daemonStartRecord(
		logging.EventDBusFailed, logging.EventDBusStarted,
		"D-Bus daemon failed", "D-Bus daemon started", "D-Bus daemon recovered",
	),
	EventEgressPolicyApplied: detailGroupOutcomeRecord(
		"policy", "mode",
		logging.EventEgressPolicyApplied, logging.EventEgressPolicyFailed,
		"Egress policy applied", "Failed to apply egress policy",
	),
	EventLocalEgressPolicyApplied: func(comp logging.Component, e Event) logging.Record {
		attrs := parseLocalEgressDetail(e.Detail)
		if e.Err != nil {
			return logging.Record{Component: comp, Action: logging.EventEgressLocalFailed, Outcome: logging.OutcomeFailure, Message: "Failed to apply local egress policy exceptions", Err: e.Err, Attrs: attrs}
		}
		return logging.Record{Component: comp, Action: logging.EventEgressLocalApplied, Outcome: logging.OutcomeSuccess, Message: "Local egress policy exceptions applied", Attrs: attrs}
	},
	EventStubReady: simpleOutcomeRecord(logging.EventStubReady, logging.EventStubFailed, "Stub DNS resolver ready", "Stub DNS resolver failed"),
	EventWireGuard: wireguardEventRecord,
	EventWarpServiceStarted: daemonStartRecord(
		logging.EventWarpFailed, logging.EventWarpStarted,
		"WARP service failed", "WARP service started", "WARP service recovered",
	),
	EventRegistrationObserved: func(comp logging.Component, e Event) logging.Record {
		var attrs []slog.Attr
		if e.Detail != "" {
			attrs = append(attrs, slog.Group("registration", slog.String("state", e.Detail)))
		}
		return logging.Record{Component: comp, Action: logging.EventWarpRegistrationObserved, Message: "WARP registration state observed", Err: e.Err, Attrs: attrs}
	},
	EventRegistrationCorrupt: detailGroupFailureRecord("registration", "reason", logging.EventWarpRegistrationCorrupt, "WARP registration state corrupted", false),
	EventRegistered:          simpleOutcomeRecord(logging.EventWarpRegistered, logging.EventWarpRegisterFailed, "WARP client registered", "WARP registration failed"),
	EventLicenseApplied:      simpleOutcomeRecord(logging.EventWarpLicenseApplied, logging.EventWarpLicenseFailed, "WARP license applied", "Failed to apply WARP license"),
	EventConnected:           detailGroupOutcomeRecord("warp", "reason", logging.EventWarpConnected, logging.EventWarpConnectFailed, "WARP tunnel connected", "Failed to connect WARP tunnel"),
	EventControlReady:        detailGroupOutcomeRecord("warp", "status", logging.EventWarpControlReady, logging.EventWarpControlFailed, "WARP control plane ready", "WARP control plane check failed"),
	EventDataPlaneReady:      detailGroupOutcomeRecord("probe", "detail", logging.EventWarpDataPlaneReady, logging.EventWarpDataPlaneFailed, "WARP data plane ready", "WARP data plane probe failed"),
	EventGostStarted: func(comp logging.Component, e Event) logging.Record {
		var attrs []slog.Attr
		if e.Detail != "" {
			attrs = append(attrs, slog.Group("gost", slog.String("args", e.Detail)))
		}
		outcome := logging.OutcomeSuccess
		msg := "GOST proxy started"
		if e.Err != nil {
			outcome = logging.OutcomeFailure
			msg = "GOST proxy failed to start"
		}
		return logging.Record{Component: comp, Action: logging.EventGostStarted, Outcome: outcome, Message: msg, Err: e.Err, Attrs: attrs}
	},
	EventGostListenerReady:      detailGroupOutcomeRecord("listener", "address", logging.EventGostListenerReady, logging.EventGostProbeFailed, "GOST listener ready", "GOST listener readiness check failed"),
	EventGostProxyReady:         detailGroupOutcomeRecord("probe", "detail", logging.EventGostReady, logging.EventGostProbeFailed, "GOST proxy verified ready", "GOST proxy probe failed"),
	EventGostExited:             detailGroupFailureRecord("process", "reason", logging.EventGostExited, "GOST proxy exited", true),
	EventKresdStarted:           simpleOutcomeRecord(logging.EventKresdStarted, logging.EventKresdFailed, "Kresd resolver started", "Kresd resolver failed"),
	EventKresdListenerReady:     simpleOutcomeRecord(logging.EventKresdListenerReady, logging.EventKresdFailed, "Kresd listener ready", "Kresd listener readiness check failed"),
	EventKresdLocalDNSReady:     simpleOutcomeRecord(logging.EventKresdLocalDNSReady, logging.EventKresdFailed, "Kresd local DNS resolution verified", "Kresd local DNS verification failed"),
	EventKresdExternalDNSReady:  detailGroupOutcomeRecord("kresd", "phase", logging.EventKresdReady, logging.EventKresdFailed, "Kresd external DNS resolution verified", "Kresd external DNS verification failed"),
	EventKresdExited:            detailGroupFailureRecord("process", "reason", logging.EventKresdExited, "Kresd resolver exited", true),
	EventKresdRecoveryExhausted: detailGroupFailureRecord("recovery", "classification", logging.EventKresdRecoveryExhausted, "Kresd recovery attempts exhausted", false),
	EventKresdTreeRestarted: func(comp logging.Component, e Event) logging.Record {
		code := e.CodeOrDefault()
		if code == "" {
			code = CodeKresdTreeRestarted
		}
		return logging.Record{Component: comp, Action: logging.EventKresdTreeRestarted, Outcome: logging.OutcomeFailure, Message: "Kresd worker tree restarted", Err: e.Err, ErrorCode: code, Attrs: parseSupervisorDetail(e.Detail)}
	},
	EventDnsproxyStarted:           simpleOutcomeRecord(logging.EventDnsproxyStarted, logging.EventDnsproxyFailed, "Dnsproxy resolver started", "Dnsproxy resolver failed"),
	EventDnsproxyListenerReady:     simpleOutcomeRecord(logging.EventDnsproxyListenerReady, logging.EventDnsproxyFailed, "Dnsproxy listener ready", "Dnsproxy listener readiness check failed"),
	EventDnsproxyLocalDNSReady:     simpleOutcomeRecord(logging.EventDnsproxyLocalDNSReady, logging.EventDnsproxyFailed, "Dnsproxy local DNS resolution verified", "Dnsproxy local DNS verification failed"),
	EventDnsproxyExternalDNSReady:  detailGroupOutcomeRecord("dnsproxy", "phase", logging.EventDnsproxyReady, logging.EventDnsproxyFailed, "Dnsproxy external DNS resolution verified", "Dnsproxy external DNS verification failed"),
	EventDnsproxyExited:            detailGroupFailureRecord("process", "reason", logging.EventDnsproxyExited, "Dnsproxy resolver exited", true),
	EventDnsproxyRecoveryExhausted: detailGroupFailureRecord("recovery", "classification", logging.EventDnsproxyRecoveryExhausted, "Dnsproxy recovery attempts exhausted", false),
	EventDNSSECCanaryFailed:        detailGroupFailureRecord("dnssec", "summary", logging.EventDNSSECCanaryFailed, "DNSSEC validation canary failed", false),
	EventReady: func(comp logging.Component, e Event) logging.Record {
		var attrs []slog.Attr
		if e.Detail != "" {
			attrs = append(attrs, slog.String("transport", e.Detail))
		}
		return logging.Record{Component: comp, Action: logging.EventControllerReady, Outcome: logging.OutcomeSuccess, Message: "Controller runtime ready", Err: e.Err, Attrs: attrs}
	},
	EventWANUnavailable: func(comp logging.Component, e Event) logging.Record {
		var attrs []slog.Attr
		if e.Detail != "" {
			attrs = append(attrs, slog.Group("probe", slog.String("detail", e.Detail)))
		}
		if e.Heartbeat {
			attrs = append(attrs, slog.Group("recovery", slog.Bool("heartbeat", true)))
		}
		return logging.Record{Component: comp, Action: logging.EventWANUnavailable, Outcome: logging.OutcomeFailure, Message: "WAN connectivity unavailable", Err: e.Err, Attrs: attrs}
	},
	EventRecoveryObserved: recoveryObservedRecord,
	EventRecoveryEscalated: func(comp logging.Component, e Event) logging.Record {
		attrs := buildRecoveryAttrs(e)
		if strings.Contains(strings.ToLower(e.Detail), "resolver") {
			outcome := logging.OutcomeSuccess
			if e.Err != nil {
				outcome = logging.OutcomeFailure
			}
			return logging.Record{
				Component:       comp,
				TargetComponent: logging.ComponentStub,
				Action:          logging.EventRecoveryEscalated,
				Outcome:         outcome,
				Message:         "Resolver rewrite flapping; cooling down",
				Err:             e.Err,
				Attrs:           attrs,
			}
		}
		outcome := logging.OutcomeSuccess
		msg := "Recovery escalated to WARP reconnect"
		if e.Err != nil {
			outcome = logging.OutcomeFailure
			msg = "Escalated WARP reconnect failed"
		}
		return logging.Record{Component: comp, TargetComponent: logging.ComponentWarp, Action: logging.EventRecoveryEscalated, Outcome: outcome, Message: msg, Err: e.Err, Attrs: attrs}
	},
	EventShutdown: simpleOutcomeRecord(logging.EventControllerShutdownCompleted, logging.EventControllerShutdownFailed, "Controller shutdown completed", "Controller shutdown failed"),
	EventResolverPhaseViolation: func(comp logging.Component, e Event) logging.Record {
		var attrs []slog.Attr
		if e.Detail != "" {
			attrs = append(attrs, slog.Group("resolver", slog.String("reason", e.Detail)))
		}
		return logging.Record{Component: comp, TargetComponent: logging.ComponentStub, Action: logging.EventResolverPhaseViolation, Outcome: logging.OutcomeFailure, Message: "Resolver lease violated after transition", Err: e.Err, Attrs: attrs}
	},
	EventRecovered: recoveredEventRecord,
	EventResolverWarpOverwrite: func(comp logging.Component, e Event) logging.Record {
		var attrs []slog.Attr
		if e.Detail != "" {
			attrs = append(attrs, slog.Group("resolver", slog.String("writer", "warp-svc"), slog.String("summary", e.Detail)))
		}
		outcome := logging.OutcomeSuccess
		if e.Err != nil {
			outcome = logging.OutcomeFailure
		}
		return logging.Record{Component: comp, TargetComponent: logging.ComponentStub, Action: logging.EventResolverWarpOverwrite, Outcome: outcome, Message: "WARP overwrote steered resolv.conf", Err: e.Err, Attrs: attrs}
	},
	EventRecoveryPoll: func(comp logging.Component, e Event) logging.Record {
		target := inferTargetComponent(e.Detail)
		return logging.Record{Component: comp, TargetComponent: target, Action: logging.EventRecoveryPolled, Message: "Recovery status polled", Err: e.Err, Attrs: buildRecoveryAttrs(e)}
	},
}

func eventBaseRecord(e Event) logging.Record {
	comp := logging.Component(e.Type.Component())
	if builder, ok := eventRecordBuilders[e.Type]; ok {
		return builder(comp, e)
	}
	return unknownEventRecord(e)
}

func wireguardEventRecord(comp logging.Component, e Event) logging.Record {
	attrs := []slog.Attr{slog.Group("interface", slog.String("name", wgInterfaceName))}
	if e.Err != nil {
		if reason, ok := strings.CutPrefix(e.Detail, "degraded: "); ok {
			attrs = append(attrs,
				slog.Group("state", slog.String("previous", stateHealthy), slog.String("current", stateDegraded)),
				slog.String("reason", reason),
			)
			return logging.Record{Component: comp, Action: logging.EventWireGuardDegraded, Outcome: logging.OutcomeFailure, Message: "WireGuard tunnel degraded", Err: e.Err, Attrs: attrs}
		}
		if e.Detail != "" {
			attrs = append(attrs, slog.String("stage", e.Detail))
		}
		return logging.Record{Component: comp, Action: logging.EventWireGuardFailed, Outcome: logging.OutcomeFailure, Message: "WireGuard operation failed", Err: e.Err, Attrs: attrs}
	}
	if e.Detail != "" {
		attrs = append(attrs, slog.String("stage", e.Detail))
	}
	return logging.Record{Component: comp, Action: logging.EventWireGuardConnected, Outcome: logging.OutcomeSuccess, Message: "WireGuard tunnel verified", Attrs: attrs}
}

func recoveryObservedRecord(comp logging.Component, e Event) logging.Record {
	target := inferTargetComponent(e.Detail)
	attrs := buildRecoveryAttrs(e)
	if target == logging.ComponentWireGuard && e.Detail == "wireguard repaired" && e.Err == nil {
		attrs = append(attrs,
			slog.Group("interface", slog.String("name", wgInterfaceName)),
			slog.Group("state", slog.String("previous", stateDegraded), slog.String("current", stateHealthy)),
		)
		return logging.Record{
			Component: logging.ComponentWireGuard,
			Action:    logging.EventWireGuardRepaired,
			Outcome:   logging.OutcomeSuccess,
			Message:   "WireGuard tunnel repaired",
			Attrs:     attrs,
		}
	}
	outcome := logging.OutcomeSuccess
	msg := "Recovery action observed"
	if e.Err != nil {
		outcome = logging.OutcomeFailure
		msg = "Recovery action failed"
	}
	return logging.Record{Component: comp, TargetComponent: target, Action: logging.EventRecoveryObserved, Outcome: outcome, Message: msg, Err: e.Err, Attrs: attrs}
}

func recoveredEventRecord(comp logging.Component, e Event) logging.Record {
	target := inferTargetComponent(e.Detail)
	outcome := logging.OutcomeSuccess
	if e.Err != nil {
		outcome = logging.OutcomeFailure
	}
	attrs := parseRecoveredDetail(e.Detail)
	if target == logging.ComponentWireGuard && e.Err == nil {
		attrs = append(attrs,
			slog.Group("interface", slog.String("name", wgInterfaceName)),
			slog.Group("state", slog.String("previous", stateDegraded), slog.String("current", stateHealthy)),
		)
	}
	return logging.Record{Component: comp, TargetComponent: target, Action: logging.EventRecoveryRecovered, Outcome: outcome, Message: "Subsystem recovered", Err: e.Err, Attrs: attrs}
}

func unknownEventRecord(e Event) logging.Record {
	var attrs []slog.Attr
	if e.Detail != "" {
		attrs = append(attrs, slog.String("summary", e.Detail))
	}
	outcome := logging.OutcomeUnknown
	if e.Err != nil {
		outcome = logging.OutcomeFailure
	}
	return logging.Record{
		Component: logging.ComponentController,
		Action:    logging.EventControllerUnknownEvent,
		Outcome:   outcome,
		Message:   fmt.Sprintf("Unknown runtime event type %d", e.Type),
		Err:       e.Err,
		ErrorCode: CodeUnknownEvent,
		Attrs:     attrs,
	}
}

func classifyProcessError(err error) logging.ErrorType {
	if t := logging.ClassifyError(err); t != "" {
		return t
	}
	if err != nil {
		return logging.ErrTypeProcessExit
	}
	return ""
}

func inferTargetComponent(detail string) logging.Component {
	lower := strings.ToLower(detail)
	switch {
	case strings.Contains(lower, "wireguard") || strings.Contains(lower, "wg0"):
		return logging.ComponentWireGuard
	case strings.Contains(lower, "dnsproxy"):
		return logging.ComponentDnsproxy
	case strings.Contains(lower, "dbus"):
		return logging.ComponentDBus
	case strings.Contains(lower, "stub") || strings.Contains(lower, "resolver"):
		return logging.ComponentStub
	case strings.Contains(lower, "kresd") || strings.Contains(lower, "dnssec"):
		return logging.ComponentKresd
	case strings.Contains(lower, "warp"):
		return logging.ComponentWarp
	case strings.Contains(lower, "gost"):
		return logging.ComponentGost
	default:
		return ""
	}
}

func buildRecoveryAttrs(e Event) []slog.Attr {
	recAttrs := make([]slog.Attr, 0, 3)
	if e.Action != 0 {
		recAttrs = append(recAttrs, slog.String("action", e.Action.String()))
	}
	if e.Detail != "" {
		recAttrs = append(recAttrs, recoveryDetailAttr(e.Detail))
	}
	if len(recAttrs) == 0 {
		return nil
	}
	return []slog.Attr{{Key: "recovery", Value: slog.GroupValue(recAttrs...)}}
}

func recoveryDetailAttr(detail string) slog.Attr {
	if tickStr, ok := strings.CutPrefix(detail, "tick "); ok {
		if tick, err := strconv.ParseUint(tickStr, 10, 64); err == nil {
			return slog.Uint64("tick", tick)
		}
	}
	return slog.String("summary", detail)
}

func parseRecoveredDetail(detail string) []slog.Attr {
	if detail == "" {
		return nil
	}
	fields := strings.Fields(detail)
	attrs := make([]slog.Attr, 0, len(fields))
	for i, field := range fields {
		if i == 0 && !strings.Contains(field, "=") {
			attrs = append(attrs, slog.String("subject", field))
			continue
		}
		k, v, ok := strings.Cut(field, "=")
		if !ok || k == "" || v == "" {
			continue
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			attrs = append(attrs, slog.Int64(k, n))
		} else {
			attrs = append(attrs, slog.String(k, v))
		}
	}
	if len(attrs) == 0 {
		return nil
	}
	return []slog.Attr{{Key: "recovery", Value: slog.GroupValue(attrs...)}}
}

func parseLocalEgressDetail(detail string) []slog.Attr {
	if detail == "" {
		return nil
	}
	policyAttrs := []slog.Attr{slog.String("mode", "local")}
	for _, field := range strings.Fields(detail) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch k {
		case "cidrs":
			if n, err := strconv.Atoi(v); err == nil {
				policyAttrs = append(policyAttrs, slog.Int("local_cidr_count", n))
			}
		case "dns":
			if n, err := strconv.Atoi(v); err == nil {
				policyAttrs = append(policyAttrs, slog.Int("local_dns_count", n))
			}
		case "result":
			policyAttrs = append(policyAttrs, slog.String("result", v))
		}
	}
	return []slog.Attr{{Key: "policy", Value: slog.GroupValue(policyAttrs...)}}
}

func parseSupervisorDetail(detail string) []slog.Attr {
	if detail == "" {
		return nil
	}
	attrs := make([]slog.Attr, 0, 6)
	for _, field := range strings.Fields(detail) {
		k, v, ok := strings.Cut(field, "=")
		if !ok || k == "" {
			continue
		}
		switch k {
		case "generation":
			if n, err := strconv.Atoi(v); err == nil {
				attrs = append(attrs, slog.Int("generation", n))
			}
		case "workers":
			trimmed := strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
			if trimmed != "" {
				attrs = append(attrs, slog.String("workers", trimmed))
			}
		case "cause":
			attrs = append(attrs, slog.String("cause", v))
		case "prev_uptime":
			if n, err := strconv.ParseInt(strings.TrimSuffix(v, "s"), 10, 64); err == nil {
				attrs = append(attrs, slog.Int64("prev_uptime_s", n))
			}
		case "detect_latency_s":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				attrs = append(attrs, slog.Int64("detect_latency_s", n))
			}
		case "poll_interval":
			if n, err := strconv.ParseInt(strings.TrimSuffix(v, "s"), 10, 64); err == nil {
				attrs = append(attrs, slog.Int64("poll_interval_s", n))
			}
		case "rate":
			attrs = append(attrs, slog.String("crash_loop_rate", v))
		}
	}
	if len(attrs) == 0 {
		attrs = append(attrs, slog.String("summary", detail))
	}
	return []slog.Attr{{Key: "supervisor", Value: slog.GroupValue(attrs...)}}
}
