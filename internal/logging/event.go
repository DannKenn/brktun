package logging

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// EventAction is a stable, low-cardinality machine-readable event identifier
// following the <entity>.<action> lowercase snake_case contract.
type EventAction string

const (
	// Gateway lifecycle and readiness HTTP server.
	EventGatewayConfigInvalid       EventAction = "gateway.config_invalid"
	EventGatewayAssembleFailed      EventAction = "gateway.assemble_failed"
	EventGatewayStartFailed         EventAction = "gateway.start_failed"
	EventGatewayExited              EventAction = "gateway.exited"
	EventGatewayStartupDossier      EventAction = "gateway.startup_dossier"
	EventReadinessCheckFailed       EventAction = "readiness.check_failed"
	EventReadinessRecovered         EventAction = "readiness.recovered"
	EventReadinessResponseFailed    EventAction = "readiness.response_failed"
	EventReadinessServerCloseFailed EventAction = "readiness.close_failed"
	EventReadinessUnhealthy         EventAction = "readiness.unhealthy"

	// Controller lifecycle, recovery, and resolver supervision.
	EventControllerStarted            EventAction = "controller.started"
	EventControllerReady              EventAction = "controller.ready"
	EventControllerShutdownRequested  EventAction = "controller.shutdown_requested"
	EventControllerShutdownCompleted  EventAction = "controller.shutdown_completed"
	EventControllerShutdownFailed     EventAction = "controller.shutdown_failed"
	EventControllerAbortCleanupFailed EventAction = "controller.abort_cleanup_failed"
	EventControllerStateWriteFailed   EventAction = "controller.state_write_failed"
	EventControllerSafeDisabled       EventAction = "controller.safe_disabled"
	EventControllerUnknownEvent       EventAction = "controller.unknown_event"

	EventRecoveryObserved  EventAction = "recovery.observed"
	EventRecoveryPolled    EventAction = "recovery.polled"
	EventRecoveryEscalated EventAction = "recovery.escalated"
	EventRecoveryFailed    EventAction = "recovery.failed"
	EventRecoveryRecovered EventAction = "recovery.recovered"
	EventWANUnavailable    EventAction = "wan.unavailable"

	EventResolverPhaseViolation   EventAction = "resolver.phase_violation"
	EventResolverWarpOverwrite    EventAction = "resolver.warp_overwrite"
	EventResolverWatchUnavailable EventAction = "resolver.watch_unavailable"
	EventResolverWatchCloseFailed EventAction = "resolver.watch_close_failed"

	// Subprocess lifecycle and normalized external output.
	EventProcessOrphanCleanupFailed EventAction = "process.orphan_cleanup_failed"
	EventProcessStopFailed          EventAction = "process.stop_failed"
	EventProcessPipeError           EventAction = "process.pipe_error"
	EventProcessOutput              EventAction = "process.output"

	// Egress nftables policy.
	EventEgressPolicyApplied     EventAction = "egress_policy.applied"
	EventEgressPolicyUnchanged   EventAction = "egress_policy.unchanged"
	EventEgressPolicyFailed      EventAction = "egress_policy.failed"
	EventEgressLocalApplied      EventAction = "egress_policy.local_applied"
	EventEgressLocalFailed       EventAction = "egress_policy.local_failed"
	EventEgressStageCleanupError EventAction = "egress_policy.stage_cleanup_failed"

	// D-Bus daemon.
	EventDBusStarted EventAction = "dbus.started"
	EventDBusFailed  EventAction = "dbus.failed"

	// WARP daemon and registration.
	EventWarpStarted              EventAction = "warp.started"
	EventWarpFailed               EventAction = "warp.failed"
	EventWarpDaemonReady          EventAction = "warp.daemon_ready"
	EventWarpRegistrationObserved EventAction = "warp.registration_observed"
	EventWarpRegistrationCorrupt  EventAction = "warp.registration_corrupt"
	EventWarpRegistered           EventAction = "warp.registered"
	EventWarpRegisterFailed       EventAction = "warp.register_failed"
	EventWarpLicenseApplied       EventAction = "warp.license_applied"
	EventWarpLicenseFailed        EventAction = "warp.license_failed"
	EventWarpConnected            EventAction = "warp.connected"
	EventWarpConnectFailed        EventAction = "warp.connect_failed"
	EventWarpControlReady         EventAction = "warp.control_ready"
	EventWarpControlFailed        EventAction = "warp.control_failed"
	EventWarpDataPlaneReady       EventAction = "warp.data_plane_ready"
	EventWarpDataPlaneFailed      EventAction = "warp.data_plane_failed"
	EventWarpModeFallback         EventAction = "warp.mode_fallback"

	// WireGuard interface and transport.
	EventWireGuardInitialized     EventAction = "wireguard.initialized"
	EventWireGuardConnected       EventAction = "wireguard.connected"
	EventWireGuardDegraded        EventAction = "wireguard.degraded"
	EventWireGuardRepaired        EventAction = "wireguard.repaired"
	EventWireGuardRetired         EventAction = "wireguard.retired"
	EventWireGuardFailed          EventAction = "wireguard.failed"
	EventWireGuardConfigUpdated   EventAction = "wireguard.config_updated"
	EventWireGuardConfigUnchanged EventAction = "wireguard.config_unchanged"
	EventWireGuardDNSIgnored      EventAction = "wireguard.dns_ignored"
	EventWireGuardCleanupFailed   EventAction = "wireguard.cleanup_failed"
	EventWireGuardStimulusFailed  EventAction = "wireguard.stimulus_failed"
	EventWireGuardHashFailed      EventAction = "wireguard.hash_failed"

	// GOST proxy.
	EventGostStarted       EventAction = "gost.started"
	EventGostListenerReady EventAction = "gost.listener_ready"
	EventGostReady         EventAction = "gost.ready"
	EventGostProbeFailed   EventAction = "gost.probe_failed"
	EventGostExited        EventAction = "gost.exited"
	EventGostCrashLoop     EventAction = "gost.crash_loop"

	// Hev SOCKS5 relay.
	EventHevStarted             EventAction = "hev.started"
	EventHevReady               EventAction = "hev.ready"
	EventHevProbeFailed         EventAction = "hev.probe_failed"
	EventHevRestartScheduled    EventAction = "hev.restart_scheduled"
	EventHevConfigCleanupFailed EventAction = "hev.config_cleanup_failed"

	// Standby SOCKS5 server, HFP monitor, and notification worker.
	EventStandbyStarted               EventAction = "standby.started"
	EventStandbyDisabled              EventAction = "standby.disabled"
	EventStandbyUncalibrated          EventAction = "standby.uncalibrated"
	EventStandbyCalibrationLoaded     EventAction = "standby.calibration_loaded"
	EventStandbyHFPReadFailed         EventAction = "standby.hfp_read_failed"
	EventStandbyHFPReadRecovered      EventAction = "standby.hfp_read_recovered"
	EventStandbyHostnameRefreshFailed EventAction = "standby.hostname_refresh_failed"
	EventStandbyHostnameRefreshOk     EventAction = "standby.hostname_refresh_recovered"
	EventStandbyFailed                EventAction = "standby.failed"
	EventStandbyAlert                 EventAction = "standby.alert"
	EventStandbyAlertSpoolFailed      EventAction = "standby.alert_spool_failed"
	EventStandbyConnectCounters       EventAction = "standby.connect_counters"
	EventStandbyAlertQueueOverflow    EventAction = "standby.alert_queue_overflow"
	EventStandbyConnectHistogram      EventAction = "standby.connect_histogram"
	EventStandbyProbeRound            EventAction = "standby.probe_round"
	EventStandbyProbeDisagreement     EventAction = "standby.probe_hfp_disagreement"
	EventStandbyProbePreference       EventAction = "standby.probe_preference_changed"
	EventStandbyHFPPreference         EventAction = "standby.hfp_preference_changed"
	EventStandbyPrimaryFluctuation    EventAction = "standby.primary_fluctuation_detected"
	EventStandbyPrimaryStabilized     EventAction = "standby.primary_stabilized"
	EventStandbyNotifyStarted         EventAction = "standby_notify.started"
	EventStandbyNotifyFailed          EventAction = "standby_notify.failed"
	EventStandbyNotifyDeliveryFailed  EventAction = "standby_notify.delivery_failed"
	EventHFPStarted                   EventAction = "hfp.started"
	EventHFPFailed                    EventAction = "hfp.failed"
	EventHFPObservationCleanupFailed  EventAction = "hfp.observation_cleanup_failed"
	EventHFPLaneHealthy               EventAction = "hfp.lane_healthy"
	EventHFPLaneUnhealthy             EventAction = "hfp.lane_unhealthy"
	EventHFPProbeFailed               EventAction = "hfp.probe_failed"

	// Knot Resolver (kresd) and DNSSEC canary.
	EventKresdStarted               EventAction = "kresd.started"
	EventKresdListenerReady         EventAction = "kresd.listener_ready"
	EventKresdLocalDNSReady         EventAction = "kresd.local_dns_ready"
	EventKresdReady                 EventAction = "kresd.ready"
	EventKresdFailed                EventAction = "kresd.failed"
	EventKresdExited                EventAction = "kresd.exited"
	EventKresdRecoveryExhausted     EventAction = "kresd.recovery_exhausted"
	EventKresdTreeRestarted         EventAction = "kresd.tree_restarted"
	EventKresdReverseZoneSkipped    EventAction = "kresd.reverse_zone_skipped"
	EventKresdLocalProbeFailed      EventAction = "kresd.local_probe_failed"
	EventKresdLocalProbeOk          EventAction = "kresd.local_probe_recovered"
	EventDNSSECCanaryChecked        EventAction = "dnssec.canary_checked"
	EventDNSSECCanaryFailed         EventAction = "dnssec.canary_failed"
	EventDNSSECMLDSAProven          EventAction = "dnssec.mldsa44_proven"
	EventDNSSECMLDSACanaryOK        EventAction = "dnssec.mldsa_canary.ok"
	EventDNSSECMLDSACanaryFailed    EventAction = "dnssec.mldsa_canary.failed"
	EventDNSSECMLDSACanaryUnchecked EventAction = "dnssec.mldsa_canary.unchecked"

	// AdGuard dnsproxy.
	EventDnsproxyStarted           EventAction = "dnsproxy.started"
	EventDnsproxyListenerReady     EventAction = "dnsproxy.listener_ready"
	EventDnsproxyLocalDNSReady     EventAction = "dnsproxy.local_dns_ready"
	EventDnsproxyReady             EventAction = "dnsproxy.ready"
	EventDnsproxyFailed            EventAction = "dnsproxy.failed"
	EventDnsproxyExited            EventAction = "dnsproxy.exited"
	EventDnsproxyRecoveryExhausted EventAction = "dnsproxy.recovery_exhausted"

	// Sandbox-local DNS stub resolver.
	EventStubStarted            EventAction = "stub.started"
	EventStubReady              EventAction = "stub.ready"
	EventStubFailed             EventAction = "stub.failed"
	EventStubStopped            EventAction = "stub.stopped"
	EventStubNetworkReady       EventAction = "stub.network_ready"
	EventStubUpstreamRetargeted EventAction = "stub.upstream_retargeted"
	EventStubUpstreamRecovered  EventAction = "stub.upstream_recovered"
	EventStubResolvInstalled    EventAction = "stub.resolv_installed"
	EventStubResolvUnchanged    EventAction = "stub.resolv_unchanged"
	EventStubResolvLeaseBroken  EventAction = "stub.resolv_lease_broken"
	EventStubResolvLeaseChecked EventAction = "stub.resolv_lease_checked"
	EventStubResolvUnreadable   EventAction = "stub.resolv_unreadable"
	EventStubQueryCompleted     EventAction = "stub.query_completed"
	EventStubQueryFailed        EventAction = "stub.query_failed"
	EventStubReplyFailed        EventAction = "stub.reply_failed"
	EventStubReadFailed         EventAction = "stub.read_failed"
	EventStubAcceptFailed       EventAction = "stub.accept_failed"
	EventStubOverloaded         EventAction = "stub.overloaded"
	EventStubOversized          EventAction = "stub.oversized"
	EventStubCleanupFailed      EventAction = "stub.cleanup_failed"

	// Dynamic log-level watch.
	EventLogLevelChanged       EventAction = "log_level.changed"
	EventLogLevelWatchFailed   EventAction = "log_level.watch_failed"
	EventLogLevelWatchRestored EventAction = "log_level.watch_recovered"
)

// EventSpec describes one registered EventAction in the centralized catalog.
type EventSpec struct {
	Action           EventAction
	DefaultComponent Component
	DefaultMessage   string
}

var eventCatalog = map[EventAction]EventSpec{
	EventGatewayConfigInvalid:         {Action: EventGatewayConfigInvalid, DefaultComponent: ComponentGateway, DefaultMessage: "Invalid gateway configuration"},
	EventGatewayAssembleFailed:        {Action: EventGatewayAssembleFailed, DefaultComponent: ComponentGateway, DefaultMessage: "Failed to assemble gateway controller"},
	EventGatewayStartFailed:           {Action: EventGatewayStartFailed, DefaultComponent: ComponentGateway, DefaultMessage: "Failed to start gateway runtime"},
	EventGatewayExited:                {Action: EventGatewayExited, DefaultComponent: ComponentGateway, DefaultMessage: "Gateway exited with error"},
	EventGatewayStartupDossier:        {Action: EventGatewayStartupDossier, DefaultComponent: ComponentGateway, DefaultMessage: "Startup diagnostics collected"},
	EventReadinessCheckFailed:         {Action: EventReadinessCheckFailed, DefaultComponent: ComponentGateway, DefaultMessage: "Readiness probe failed"},
	EventReadinessRecovered:           {Action: EventReadinessRecovered, DefaultComponent: ComponentGateway, DefaultMessage: "Readiness recovered"},
	EventReadinessResponseFailed:      {Action: EventReadinessResponseFailed, DefaultComponent: ComponentGateway, DefaultMessage: "Failed to write readiness HTTP response"},
	EventReadinessServerCloseFailed:   {Action: EventReadinessServerCloseFailed, DefaultComponent: ComponentGateway, DefaultMessage: "Failed to close readiness HTTP server"},
	EventReadinessUnhealthy:           {Action: EventReadinessUnhealthy, DefaultComponent: ComponentGateway, DefaultMessage: "Readiness became unavailable"},
	EventControllerStarted:            {Action: EventControllerStarted, DefaultComponent: ComponentController, DefaultMessage: "Controller started"},
	EventControllerReady:              {Action: EventControllerReady, DefaultComponent: ComponentController, DefaultMessage: "Controller runtime ready"},
	EventControllerShutdownRequested:  {Action: EventControllerShutdownRequested, DefaultComponent: ComponentController, DefaultMessage: "Controller shutdown requested"},
	EventControllerShutdownCompleted:  {Action: EventControllerShutdownCompleted, DefaultComponent: ComponentController, DefaultMessage: "Controller shutdown completed"},
	EventControllerShutdownFailed:     {Action: EventControllerShutdownFailed, DefaultComponent: ComponentController, DefaultMessage: "Controller shutdown failed"},
	EventControllerAbortCleanupFailed: {Action: EventControllerAbortCleanupFailed, DefaultComponent: ComponentController, DefaultMessage: "Startup abort cleanup failed"},
	EventControllerStateWriteFailed:   {Action: EventControllerStateWriteFailed, DefaultComponent: ComponentController, DefaultMessage: "Failed to write transport state file"},
	EventControllerSafeDisabled:       {Action: EventControllerSafeDisabled, DefaultComponent: ComponentController, DefaultMessage: "Controller running in safe-disabled deny-all mode"},
	EventControllerUnknownEvent:       {Action: EventControllerUnknownEvent, DefaultComponent: ComponentController, DefaultMessage: "Unknown runtime event observed"},
	EventRecoveryObserved:             {Action: EventRecoveryObserved, DefaultComponent: ComponentController, DefaultMessage: "Recovery action observed"},
	EventRecoveryPolled:               {Action: EventRecoveryPolled, DefaultComponent: ComponentController, DefaultMessage: "Recovery status polled"},
	EventRecoveryEscalated:            {Action: EventRecoveryEscalated, DefaultComponent: ComponentController, DefaultMessage: "Recovery escalated to WARP reconnect"},
	EventRecoveryFailed:               {Action: EventRecoveryFailed, DefaultComponent: ComponentController, DefaultMessage: "Recovery tick failed"},
	EventRecoveryRecovered:            {Action: EventRecoveryRecovered, DefaultComponent: ComponentController, DefaultMessage: "Subsystem recovered"},
	EventWANUnavailable:               {Action: EventWANUnavailable, DefaultComponent: ComponentController, DefaultMessage: "WAN connectivity unavailable"},
	EventResolverPhaseViolation:       {Action: EventResolverPhaseViolation, DefaultComponent: ComponentController, DefaultMessage: "Resolver lease violated after transition"},
	EventResolverWarpOverwrite:        {Action: EventResolverWarpOverwrite, DefaultComponent: ComponentController, DefaultMessage: "WARP overwrote steered resolv.conf"},
	EventResolverWatchUnavailable:     {Action: EventResolverWatchUnavailable, DefaultComponent: ComponentController, DefaultMessage: "Resolver inotify watcher unavailable; falling back to polling"},
	EventResolverWatchCloseFailed:     {Action: EventResolverWatchCloseFailed, DefaultComponent: ComponentController, DefaultMessage: "Failed to close resolver inotify watcher"},
	EventProcessOrphanCleanupFailed:   {Action: EventProcessOrphanCleanupFailed, DefaultComponent: ComponentController, DefaultMessage: "Failed to terminate orphaned child process"},
	EventProcessStopFailed:            {Action: EventProcessStopFailed, DefaultComponent: ComponentController, DefaultMessage: "Failed to stop child process"},
	EventProcessPipeError:             {Action: EventProcessPipeError, DefaultComponent: ComponentController, DefaultMessage: "Child output pipe read failed"},
	EventProcessOutput:                {Action: EventProcessOutput, DefaultComponent: ComponentController, DefaultMessage: "Child process output"},
	EventEgressPolicyApplied:          {Action: EventEgressPolicyApplied, DefaultComponent: ComponentEgress, DefaultMessage: "Egress policy applied"},
	EventEgressPolicyUnchanged:        {Action: EventEgressPolicyUnchanged, DefaultComponent: ComponentEgress, DefaultMessage: "Egress policy unchanged"},
	EventEgressPolicyFailed:           {Action: EventEgressPolicyFailed, DefaultComponent: ComponentEgress, DefaultMessage: "Failed to apply egress policy"},
	EventEgressLocalApplied:           {Action: EventEgressLocalApplied, DefaultComponent: ComponentEgress, DefaultMessage: "Local egress policy exceptions applied"},
	EventEgressLocalFailed:            {Action: EventEgressLocalFailed, DefaultComponent: ComponentEgress, DefaultMessage: "Failed to apply local egress policy exceptions"},
	EventEgressStageCleanupError:      {Action: EventEgressStageCleanupError, DefaultComponent: ComponentEgress, DefaultMessage: "Failed to remove staged egress policy file"},
	EventDBusStarted:                  {Action: EventDBusStarted, DefaultComponent: ComponentDBus, DefaultMessage: "D-Bus daemon started"},
	EventDBusFailed:                   {Action: EventDBusFailed, DefaultComponent: ComponentDBus, DefaultMessage: "D-Bus daemon failed"},
	EventWarpStarted:                  {Action: EventWarpStarted, DefaultComponent: ComponentWarp, DefaultMessage: "WARP service started"},
	EventWarpFailed:                   {Action: EventWarpFailed, DefaultComponent: ComponentWarp, DefaultMessage: "WARP service failed"},
	EventWarpDaemonReady:              {Action: EventWarpDaemonReady, DefaultComponent: ComponentWarp, DefaultMessage: "WARP daemon socket ready"},
	EventWarpRegistrationObserved:     {Action: EventWarpRegistrationObserved, DefaultComponent: ComponentWarp, DefaultMessage: "WARP registration state observed"},
	EventWarpRegistrationCorrupt:      {Action: EventWarpRegistrationCorrupt, DefaultComponent: ComponentWarp, DefaultMessage: "WARP registration state corrupted"},
	EventWarpRegistered:               {Action: EventWarpRegistered, DefaultComponent: ComponentWarp, DefaultMessage: "WARP client registered"},
	EventWarpRegisterFailed:           {Action: EventWarpRegisterFailed, DefaultComponent: ComponentWarp, DefaultMessage: "WARP registration failed"},
	EventWarpLicenseApplied:           {Action: EventWarpLicenseApplied, DefaultComponent: ComponentWarp, DefaultMessage: "WARP license applied"},
	EventWarpLicenseFailed:            {Action: EventWarpLicenseFailed, DefaultComponent: ComponentWarp, DefaultMessage: "Failed to apply WARP license"},
	EventWarpConnected:                {Action: EventWarpConnected, DefaultComponent: ComponentWarp, DefaultMessage: "WARP tunnel connected"},
	EventWarpConnectFailed:            {Action: EventWarpConnectFailed, DefaultComponent: ComponentWarp, DefaultMessage: "Failed to connect WARP tunnel"},
	EventWarpControlReady:             {Action: EventWarpControlReady, DefaultComponent: ComponentWarp, DefaultMessage: "WARP control plane ready"},
	EventWarpControlFailed:            {Action: EventWarpControlFailed, DefaultComponent: ComponentWarp, DefaultMessage: "WARP control plane check failed"},
	EventWarpDataPlaneReady:           {Action: EventWarpDataPlaneReady, DefaultComponent: ComponentWarp, DefaultMessage: "WARP data plane ready"},
	EventWarpDataPlaneFailed:          {Action: EventWarpDataPlaneFailed, DefaultComponent: ComponentWarp, DefaultMessage: "WARP data plane probe failed"},
	EventWarpModeFallback:             {Action: EventWarpModeFallback, DefaultComponent: ComponentWarp, DefaultMessage: "WARP mode unavailable; using daemon default"},
	EventWireGuardInitialized:         {Action: EventWireGuardInitialized, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard interface brought up"},
	EventWireGuardConnected:           {Action: EventWireGuardConnected, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard tunnel verified"},
	EventWireGuardDegraded:            {Action: EventWireGuardDegraded, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard tunnel degraded"},
	EventWireGuardRepaired:            {Action: EventWireGuardRepaired, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard tunnel repaired"},
	EventWireGuardRetired:             {Action: EventWireGuardRetired, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard bootstrap interface retired"},
	EventWireGuardFailed:              {Action: EventWireGuardFailed, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard operation failed"},
	EventWireGuardConfigUpdated:       {Action: EventWireGuardConfigUpdated, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard configuration updated"},
	EventWireGuardConfigUnchanged:     {Action: EventWireGuardConfigUnchanged, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard configuration unchanged"},
	EventWireGuardDNSIgnored:          {Action: EventWireGuardDNSIgnored, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard DNS directive ignored; kresd owns DNS resolution"},
	EventWireGuardCleanupFailed:       {Action: EventWireGuardCleanupFailed, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard cleanup failed"},
	EventWireGuardStimulusFailed:      {Action: EventWireGuardStimulusFailed, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard handshake stimulus failed"},
	EventWireGuardHashFailed:          {Action: EventWireGuardHashFailed, DefaultComponent: ComponentWireGuard, DefaultMessage: "WireGuard applied configuration hash operation failed"},
	EventGostStarted:                  {Action: EventGostStarted, DefaultComponent: ComponentGost, DefaultMessage: "GOST proxy started"},
	EventGostListenerReady:            {Action: EventGostListenerReady, DefaultComponent: ComponentGost, DefaultMessage: "GOST listener ready"},
	EventGostReady:                    {Action: EventGostReady, DefaultComponent: ComponentGost, DefaultMessage: "GOST proxy verified ready"},
	EventGostProbeFailed:              {Action: EventGostProbeFailed, DefaultComponent: ComponentGost, DefaultMessage: "GOST proxy probe failed"},
	EventGostExited:                   {Action: EventGostExited, DefaultComponent: ComponentGost, DefaultMessage: "GOST proxy exited"},
	EventGostCrashLoop:                {Action: EventGostCrashLoop, DefaultComponent: ComponentGost, DefaultMessage: "GOST proxy crash loop detected"},
	EventHevStarted:                   {Action: EventHevStarted, DefaultComponent: ComponentHev, DefaultMessage: "Hev SOCKS5 started"},
	EventHevReady:                     {Action: EventHevReady, DefaultComponent: ComponentHev, DefaultMessage: "Hev SOCKS5 UDP-over-TCP ready"},
	EventHevProbeFailed:               {Action: EventHevProbeFailed, DefaultComponent: ComponentHev, DefaultMessage: "Hev SOCKS5 UDP-over-TCP probe failed"},
	EventHevRestartScheduled:          {Action: EventHevRestartScheduled, DefaultComponent: ComponentHev, DefaultMessage: "Hev SOCKS5 will restart"},
	EventHevConfigCleanupFailed:       {Action: EventHevConfigCleanupFailed, DefaultComponent: ComponentHev, DefaultMessage: "Failed to remove Hev configuration"},
	EventStandbyStarted:               {Action: EventStandbyStarted, DefaultComponent: ComponentStandby, DefaultMessage: "Starting brktun SOCKS standby"},
	EventStandbyDisabled:              {Action: EventStandbyDisabled, DefaultComponent: ComponentStandby, DefaultMessage: "brktun SOCKS standby disabled"},
	EventStandbyUncalibrated:          {Action: EventStandbyUncalibrated, DefaultComponent: ComponentStandby, DefaultMessage: "brktun SOCKS standby using uncalibrated laboratory timing"},
	EventStandbyCalibrationLoaded:     {Action: EventStandbyCalibrationLoaded, DefaultComponent: ComponentStandby, DefaultMessage: "Using reviewed standby timing"},
	EventStandbyHFPReadFailed:         {Action: EventStandbyHFPReadFailed, DefaultComponent: ComponentStandby, DefaultMessage: "Failed to read HFP observation"},
	EventStandbyHFPReadRecovered:      {Action: EventStandbyHFPReadRecovered, DefaultComponent: ComponentStandby, DefaultMessage: "HFP observation read recovered"},
	EventStandbyHostnameRefreshFailed: {Action: EventStandbyHostnameRefreshFailed, DefaultComponent: ComponentStandby, DefaultMessage: "Failed to refresh standby hostname endpoints"},
	EventStandbyHostnameRefreshOk:     {Action: EventStandbyHostnameRefreshOk, DefaultComponent: ComponentStandby, DefaultMessage: "Standby hostname endpoint refresh recovered"},
	EventStandbyFailed:                {Action: EventStandbyFailed, DefaultComponent: ComponentStandby, DefaultMessage: "Standby server failed"},
	EventStandbyAlert:                 {Action: EventStandbyAlert, DefaultComponent: ComponentStandby, DefaultMessage: "Standby alert"},
	EventStandbyAlertSpoolFailed:      {Action: EventStandbyAlertSpoolFailed, DefaultComponent: ComponentStandby, DefaultMessage: "Standby alert spool write failed"},
	EventStandbyConnectCounters:       {Action: EventStandbyConnectCounters, DefaultComponent: ComponentStandby, DefaultMessage: "Standby CONNECT counters"},
	EventStandbyAlertQueueOverflow:    {Action: EventStandbyAlertQueueOverflow, DefaultComponent: ComponentStandby, DefaultMessage: "Standby alert queue overflow"},
	EventStandbyConnectHistogram:      {Action: EventStandbyConnectHistogram, DefaultComponent: ComponentStandby, DefaultMessage: "Standby CONNECT calibration histogram"},
	EventStandbyProbeRound:            {Action: EventStandbyProbeRound, DefaultComponent: ComponentHFP, DefaultMessage: "SOCKS backend probe observation"},
	EventStandbyProbeDisagreement:     {Action: EventStandbyProbeDisagreement, DefaultComponent: ComponentHFP, DefaultMessage: "SOCKS probe and HFP disagree"},
	EventStandbyProbePreference:       {Action: EventStandbyProbePreference, DefaultComponent: ComponentHFP, DefaultMessage: "SOCKS probe changed preferred lane"},
	EventStandbyHFPPreference:         {Action: EventStandbyHFPPreference, DefaultComponent: ComponentHFP, DefaultMessage: "HFP observations changed preferred lane"},
	EventStandbyPrimaryFluctuation:    {Action: EventStandbyPrimaryFluctuation, DefaultComponent: ComponentHFP, DefaultMessage: "Primary switch experiencing connection fluctuation; engaging dual-phase boost with standby"},
	EventStandbyPrimaryStabilized:     {Action: EventStandbyPrimaryStabilized, DefaultComponent: ComponentHFP, DefaultMessage: "Primary switch stabilized; disengaging dual-phase boost"},
	EventStandbyNotifyStarted:         {Action: EventStandbyNotifyStarted, DefaultComponent: ComponentStandbyNotify, DefaultMessage: "Starting brktun standby notification worker"},
	EventStandbyNotifyFailed:          {Action: EventStandbyNotifyFailed, DefaultComponent: ComponentStandbyNotify, DefaultMessage: "Standby notification worker failed"},
	EventStandbyNotifyDeliveryFailed:  {Action: EventStandbyNotifyDeliveryFailed, DefaultComponent: ComponentStandbyNotify, DefaultMessage: "Standby alert delivery failed; will retry"},
	EventHFPStarted:                   {Action: EventHFPStarted, DefaultComponent: ComponentHFP, DefaultMessage: "Starting brktun HFP monitor"},
	EventHFPFailed:                    {Action: EventHFPFailed, DefaultComponent: ComponentHFP, DefaultMessage: "HFP worker failed"},
	EventHFPObservationCleanupFailed:  {Action: EventHFPObservationCleanupFailed, DefaultComponent: ComponentHFP, DefaultMessage: "Failed to remove HFP observation"},
	EventHFPLaneHealthy:               {Action: EventHFPLaneHealthy, DefaultComponent: ComponentHFP, DefaultMessage: "HFP lane healthy"},
	EventHFPLaneUnhealthy:             {Action: EventHFPLaneUnhealthy, DefaultComponent: ComponentHFP, DefaultMessage: "HFP lane unhealthy"},
	EventHFPProbeFailed:               {Action: EventHFPProbeFailed, DefaultComponent: ComponentHFP, DefaultMessage: "HFP observation failed"},
	EventKresdStarted:                 {Action: EventKresdStarted, DefaultComponent: ComponentKresd, DefaultMessage: "Kresd resolver started"},
	EventKresdListenerReady:           {Action: EventKresdListenerReady, DefaultComponent: ComponentKresd, DefaultMessage: "Kresd listener ready"},
	EventKresdLocalDNSReady:           {Action: EventKresdLocalDNSReady, DefaultComponent: ComponentKresd, DefaultMessage: "Kresd local DNS resolution verified"},
	EventKresdReady:                   {Action: EventKresdReady, DefaultComponent: ComponentKresd, DefaultMessage: "Kresd external DNS resolution verified"},
	EventKresdFailed:                  {Action: EventKresdFailed, DefaultComponent: ComponentKresd, DefaultMessage: "Kresd readiness check failed"},
	EventKresdExited:                  {Action: EventKresdExited, DefaultComponent: ComponentKresd, DefaultMessage: "Kresd resolver exited"},
	EventKresdRecoveryExhausted:       {Action: EventKresdRecoveryExhausted, DefaultComponent: ComponentKresd, DefaultMessage: "Kresd recovery attempts exhausted"},
	EventKresdTreeRestarted:           {Action: EventKresdTreeRestarted, DefaultComponent: ComponentKresd, DefaultMessage: "Kresd worker tree restarted"},
	EventKresdReverseZoneSkipped:      {Action: EventKresdReverseZoneSkipped, DefaultComponent: ComponentKresd, DefaultMessage: "Skipped local reverse zone derivation"},
	EventKresdLocalProbeFailed:        {Action: EventKresdLocalProbeFailed, DefaultComponent: ComponentKresd, DefaultMessage: "Local DNS probe failed"},
	EventKresdLocalProbeOk:            {Action: EventKresdLocalProbeOk, DefaultComponent: ComponentKresd, DefaultMessage: "Local DNS probe recovered"},
	EventDNSSECCanaryChecked:          {Action: EventDNSSECCanaryChecked, DefaultComponent: ComponentKresd, DefaultMessage: "DNSSEC validation canary checked"},
	EventDNSSECCanaryFailed:           {Action: EventDNSSECCanaryFailed, DefaultComponent: ComponentKresd, DefaultMessage: "DNSSEC validation canary failed"},
	EventDNSSECMLDSAProven:            {Action: EventDNSSECMLDSAProven, DefaultComponent: ComponentKresd, DefaultMessage: "ML-DSA-44 DNSSEC validation proven"},
	EventDNSSECMLDSACanaryOK:          {Action: EventDNSSECMLDSACanaryOK, DefaultComponent: ComponentKresd, DefaultMessage: "ML-DSA-44 DNSSEC canary succeeded"},
	EventDNSSECMLDSACanaryFailed:      {Action: EventDNSSECMLDSACanaryFailed, DefaultComponent: ComponentKresd, DefaultMessage: "ML-DSA-44 DNSSEC canary failed"},
	EventDNSSECMLDSACanaryUnchecked:   {Action: EventDNSSECMLDSACanaryUnchecked, DefaultComponent: ComponentKresd, DefaultMessage: "ML-DSA-44 DNSSEC canary unchecked"},
	EventDnsproxyStarted:              {Action: EventDnsproxyStarted, DefaultComponent: ComponentDnsproxy, DefaultMessage: "Dnsproxy resolver started"},
	EventDnsproxyListenerReady:        {Action: EventDnsproxyListenerReady, DefaultComponent: ComponentDnsproxy, DefaultMessage: "Dnsproxy listener ready"},
	EventDnsproxyLocalDNSReady:        {Action: EventDnsproxyLocalDNSReady, DefaultComponent: ComponentDnsproxy, DefaultMessage: "Dnsproxy local DNS resolution verified"},
	EventDnsproxyReady:                {Action: EventDnsproxyReady, DefaultComponent: ComponentDnsproxy, DefaultMessage: "Dnsproxy external DNS resolution verified"},
	EventDnsproxyFailed:               {Action: EventDnsproxyFailed, DefaultComponent: ComponentDnsproxy, DefaultMessage: "Dnsproxy readiness check failed"},
	EventDnsproxyExited:               {Action: EventDnsproxyExited, DefaultComponent: ComponentDnsproxy, DefaultMessage: "Dnsproxy resolver exited"},
	EventDnsproxyRecoveryExhausted:    {Action: EventDnsproxyRecoveryExhausted, DefaultComponent: ComponentDnsproxy, DefaultMessage: "Dnsproxy recovery attempts exhausted"},
	EventStubStarted:                  {Action: EventStubStarted, DefaultComponent: ComponentStub, DefaultMessage: "Stub DNS resolver started"},
	EventStubReady:                    {Action: EventStubReady, DefaultComponent: ComponentStub, DefaultMessage: "Stub DNS resolver ready"},
	EventStubFailed:                   {Action: EventStubFailed, DefaultComponent: ComponentStub, DefaultMessage: "Stub DNS resolver failed"},
	EventStubStopped:                  {Action: EventStubStopped, DefaultComponent: ComponentStub, DefaultMessage: "Stub DNS resolver stopped"},
	EventStubNetworkReady:             {Action: EventStubNetworkReady, DefaultComponent: ComponentStub, DefaultMessage: "Stub network interface ready"},
	EventStubUpstreamRetargeted:       {Action: EventStubUpstreamRetargeted, DefaultComponent: ComponentStub, DefaultMessage: "Stub upstream retargeted"},
	EventStubUpstreamRecovered:        {Action: EventStubUpstreamRecovered, DefaultComponent: ComponentStub, DefaultMessage: "Stub upstream recovered"},
	EventStubResolvInstalled:          {Action: EventStubResolvInstalled, DefaultComponent: ComponentStub, DefaultMessage: "Steered resolv.conf installed"},
	EventStubResolvUnchanged:          {Action: EventStubResolvUnchanged, DefaultComponent: ComponentStub, DefaultMessage: "Steered resolv.conf unchanged"},
	EventStubResolvLeaseBroken:        {Action: EventStubResolvLeaseBroken, DefaultComponent: ComponentStub, DefaultMessage: "Prior resolver lease broken before overwrite"},
	EventStubResolvLeaseChecked:       {Action: EventStubResolvLeaseChecked, DefaultComponent: ComponentStub, DefaultMessage: "Resolver lease checked"},
	EventStubResolvUnreadable:         {Action: EventStubResolvUnreadable, DefaultComponent: ComponentStub, DefaultMessage: "Resolver configuration file unreadable"},
	EventStubQueryCompleted:           {Action: EventStubQueryCompleted, DefaultComponent: ComponentStub, DefaultMessage: "Stub DNS query completed"},
	EventStubQueryFailed:              {Action: EventStubQueryFailed, DefaultComponent: ComponentStub, DefaultMessage: "Stub DNS query forwarding failed"},
	EventStubReplyFailed:              {Action: EventStubReplyFailed, DefaultComponent: ComponentStub, DefaultMessage: "Failed to write stub DNS reply"},
	EventStubReadFailed:               {Action: EventStubReadFailed, DefaultComponent: ComponentStub, DefaultMessage: "Stub UDP read failed"},
	EventStubAcceptFailed:             {Action: EventStubAcceptFailed, DefaultComponent: ComponentStub, DefaultMessage: "Stub TCP accept failed"},
	EventStubOverloaded:               {Action: EventStubOverloaded, DefaultComponent: ComponentStub, DefaultMessage: "Stub resolver connection dropped due to load limit"},
	EventStubOversized:                {Action: EventStubOversized, DefaultComponent: ComponentStub, DefaultMessage: "Stub TCP query exceeded maximum frame size"},
	EventStubCleanupFailed:            {Action: EventStubCleanupFailed, DefaultComponent: ComponentStub, DefaultMessage: "Stub cleanup failed"},
	EventLogLevelChanged:              {Action: EventLogLevelChanged, DefaultComponent: ComponentLogging, DefaultMessage: "Log level updated"},
	EventLogLevelWatchFailed:          {Action: EventLogLevelWatchFailed, DefaultComponent: ComponentLogging, DefaultMessage: "Failed to read log level control file"},
	EventLogLevelWatchRestored:        {Action: EventLogLevelWatchRestored, DefaultComponent: ComponentLogging, DefaultMessage: "Log level control file watch recovered"},
}

// ValidEventAction reports whether action is registered in the centralized catalog.
func ValidEventAction(action EventAction) bool {
	_, ok := eventCatalog[action]
	return ok
}

// LookupEvent returns the catalog specification for action, if registered.
func LookupEvent(action EventAction) (EventSpec, bool) {
	spec, ok := eventCatalog[action]
	return spec, ok
}

// AllEvents returns a deterministic slice of all registered event specifications.
func AllEvents() []EventSpec {
	out := make([]EventSpec, 0, len(eventCatalog))
	for _, spec := range eventCatalog {
		out = append(out, spec)
	}
	slices.SortFunc(out, func(a, b EventSpec) int {
		return cmp.Compare(a.Action, b.Action)
	})
	return out
}

// Record defines a structured log emission conforming to Logging Schema Contract v1.
type Record struct {
	Component       Component
	TargetComponent Component
	Action          EventAction
	Outcome         Outcome
	Status          Status
	Message         string
	Err             error
	ErrorType       ErrorType
	ErrorCode       string
	ErrorOrigin     string
	Security        bool
	OmitSource      bool
	Attrs           []slog.Attr
}

// Emit emits a validated structured log record at level using ctx and logger.
func Emit(ctx context.Context, logger *slog.Logger, level Level, rec Record) {
	EmitSkip(ctx, logger, level, 1, rec)
}

// EmitSkip emits a structured log record while unwinding skip additional caller frames.
func EmitSkip(ctx context.Context, logger *slog.Logger, level Level, skip int, rec Record) {
	if logger == nil {
		return
	}
	if !logger.Enabled(ctx, level) {
		return
	}
	skip = max(skip, 0)
	var pc uintptr
	handler := logger.Handler()
	if !rec.OmitSource && sourceEnabled(handler) {
		var pcs [1]uintptr
		runtime.Callers(2+skip, pcs[:])
		pc = pcs[0]
	}
	validated := normalizeRecord(rec)
	slogRec := buildSlogRecord(ctx, level, pc, validated)
	handleErr := handler.Handle(ctx, slogRec)
	// Sink write errors must never crash or recursively log.
	discardHandledError(handleErr)
}

var discardedSinkErrors atomic.Uint64

func discardHandledError(err error) {
	if err != nil {
		discardedSinkErrors.Add(1)
	}
}

type normalizedRecord struct {
	component       Component
	targetComponent Component
	action          EventAction
	outcome         Outcome
	status          Status
	message         string
	err             error
	errorType       ErrorType
	errorCode       string
	errorOrigin     string
	security        bool
	violation       string
	attrs           []slog.Attr
}

func normalizeRecord(rec Record) normalizedRecord {
	var violations []string
	action := rec.Action
	spec, knownAction := LookupEvent(action)
	if !knownAction {
		violations = append(violations, "unknown_event_action")
		action = EventControllerUnknownEvent
		spec = eventCatalog[action]
	}

	component := rec.Component
	if component == "" {
		component = spec.DefaultComponent
	}
	if !ValidComponent(component) {
		violations = append(violations, "invalid_component")
		component = ComponentController
	}

	target := rec.TargetComponent
	if target != "" {
		if !ValidComponent(target) {
			violations = append(violations, "invalid_target_component")
			target = ""
		} else if target == component {
			target = ""
		}
	}

	outcome := rec.Outcome
	if outcome != "" && !ValidOutcome(outcome) {
		violations = append(violations, "invalid_outcome")
		outcome = OutcomeUnknown
	}

	status := rec.Status
	if status != "" {
		if !ValidStatus(status) {
			violations = append(violations, "invalid_status")
			status = ""
		} else if redundantStatus(action, status) {
			status = ""
		}
	}

	msg := Redact(StripANSI(strings.TrimSpace(rec.Message)))
	if msg == "" {
		msg = spec.DefaultMessage
	}

	attrs, reservedErr := sanitizeExtraAttrs(rec.Attrs)
	if reservedErr {
		violations = append(violations, "reserved_field_rejected")
	}

	errType := rec.ErrorType
	if errType == "" && rec.Err != nil {
		errType = ClassifyError(rec.Err)
	}

	return normalizedRecord{
		component:       component,
		targetComponent: target,
		action:          action,
		outcome:         outcome,
		status:          status,
		message:         msg,
		err:             rec.Err,
		errorType:       errType,
		errorCode:       strings.TrimSpace(rec.ErrorCode),
		errorOrigin:     strings.TrimSpace(rec.ErrorOrigin),
		security:        rec.Security,
		violation:       strings.Join(violations, ","),
		attrs:           attrs,
	}
}

func redundantStatus(action EventAction, status Status) bool {
	s := string(action)
	return strings.HasSuffix(s, "."+string(status))
}

func sanitizeExtraAttrs(attrs []slog.Attr) ([]slog.Attr, bool) {
	if len(attrs) == 0 {
		return nil, false
	}
	out := make([]slog.Attr, 0, len(attrs))
	seen := make(map[string]struct{}, len(attrs))
	reservedHit := false
	for _, attr := range attrs {
		attr, ok := sanitizeAttr(attr)
		if !ok {
			continue
		}
		key := ToSnakeCase(attr.Key)
		if isReservedTopLevelKey(key) || key == "target" || key == "security" || key == "schema_violation" {
			reservedHit = true
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		attr.Key = key
		out = append(out, attr)
	}
	return out, reservedHit
}

func sanitizeAttr(attr slog.Attr) (slog.Attr, bool) {
	if attr.Key == "" {
		return slog.Attr{}, false
	}
	if attr.Value.Kind() == slog.KindGroup {
		children := attr.Value.Group()
		cleaned := make([]slog.Attr, 0, len(children))
		seen := make(map[string]struct{}, len(children))
		for _, child := range children {
			c, ok := sanitizeAttr(child)
			if !ok {
				continue
			}
			k := ToSnakeCase(c.Key)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			c.Key = k
			cleaned = append(cleaned, c)
		}
		if len(cleaned) == 0 {
			return slog.Attr{}, false
		}
		return slog.Attr{Key: ToSnakeCase(attr.Key), Value: slog.GroupValue(cleaned...)}, true
	}
	if attr.Value.Kind() == slog.KindString {
		attr.Value = slog.StringValue(Redact(StripANSI(attr.Value.String())))
	} else if attr.Value.Kind() == slog.KindAny {
		if err, ok := attr.Value.Any().(error); ok {
			attr.Value = slog.StringValue(SanitizeErrorMessage(err.Error()))
		}
	}
	return attr, true
}

func buildSlogRecord(ctx context.Context, level Level, pc uintptr, n normalizedRecord) slog.Record {
	r := slog.NewRecord(time.Now().UTC(), level, n.message, pc)

	eventAttrs := make([]slog.Attr, 0, 3)
	eventAttrs = append(eventAttrs, slog.String("action", string(n.action)))
	if n.outcome != "" {
		eventAttrs = append(eventAttrs, slog.String("outcome", string(n.outcome)))
	}
	if n.status != "" {
		eventAttrs = append(eventAttrs, slog.String("status", string(n.status)))
	}

	topAttrs := make([]slog.Attr, 0, 8+len(n.attrs))
	topAttrs = append(topAttrs,
		slog.String("component", string(n.component)),
		slog.Attr{Key: "event", Value: slog.GroupValue(eventAttrs...)},
	)

	if n.targetComponent != "" {
		topAttrs = append(topAttrs, slog.Group("target", slog.String("component", string(n.targetComponent))))
	}

	if errAttr, ok := buildErrorAttr(n); ok {
		topAttrs = append(topAttrs, errAttr)
	}

	if n.security {
		topAttrs = append(topAttrs, slog.Bool("security", true))
	}
	if opID := OperationID(ctx); opID != "" {
		topAttrs = append(topAttrs, slog.String("operation_id", opID))
	}
	if recID := ReconcileID(ctx); recID != "" {
		topAttrs = append(topAttrs, slog.String("reconcile_id", recID))
	}
	traceID, spanID := TraceContext(ctx)
	if traceID != "" {
		topAttrs = append(topAttrs, slog.Group("trace", slog.String("id", traceID)))
	}
	if spanID != "" {
		topAttrs = append(topAttrs, slog.Group("span", slog.String("id", spanID)))
	}
	if n.violation != "" {
		topAttrs = append(topAttrs, slog.String("schema_violation", n.violation))
	}
	topAttrs = append(topAttrs, n.attrs...)
	r.AddAttrs(topAttrs...)
	return r
}

func buildErrorAttr(n normalizedRecord) (slog.Attr, bool) {
	if n.err == nil && n.errorType == "" && n.errorCode == "" && n.errorOrigin == "" {
		return slog.Attr{}, false
	}
	errAttrs := make([]slog.Attr, 0, 4)
	if n.errorType != "" {
		errAttrs = append(errAttrs, slog.String("type", string(n.errorType)))
	}
	if n.errorCode != "" {
		errAttrs = append(errAttrs, slog.String("code", n.errorCode))
	}
	if n.err != nil {
		msg := SanitizeErrorMessage(n.err.Error())
		if msg != "" {
			errAttrs = append(errAttrs, slog.String("message", msg))
		}
	}
	if n.errorOrigin != "" {
		errAttrs = append(errAttrs, slog.String("origin", Redact(StripANSI(n.errorOrigin))))
	}
	if len(errAttrs) == 0 {
		return slog.Attr{}, false
	}
	return slog.Attr{Key: "error", Value: slog.GroupValue(errAttrs...)}, true
}

var compactSourcePattern = regexp.MustCompile(`^[^/\\:]+\.go:[1-9][0-9]*$`)

var (
	errTrailingTokens       = errors.New("trailing tokens after JSON object")
	errExpectedJSONObject   = errors.New("expected JSON object")
	errMissingObjectClose   = errors.New("missing closing brace")
	errDecodeValue          = errors.New("decode value")
	errNestedObject         = errors.New("nested object")
	errMissingRequiredTime  = errors.New("missing required field time")
	errInvalidTime          = errors.New("invalid time")
	errMissingRequiredLevel = errors.New("missing required field level")
	errLevelNotString       = errors.New("level must be string")
	errInvalidLevel         = errors.New("invalid level")
	errMissingRequiredMsg   = errors.New("missing required field msg")
	errMissingRequiredComp  = errors.New("missing required field component")
	errMissingRequiredEvent = errors.New("missing required field event")
	errEventNotJSONObject   = errors.New("event must be JSON object")
	errErrorNotJSONObject   = errors.New("error must be JSON object")
	errInvalidErrorField    = errors.New("error field must be string")
	errSchemaViolation      = errors.New("schema_violation diagnostic field is not valid v1 output")
	errProcessOutputSource  = errors.New("process.output must not include source")
)

// ValidateJSONLine validates one NDJSON log record against Logging Schema Contract v1.
func ValidateJSONLine(line []byte) error {
	trimmed := bytes.TrimSuffix(line, []byte{'\n'})
	trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})
	if len(trimmed) == 0 {
		return errors.New("empty log line")
	}
	if bytes.IndexByte(trimmed, '\n') >= 0 || bytes.IndexByte(trimmed, '\r') >= 0 {
		return errors.New("log record spans multiple lines")
	}
	if !utf8.Valid(trimmed) {
		return errors.New("log record is not valid UTF-8")
	}
	if bytes.Contains(trimmed, []byte{0x1b}) || bytes.Contains(bytes.ToLower(trimmed), []byte(`\u001b`)) {
		return errors.New("log record contains ANSI escape sequences")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	fields, err := decodeStrictJSONObject(dec)
	if err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errTrailingTokens
	}
	return validateSchemaFields(fields)
}

func decodeStrictJSONObject(dec *json.Decoder) (map[string]json.RawMessage, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("read object open: %w", err)
	}
	if tok != json.Delim('{') {
		return nil, fmt.Errorf("%w, got %T", errExpectedJSONObject, tok)
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("read object key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("unexpected JSON key token %T", keyTok)
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("%w for %q: %w", errDecodeValue, key, err)
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return nil, fmt.Errorf("null value emitted for %q", key)
		}
		trimmedVal := bytes.TrimSpace(raw)
		if bytes.HasPrefix(trimmedVal, []byte("{")) {
			subDec := json.NewDecoder(bytes.NewReader(trimmedVal))
			subDec.UseNumber()
			subFields, err := decodeStrictJSONObject(subDec)
			if err != nil {
				return nil, fmt.Errorf("%w %q: %w", errNestedObject, key, err)
			}
			if len(subFields) == 0 {
				return nil, fmt.Errorf("empty nested object %q", key)
			}
		}
		fields[key] = raw
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return nil, errMissingObjectClose
	}
	return fields, nil
}

func validateSchemaFields(fields map[string]json.RawMessage) error {
	timeRaw, ok := fields["time"]
	if !ok {
		return errMissingRequiredTime
	}
	var timeStr string
	if err := json.Unmarshal(timeRaw, &timeStr); err != nil || !strings.HasSuffix(timeStr, "Z") {
		return fmt.Errorf("time must be UTC RFC3339Nano ending in Z, got %s", string(timeRaw))
	}
	if _, err := time.Parse(time.RFC3339Nano, timeStr); err != nil {
		return fmt.Errorf("%w %q: %w", errInvalidTime, timeStr, err)
	}

	levelRaw, ok := fields["level"]
	if !ok {
		return errMissingRequiredLevel
	}
	var levelStr string
	if err := json.Unmarshal(levelRaw, &levelStr); err != nil {
		return fmt.Errorf("%w: %w", errLevelNotString, err)
	}
	switch levelStr {
	case LevelNameDebug, LevelNameInfo, LevelNameWarn, LevelNameError:
	default:
		return fmt.Errorf("%w %q", errInvalidLevel, levelStr)
	}

	msgRaw, ok := fields["msg"]
	if !ok {
		return errMissingRequiredMsg
	}
	var msgStr string
	if err := json.Unmarshal(msgRaw, &msgStr); err != nil || strings.TrimSpace(msgStr) == "" {
		return errors.New("msg must be a non-empty string")
	}

	compRaw, ok := fields["component"]
	if !ok {
		return errMissingRequiredComp
	}
	var compStr string
	if err := json.Unmarshal(compRaw, &compStr); err != nil || !ValidComponent(Component(compStr)) {
		return fmt.Errorf("invalid component %s", string(compRaw))
	}

	if _, hasViolation := fields["schema_violation"]; hasViolation {
		return errSchemaViolation
	}
	if errorRaw, hasError := fields["error"]; hasError {
		if err := validateErrorGroup(errorRaw); err != nil {
			return err
		}
	}

	sourceRaw, hasSource := fields["source"]
	if hasSource {
		var sourceStr string
		if err := json.Unmarshal(sourceRaw, &sourceStr); err != nil || !compactSourcePattern.MatchString(sourceStr) {
			return fmt.Errorf("invalid compact source %s", string(sourceRaw))
		}
	}

	eventRaw, ok := fields["event"]
	if !ok {
		return errMissingRequiredEvent
	}
	return validateEventGroup(eventRaw, hasSource)
}

func validateErrorGroup(raw json.RawMessage) error {
	if !bytes.HasPrefix(raw, []byte("{")) {
		return errErrorNotJSONObject
	}
	var fields struct {
		Type    string `json:"type"`
		Code    string `json:"code"`
		Message string `json:"message"`
		Origin  string `json:"origin"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fmt.Errorf("%w: %w", errInvalidErrorField, err)
	}
	return nil
}

func validateEventGroup(raw json.RawMessage, hasSource bool) error {
	var eventObj struct {
		Action  string `json:"action"`
		Outcome string `json:"outcome"`
		Status  string `json:"status"`
	}
	if err := json.Unmarshal(raw, &eventObj); err != nil {
		return fmt.Errorf("%w: %w", errEventNotJSONObject, err)
	}
	if !ValidEventAction(EventAction(eventObj.Action)) {
		return fmt.Errorf("unknown event.action %q", eventObj.Action)
	}
	if EventAction(eventObj.Action) == EventProcessOutput && hasSource {
		return errProcessOutputSource
	}
	if eventObj.Outcome != "" && !ValidOutcome(Outcome(eventObj.Outcome)) {
		return fmt.Errorf("invalid event.outcome %q", eventObj.Outcome)
	}
	if eventObj.Status != "" && !ValidStatus(Status(eventObj.Status)) {
		return fmt.Errorf("invalid event.status %q", eventObj.Status)
	}
	return nil
}
