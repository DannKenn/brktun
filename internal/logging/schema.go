package logging

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"strings"
	"syscall"
)

// Component identifies an originating application subsystem or managed service.
type Component string

const (
	ComponentGateway       Component = "gateway"
	ComponentController    Component = "controller"
	ComponentWarp          Component = "warp"
	ComponentWireGuard     Component = "wireguard"
	ComponentEgress        Component = "egress"
	ComponentStub          Component = "stub"
	ComponentKresd         Component = "kresd"
	ComponentDnsproxy      Component = "dnsproxy"
	ComponentGost          Component = "gost"
	ComponentHev           Component = "hev"
	ComponentHFP           Component = "hfp"
	ComponentStandby       Component = "standby"
	ComponentStandbyNotify Component = "standby_notify"
	ComponentDBus          Component = "dbus"
	ComponentLogging       Component = "logging"
)

var validComponents = map[Component]struct{}{
	ComponentGateway:       {},
	ComponentController:    {},
	ComponentWarp:          {},
	ComponentWireGuard:     {},
	ComponentEgress:        {},
	ComponentStub:          {},
	ComponentKresd:         {},
	ComponentDnsproxy:      {},
	ComponentGost:          {},
	ComponentHev:           {},
	ComponentHFP:           {},
	ComponentStandby:       {},
	ComponentStandbyNotify: {},
	ComponentDBus:          {},
	ComponentLogging:       {},
}

// ValidComponent reports whether c is a canonical application component.
func ValidComponent(c Component) bool {
	_, ok := validComponents[c]
	return ok
}

// NormalizeProcessComponent maps a subprocess or helper name to its canonical
// service component while preserving a sanitized process name for attribution.
func NormalizeProcessComponent(raw string) (Component, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ComponentController, "process"
	}
	lower := strings.ToLower(trimmed)
	if lower == "warp-svc" || lower == "warp-cli" || lower == string(ComponentWarp) {
		return ComponentWarp, trimmed
	}
	if lower == string(ComponentGost) {
		return ComponentGost, trimmed
	}
	if lower == string(ComponentHev) || lower == "hev-socks5-server" {
		return ComponentHev, trimmed
	}
	if lower == string(ComponentKresd) || lower == "mldsa-capability" {
		return ComponentKresd, trimmed
	}
	if lower == string(ComponentDnsproxy) {
		return ComponentDnsproxy, trimmed
	}
	if lower == "dbus-daemon" || lower == "dbus-cleanup" || lower == string(ComponentDBus) {
		return ComponentDBus, trimmed
	}
	if lower == string(ComponentWireGuard) {
		return ComponentWireGuard, trimmed
	}
	if lower == string(ComponentEgress) || strings.HasPrefix(lower, "egress-policy-") || lower == "route" {
		return ComponentEgress, trimmed
	}
	if lower == string(ComponentStub) || lower == "stub-resolver" || strings.HasPrefix(lower, "stub-") {
		return ComponentStub, trimmed
	}
	if lower == string(ComponentGateway) || lower == "readiness" || lower == "version-probe" {
		return ComponentGateway, trimmed
	}
	if lower == string(ComponentLogging) {
		return ComponentLogging, trimmed
	}
	return ComponentController, trimmed
}

// Outcome classifies the semantic result of an operation.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeFailure Outcome = "failure"
	OutcomeUnknown Outcome = "unknown"
)

// ValidOutcome reports whether o is a supported event.outcome value.
func ValidOutcome(o Outcome) bool {
	switch o {
	case OutcomeSuccess, OutcomeFailure, OutcomeUnknown:
		return true
	default:
		return false
	}
}

// Status provides optional additional semantic context for an event.
type Status string

const (
	StatusApplied   Status = "applied"
	StatusUnchanged Status = "unchanged"
	StatusSkipped   Status = "skipped"
	StatusPartial   Status = "partial"
)

// ValidStatus reports whether s is a supported event.status value.
func ValidStatus(s Status) bool {
	switch s {
	case StatusApplied, StatusUnchanged, StatusSkipped, StatusPartial:
		return true
	default:
		return false
	}
}

// ErrorType is a stable, low-cardinality error classification.
type ErrorType string

const (
	ErrTypeTimeout            ErrorType = "timeout"
	ErrTypeCanceled           ErrorType = "canceled"
	ErrTypePermissionDenied   ErrorType = "permission_denied"
	ErrTypeConnectionRefused  ErrorType = "connection_refused"
	ErrTypeNetworkUnreachable ErrorType = "network_unreachable"
	ErrTypeNotFound           ErrorType = "not_found"
	ErrTypeInvalidConfig      ErrorType = "invalid_configuration"
	ErrTypeUnexpectedEOF      ErrorType = "unexpected_eof"
	ErrTypeSecurityViolation  ErrorType = "security_violation"
	ErrTypeProcessExit        ErrorType = "process_exit"
)

// ClassifyError derives a stable ErrorType from err using idiomatic Go error
// inspection (errors.Is / errors.As). Unclassified errors return "".
func ClassifyError(err error) ErrorType {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrTypeTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrTypeTimeout
	}
	if errors.Is(err, context.Canceled) {
		return ErrTypeCanceled
	}
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return ErrTypePermissionDenied
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return ErrTypeConnectionRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return ErrTypeNetworkUnreachable
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
		return ErrTypeNotFound
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTypeUnexpectedEOF
	}
	return ""
}

const keyService = "service"

// Reserved top-level keys defined by Logging Schema Contract v1.
var reservedTopLevelKeys = map[string]struct{}{
	"time":         {},
	"level":        {},
	"source":       {},
	"msg":          {},
	"component":    {},
	"event":        {},
	"error":        {},
	"operation_id": {},
	"reconcile_id": {},
	"trace":        {},
	"span":         {},
	keyService:     {},
}

func isReservedTopLevelKey(key string) bool {
	_, ok := reservedTopLevelKeys[key]
	return ok
}

type ctxKey uint8

const (
	ctxKeyOperationID ctxKey = iota + 1
	ctxKeyReconcileID
	ctxKeyTraceContext
)

type traceContext struct {
	traceID string
	spanID  string
}

// WithOperationID attaches a correlation identifier for an operation scope.
func WithOperationID(ctx context.Context, id string) context.Context {
	if ctx == nil || strings.TrimSpace(id) == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyOperationID, strings.TrimSpace(id))
}

// OperationID returns the operation correlation identifier from ctx, if any.
func OperationID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(ctxKeyOperationID).(string)
	return id
}

// WithReconcileID attaches a correlation identifier for a reconciliation tick.
func WithReconcileID(ctx context.Context, id string) context.Context {
	if ctx == nil || strings.TrimSpace(id) == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyReconcileID, strings.TrimSpace(id))
}

// ReconcileID returns the reconciliation correlation identifier from ctx, if any.
func ReconcileID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(ctxKeyReconcileID).(string)
	return id
}

// WithTraceContext attaches genuine distributed trace and span identifiers.
func WithTraceContext(ctx context.Context, traceID, spanID string) context.Context {
	if ctx == nil {
		return ctx
	}
	tid := strings.TrimSpace(traceID)
	sid := strings.TrimSpace(spanID)
	if tid == "" && sid == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyTraceContext, traceContext{traceID: tid, spanID: sid})
}

// TraceContext returns genuine trace and span identifiers from ctx, if present.
func TraceContext(ctx context.Context) (traceID, spanID string) {
	if ctx == nil {
		return "", ""
	}
	tc, _ := ctx.Value(ctxKeyTraceContext).(traceContext)
	return tc.traceID, tc.spanID
}

// NewCorrelationID generates a 16-character hex correlation identifier.
func NewCorrelationID() string {
	var raw [8]byte
	// crypto/rand.Read guarantees a full read and crashes on the exceptional
	// system-randomness failure; it never returns an error.
	rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}
