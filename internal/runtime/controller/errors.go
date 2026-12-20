package controller

import (
	"errors"
	"fmt"
)

var (
	// ErrNilRegistrationContext is returned when ObserveRegistration is called with a nil context.
	ErrNilRegistrationContext = errors.New("nil registration observation context")

	errControllerDependenciesIncomplete     = errors.New("runtime controller dependencies are incomplete")
	errWARPDependenciesNotAllowed           = errors.New("runtime controller: WARP dependencies are not allowed")
	errNilStartupControlContext             = errors.New("nil startup control context")
	errNilStartupReadinessContext           = errors.New("nil startup readiness context")
	errWarpExitedBeforeControlReady         = errors.New("warp-svc exited before control readiness")
	errWarpExitedBeforeStartupReady         = errors.New("warp-svc exited before startup readiness")
	errWarpControlReadinessTimeout          = errors.New("WARP control readiness timeout")
	errWarpStartupReadinessTimeout          = errors.New("WARP startup readiness timeout")
	errObserveRegistration                  = errors.New("observe registration")
	errStartGOST                            = errors.New("start GOST")
	errStartKresd                           = errors.New("start Kresd")
	errPrepareStubResolver                  = errors.New("prepare stub resolver")
	errStartStubResolver                    = errors.New("start stub resolver")
	errSteerStubResolver                    = errors.New("steer stub resolver")
	errApplyFailClosedEgressPolicy          = errors.New("apply fail-closed egress policy")
	errDataPlaneReadiness                   = errors.New("WARP data-plane readiness")
	errReadWarpStatus                       = errors.New("read WARP status")
	errConnectPersistedRegistration         = errors.New("connect persisted WARP registration")
	errWarpControlReadinessAfterRecovery    = errors.New("WARP control readiness after recovery")
	errWarpReadinessAfterRecovery           = errors.New("WARP readiness after recovery")
	errReapplyFailClosedEgressAfterRecovery = errors.New("reapply fail-closed egress policy after WARP recovery")
	errExplicitWarpModeFailed               = errors.New("set explicit WARP_MODE")
	errWarpTunnelProtocolFailed             = errors.New("set WARP_TUNNEL_PROTOCOL")
	errStrictEgressPolicyVerifierRequired   = errors.New("strict egress policy verifier is required")
	errGostProxyDataPlaneProbeRequired      = errors.New("GOST proxy data-plane probe is required")
	errNilDBusBoundary                      = errors.New("recovered D-Bus starter returned nil boundary")
	errNilWarpServiceBoundary               = errors.New("nil boundary")
	errResolverRecoveryNilBoundary          = errors.New("resolver recovery returned nil boundary")
	errNilDBusCleanupContext                = errors.New("nil D-Bus cleanup context")
	errDBusAlreadyUsable                    = errors.New("system bus is already usable")
	errInspectStaleDBusPath                 = errors.New("inspect stale D-Bus path")
	errRefuseRemoveDBusDirectory            = errors.New("refusing to remove D-Bus directory")
	errStatRegistrationFile                 = errors.New("stat registration file")
	errStatMDMFile                          = errors.New("stat MDM file")
	errNilStatusReader                      = errors.New("nil status reader")
	errBringUpWireGuard                     = errors.New("bring up WireGuard interface")
	errWireGuardDataPlaneProbe              = errors.New("WireGuard data-plane probe")
	errProbeStatusUnavailable               = errors.New("probe status unavailable")
)

type gostProxyProbeError struct {
	attempts int
	err      error
}

func (e *gostProxyProbeError) Error() string {
	return fmt.Sprintf("GOST proxy probe failed after %d attempts: %v", e.attempts, e.err)
}

func (e *gostProxyProbeError) Unwrap() error {
	return e.err
}
