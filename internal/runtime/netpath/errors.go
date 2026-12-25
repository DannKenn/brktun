//go:build linux

package netpath

import (
	"errors"
	"fmt"

	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

var (
	errNilContext           = errors.New("nil context")
	errNilRouteContext      = errors.New("nil route context")
	errApplyRoute           = errors.New("apply route")
	errChmodTransportState  = errors.New("chmod transport state")
	errCommitTransportState = errors.New("commit transport state")

	errLoadEgressPolicy        = errors.New("load fail-closed egress policy")
	errReadBaseEgressPolicy    = errors.New("read base egress policy")
	errRenderLocalEgressPolicy = errors.New("render local egress policy")
	errStageLocalEgressPolicy  = errors.New("stage local egress policy")
	errInstallEgressPolicy     = errors.New("egress-policy-install failed")
	// ErrListEgressPolicyTable is returned when listing the live egress nftables table fails.
	ErrListEgressPolicyTable = errListEgressPolicyTable
	// ErrStrictPolicyInvalid is returned when a live egress table fails strict-policy verification.
	ErrStrictPolicyInvalid = errors.New("loaded table is not the strict policy")
	// ErrWGUnexpectedTableContent is returned when a live WG-only/deny-all listing has unexpected content before the table.
	ErrWGUnexpectedTableContent = errWGUnexpectedTableContent
	// ErrResolvePolicySymlink is returned when resolving a symlinked policy path fails.
	ErrResolvePolicySymlink = errors.New("resolve policy symlink")

	errInspectPolicyFile             = errors.New("inspect policy file")
	errInspectPolicyParent           = errors.New("inspect policy parent")
	errPolicyOwnerUnavailable        = errors.New("owner unavailable")
	errPolicyFileWritable            = errors.New("group/other-writable files are not operator-owned provenance")
	errPolicyFileNotRootOwned        = errors.New("file is not root-owned")
	errPolicyParentSymlink           = errors.New("parent is a symlink")
	errPolicyParentNotRootOwned      = errors.New("parent is not root-owned")
	errPolicyParentWritable          = errors.New("parent is group/other-writable without sticky bit")
	errListEgressPolicyTable         = errors.New("list egress policy table failed")
	errStrictPolicyMissingMarker     = fmt.Errorf("%w: missing marker", ErrStrictPolicyInvalid)
	errStrictPolicyBootstrapAllowed  = fmt.Errorf("%w: bootstrap DNS access still allowed", ErrStrictPolicyInvalid)
	errStrictPolicyNoDropEnforcement = fmt.Errorf("%w: no drop enforcement", ErrStrictPolicyInvalid)
	errStrictPolicyWrongRuleOrder    = fmt.Errorf("%w: wrong rule order", ErrStrictPolicyInvalid)

	errWGInputNoDropNew         = errors.New("input chain does not drop new connections arriving through the tunnel")
	errWGInputNoTerminalDrop    = errors.New("input chain has no counted terminal drop")
	errWGInputPeerCount         = errors.New("input chain peer ingress rule count invalid")
	errWGInputServiceCount      = errors.New("input chain lacks or repeats a published-service accept")
	errWGInputMissingNDP        = errors.New("input chain lacks the IPv6 neighbour-discovery accept for the IPv6 peer")
	errWGInputUnexpectedNDP     = errors.New("input chain has a neighbour-discovery accept without an IPv6 peer")
	errWGInputMirrorMismatch    = errors.New("input chain peer ingress rule does not mirror the output peer rule")
	errWGInputNDPDevice         = errors.New("input chain neighbour-discovery accept is not on the underlay device")
	errWGInputUnexpectedRule    = errors.New("input chain has an unexpected rule")
	errWGOutputTerminalDropLast = errors.New("terminal drop is not the last output rule")
	errWGOutputNoTerminalDrop   = errors.New("output chain has no terminal drop")
	errWGOutputUnexpectedRule   = errors.New("output chain has an unexpected rule")
	errWGOutputNoLoopback       = errors.New("output chain lacks the loopback accept")
	errWGOutputNoStatusReject   = errors.New("output chain lets proxy children reach the local status listener")
	errWGOutputNoWG0            = errors.New("output chain lacks the wg0 accept")
	errWGOutputNoReply          = errors.New("output chain lacks the inbound-reply accept")
	errWGOutputNoV6Drop         = errors.New("output chain lacks the explicit IPv6 drop")
	errWGOutputPeerCount        = errors.New("output chain peer rule count invalid")
	errWGOutputMissingNDP       = errors.New("IPv6 peer rule lacks its on-link neighbour-discovery companion")
	errWGOutputUnexpectedNDP    = errors.New("neighbour-discovery accept present without an IPv6 peer")
	errWGUnexpectedTableContent = errors.New("unexpected listing content before table")
	errWGChainMissing           = errors.New("chain is missing or not hooked")
	errWGChainPolicy            = errors.New("chain policy mismatch")
)

type nftExitError struct {
	component string
	class     supervisor.ExitClass
	code      int
	detail    string
}

func (e *nftExitError) Error() string {
	return fmt.Sprintf("%s failed: %s (code %d: %s)", e.component, e.class, e.code, e.detail)
}

func (e *nftExitError) Is(target error) bool {
	return target == errInstallEgressPolicy && e.component == "egress-policy-install"
}

// PolicyProvenanceError reports an operator-provenance violation for a policy
// file or one of its parent directories, preserving the offending path.
type PolicyProvenanceError struct {
	Path    string
	err     error
	message string
}

func (e *PolicyProvenanceError) Error() string { return e.message }
func (e *PolicyProvenanceError) Unwrap() error { return e.err }
