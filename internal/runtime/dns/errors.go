package dns

import (
	"errors"
	"fmt"
	"strings"

	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

var (
	errKresdNotStarted               = errors.New("Kresd is not started")
	errEnableKresdWorkerLog          = errors.New("enable Kresd worker log")
	errEnableSupervisorLogCapture    = errors.New("enable supervisor log capture")
	errReadSupervisorTemplate        = errors.New("read supervisor template")
	errWriteSupervisorTemplate       = errors.New("write supervisor template")
	errStartKresd                    = errors.New("start Kresd")
	errAdaptKresdConfig              = errors.New("adapt Kresd config")
	errCreateRuntimeKresdConfig      = errors.New("create runtime Kresd config")
	errKresdListenerReadinessTimeout = errors.New("Kresd listener readiness timeout")
	errNilDNSReadinessContext        = errors.New("nil DNS readiness context")
	errStopKresd                     = errors.New("stop Kresd")
	errInvalidDNSQueryName           = errors.New("invalid DNS query name")
	errDNSQueryTooLarge              = errors.New("DNS query is too large")
	errDnsproxyNotAlive              = errors.New("dnsproxy process is not alive")
	errAdaptDnsproxyConfig           = errors.New("adapt dnsproxy config")
	errStartDnsproxy                 = errors.New("start dnsproxy")
	errStopDnsproxy                  = errors.New("stop dnsproxy")
	errDnsproxyReadiness             = errors.New("dnsproxy readiness")
	errBuildDoHRequest               = errors.New("build DoH request")
	errInvalidDoHDNSResponse         = errors.New("invalid DoH DNS response")
	errInvalidMLDSAProofQueryName    = errors.New("invalid ML-DSA proof query name")
	errDialCanaryDNSUDP              = errors.New("dial canary DNS UDP")
	errReadCanaryDNSUDPResponse      = errors.New("read canary DNS UDP response")
	errMLDSAProofUDP                 = errors.New("ML-DSA proof UDP")
	errMLDSAProofTCPFallback         = errors.New("TCP fallback")
	errStubOwnListenAddress          = errors.New("stub resolver upstream is its own listen address")
	errNoStubUpstreams               = errors.New("no stub upstreams configured")
	errForwardStubQuery              = errors.New("forward stub query")
	errInspectStubInterface          = errors.New("inspect stub interface")
	errCreateStubInterface           = errors.New("create stub interface")
	errInspectStubAddress            = errors.New("inspect stub address")
	errAssignStubAddress             = errors.New("assign stub address")
	errBringStubInterfaceUp          = errors.New("bring stub interface up")
	errStubDeviceMissing             = errors.New("stub command: device does not exist")
	errStubInterfaceMissing          = errors.New("stub command: cannot find device")
	errStubAlreadyExists             = errors.New("stub command: object already exists")
)

type dnsEarlyExitError struct {
	component string
	exit      supervisor.Exit
	message   string
}

func newDNSEarlyExitError(component string, exit supervisor.Exit) error {
	msg := fmt.Sprintf("%s exited before listener readiness: class=%s code=%d", component, exit.Class, exit.Code)
	if exit.Signal != 0 {
		msg += fmt.Sprintf(" signal=%s", exit.Signal)
	}
	for _, out := range []struct{ name, text string }{{"stderr", exit.Stderr}, {"stdout", exit.Stdout}} {
		tail := strings.TrimSpace(out.text)
		if tail != "" {
			msg += fmt.Sprintf(" %s=%q", out.name, tail)
		}
	}
	if exit.Err != nil {
		msg = fmt.Sprintf("%s: %v", msg, exit.Err)
	}
	return &dnsEarlyExitError{component: component, exit: exit, message: msg}
}

func (e *dnsEarlyExitError) String() string { return e.message }
func (e *dnsEarlyExitError) Error() string  { return e.message }
func (e *dnsEarlyExitError) Unwrap() error  { return e.exit.Err }

type resolverLeaseBrokenError struct {
	held   string
	found  string
	target string
}

func (e *resolverLeaseBrokenError) Error() string {
	return fmt.Sprintf(
		"resolver lease broken: held %s, found %s in %q (an external writer replaced the steered file)",
		e.held, e.found, e.target,
	)
}

type stubProbeRcodeError struct {
	rcode int
}

func (e *stubProbeRcodeError) Error() string {
	return fmt.Sprintf("probe stub resolver: upstream rcode=%d", e.rcode)
}

type stubCommandError struct {
	component string
	exit      supervisor.Exit
	causes    []error
}

// newStubCommandError classifies iproute2 output once, where the external
// process result enters the program. Callers then branch on sentinel identity
// with errors.Is instead of matching formatted error text, which breaks once
// the error is wrapped.
func newStubCommandError(component string, exit supervisor.Exit) *stubCommandError {
	e := &stubCommandError{component: component, exit: exit}
	output := exit.Stdout + "\n" + exit.Stderr
	if strings.Contains(output, "does not exist") {
		e.causes = append(e.causes, errStubDeviceMissing)
	}
	if strings.Contains(output, "Cannot find device") {
		e.causes = append(e.causes, errStubInterfaceMissing)
	}
	if strings.Contains(output, "exists") {
		e.causes = append(e.causes, errStubAlreadyExists)
	}
	return e
}

func (e *stubCommandError) Error() string {
	return fmt.Sprintf("%s failed: %s (stdout=%q stderr=%q)", e.component, e.exit.Class, e.exit.Stdout, e.exit.Stderr)
}

func (e *stubCommandError) Unwrap() []error {
	causes := make([]error, 0, len(e.causes)+1)
	if e.exit.Err != nil {
		causes = append(causes, e.exit.Err)
	}
	return append(causes, e.causes...)
}
