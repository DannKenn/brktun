package registration

import "errors"

// ErrCorruptRegistration is returned when persisted registration data exists
// but cannot be used. The runtime must surface this state and never delete or
// silently reinterpret the file as a fresh registration.
var ErrCorruptRegistration = errors.New("corrupt WARP registration")

// Inputs describes persistent WARP registration files and configuration.
type Inputs struct {
	RegJSONExists         bool
	RegJSONCorrupt        bool
	MDMXMLExists          bool
	RegisterWhenMDMExists bool
	LicenseConfigured     bool
}

type Action uint8

const (
	Skip Action = iota
	Register
	RegisterLicense
)

func (a Action) String() string {
	switch a {
	case Skip:
		return "skip"
	case Register:
		return "register"
	case RegisterLicense:
		return "register-license"
	default:
		return "unknown"
	}
}

type Decision struct {
	Actions []Action
	Reason  string
	Err     error
}

// Decide preserves the shell registration contract. Connection is evaluated by
// the separate internal/connection package. Corrupt persisted state is a
// distinct terminal decision: callers must report it instead of deleting or
// automatically replacing user state.
func Decide(in Inputs) Decision {
	if in.RegJSONCorrupt {
		return Decision{Reason: "registration state is corrupt", Err: ErrCorruptRegistration}
	}
	if in.RegJSONExists {
		return Decision{Actions: []Action{Skip}, Reason: "registration already exists"}
	}
	if in.MDMXMLExists && !in.RegisterWhenMDMExists {
		return Decision{Actions: []Action{Skip}, Reason: "managed registration present"}
	}
	actions := []Action{Register}
	if in.LicenseConfigured {
		actions = append(actions, RegisterLicense)
	}
	return Decision{Actions: actions, Reason: "registration required"}
}
