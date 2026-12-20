package connection

// Inputs contains only observed registration state and policy; no command is
// executed by this package.
type Inputs struct {
	RegJSONExists       bool
	RegistrationSuccess bool
	MDMManaged          bool
}

type Decision struct {
	Connect bool
	Reason  string
}

// Decide preserves the current startup contract: an existing reg.json branch
// skips explicit connect, while a newly registered or MDM-managed client connects.
func Decide(in Inputs) Decision {
	if in.RegJSONExists {
		return Decision{Reason: "registration already exists; explicit connect skipped"}
	}
	if in.RegistrationSuccess {
		return Decision{Connect: true, Reason: "registration completed"}
	}
	if in.MDMManaged {
		return Decision{Connect: true, Reason: "managed registration"}
	}
	return Decision{Reason: "registration did not complete"}
}
