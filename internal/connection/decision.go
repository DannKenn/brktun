package connection

// Inputs contains only observed registration state and policy; no command is
// executed by this package.
type Inputs struct {
	RegJSONExists bool
	// Disconnected reports an observed Disconnected status. warp-svc persists an
	// explicit disconnect, so it never reconnects by itself after a restart.
	Disconnected        bool
	RegistrationSuccess bool
	MDMManaged          bool
}

type Decision struct {
	Connect bool
	Reason  string
}

// Decide preserves the current startup contract: an existing reg.json branch
// leaves a connecting or connected client alone, while a disconnected, newly
// registered or MDM-managed client connects.
func Decide(in Inputs) Decision {
	if in.RegJSONExists {
		if in.Disconnected {
			return Decision{Connect: true, Reason: "existing registration is disconnected"}
		}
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
