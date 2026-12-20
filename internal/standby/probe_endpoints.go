package standby

import "net/netip"

// ProbeEndpoints returns the same currently resolved backend endpoints used for new sessions.
func (s *Server) ProbeEndpoints() (netip.AddrPort, netip.AddrPort) {
	return s.currentEndpoints()
}
