package main

import (
	"math"

	"github.com/dannkenn/brktun/internal/standby/hfp"
)

// probeLane tracks independent completed rounds. A round succeeds when at least
// one target succeeds; transport errors never count as client CONNECT results.
type probeLane struct {
	healthy   bool
	successes uint32
	failures  uint32
}

func (s *probeLane) observe(first, second bool) {
	s.healthy = first || second
	if s.healthy {
		s.failures = 0
		if s.successes < math.MaxUint32 {
			s.successes++
		}
	} else {
		s.successes = 0
		if s.failures < math.MaxUint32 {
			s.failures++
		}
	}
}

type probePreference struct {
	preferred hfp.Lane
	failures  uint32
	successes uint32
}

// observe processes a pair of observations from the same completed round.
// Simultaneous failures retain the existing preference, including during recovery.
func (p *probePreference) observe(primary, standby probeLane) hfp.Lane {
	switch p.preferred {
	case hfp.Primary:
		if !primary.healthy && primary.failures >= p.failures && standby.healthy {
			p.preferred = hfp.Standby
		}
	case hfp.Standby:
		if primary.healthy && primary.successes >= p.successes {
			p.preferred = hfp.Primary
		}
	case hfp.Unavailable:
		// Keep an unavailable preference unchanged.
	}
	return p.preferred
}
