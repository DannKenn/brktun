package standby

import (
	"sync/atomic"
	"time"

	"github.com/dannkenn/brktun/internal/standby/report"
)

const (
	lanePrimary  = "primary"
	laneStandby  = "standby"
	profileQuiet = "quiet"
	profilePeak  = "peak"
)

const (
	fineMilliseconds   = 400
	coarseMilliseconds = 100
	maxMilliseconds    = 5000
	connectBuckets     = fineMilliseconds + (maxMilliseconds-fineMilliseconds)/coarseMilliseconds + 1
)

type telemetry struct {
	latency          [4][connectBuckets]atomic.Uint64
	connectSucceeded [4]atomic.Uint64
	connectFailed    [4]atomic.Uint64
	recovered        atomic.Uint64
	clusters         atomic.Uint64
	cluster          *report.Cluster
}

type LatencyBucket struct {
	UpperMilliseconds int    `json:"upper_ms"`
	Count             uint64 `json:"count"`
}

type ConnectHistogram struct {
	Lane    string          `json:"lane"`
	Profile string          `json:"profile"`
	Buckets []LatencyBucket `json:"buckets"`
}

func (m *telemetry) recordConnect(group int, elapsed time.Duration) {
	ms := int((elapsed-1)/time.Millisecond) + 1
	bucket := connectBuckets - 1
	switch {
	case ms <= fineMilliseconds:
		bucket = ms - 1
	case ms <= maxMilliseconds:
		bucket = fineMilliseconds + (ms-fineMilliseconds-1)/coarseMilliseconds
	}
	m.latency[group][bucket].Add(1)
}

func (m *telemetry) recordConnectOutcome(group int, success bool) {
	if success {
		m.connectSucceeded[group].Add(1)
	} else {
		m.connectFailed[group].Add(1)
	}
}

type ConnectTotals struct {
	Lane      string `json:"lane"`
	Profile   string `json:"profile"`
	Succeeded uint64 `json:"succeeded"`
	Failed    uint64 `json:"failed"`
}

// ConnectAttemptTotals reports actual user CONNECT attempts by physical backend
// and profile. These counters are observational and never affect routing.
func (s *Server) ConnectAttemptTotals() [4]ConnectTotals {
	result := [4]ConnectTotals{
		{Lane: lanePrimary, Profile: profileQuiet},
		{Lane: laneStandby, Profile: profileQuiet},
		{Lane: lanePrimary, Profile: profilePeak},
		{Lane: laneStandby, Profile: profilePeak},
	}
	for group := range result {
		result[group].Succeeded = s.metrics.connectSucceeded[group].Load()
		result[group].Failed = s.metrics.connectFailed[group].Load()
	}
	return result
}

func (m *telemetry) recordRecovery(now time.Time) {
	m.recovered.Add(1)
	if m.cluster.Add(now) {
		m.clusters.Add(1)
	}
}

// RecoveryTotals are monotonic and never influence HFP or a routing decision.
func (s *Server) RecoveryTotals() (recovered, clusters uint64) {
	return s.metrics.recovered.Load(), s.metrics.clusters.Load()
}

// ConnectHistograms returns sparse noncumulative buckets; upper_ms=0 is the
// overflow bucket. It runs off the request path.
func (s *Server) ConnectHistograms() [4]ConnectHistogram {
	result := [4]ConnectHistogram{
		{Lane: lanePrimary, Profile: profileQuiet},
		{Lane: laneStandby, Profile: profileQuiet},
		{Lane: lanePrimary, Profile: profilePeak},
		{Lane: laneStandby, Profile: profilePeak},
	}
	for group := range result {
		for index := range s.metrics.latency[group] {
			count := s.metrics.latency[group][index].Load()
			if count == 0 {
				continue
			}
			upper := 0
			switch {
			case index < fineMilliseconds:
				upper = index + 1
			case index < connectBuckets-1:
				upper = fineMilliseconds + (index-fineMilliseconds+1)*coarseMilliseconds
			}
			result[group].Buckets = append(result[group].Buckets, LatencyBucket{UpperMilliseconds: upper, Count: count})
		}
	}
	return result
}
