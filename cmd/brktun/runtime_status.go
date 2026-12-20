//go:build linux

package main

import (
	goruntime "runtime"
	"runtime/metrics"
)

// Go runtime metric names read for /status. They are stable runtime/metrics
// identifiers; the sampler never calls runtime.ReadMemStats, so a /status
// request does not stop the world.
const (
	metricHeapObjects  = "/memory/classes/heap/objects:bytes"
	metricHeapReleased = "/memory/classes/heap/released:bytes"
	metricGoTotal      = "/memory/classes/total:bytes"
)

// RuntimeStatus is the gateway process's own Go runtime state on /status:
// the signal that makes a goroutine leak (monotonic Goroutines under steady
// reconcile/restart load) and Go-side memory movement (heap returned to the
// OS shows up as HeapReleasedBytes growth) observable without pprof, expvar
// or any additional listener. It describes brktun only, never a child
// process (kresd, gost, warp-svc).
type RuntimeStatus struct {
	// Goroutines is the number of live application goroutines in brktun
	// (runtime.NumGoroutine: the Go runtime's own system goroutines, whose
	// number follows GOMAXPROCS, are not counted).
	Goroutines int `json:"goroutines"`
	// HeapLiveBytes is memory occupied by live and not-yet-swept heap objects.
	HeapLiveBytes uint64 `json:"heap_live_bytes"`
	// HeapReleasedBytes is heap memory already returned to the OS.
	HeapReleasedBytes uint64 `json:"heap_released_bytes"`
	// GoMemoryBytes is all memory mapped by the Go runtime (heap, stacks,
	// runtime metadata) and not yet released.
	GoMemoryBytes uint64 `json:"go_memory_bytes"`
}

// sampleRuntimeStatus reads the goroutine count and one runtime/metrics
// snapshot. The metric names are fixed identifiers of this toolchain, so a
// sample that is not a uint64 is a programming error, not a runtime
// condition.
func sampleRuntimeStatus() RuntimeStatus {
	samples := []metrics.Sample{
		{Name: metricHeapObjects},
		{Name: metricHeapReleased},
		{Name: metricGoTotal},
	}
	metrics.Read(samples)
	return RuntimeStatus{
		Goroutines:        goruntime.NumGoroutine(),
		HeapLiveBytes:     samples[0].Value.Uint64(),
		HeapReleasedBytes: samples[1].Value.Uint64(),
		GoMemoryBytes:     samples[2].Value.Uint64(),
	}
}
