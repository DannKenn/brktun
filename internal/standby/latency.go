package standby

import (
	"slices"
	"sync"
	"time"
)

const (
	latencyWindowSize         = 31
	latencySamplesForAdaptive = 5
)

type latencySample struct {
	duration time.Duration
	at       time.Time
}

type latencyWindow struct {
	mu         sync.Mutex
	samples    [latencyWindowSize]latencySample
	count      int
	min        time.Duration
	max        time.Duration
	initial    time.Duration
	maxAge     time.Duration
	delay      time.Duration
	nextExpiry time.Time
}

func newLatencyWindow(minimum, maximum, initial, maxAge time.Duration) *latencyWindow {
	return &latencyWindow{min: minimum, max: maximum, initial: initial, maxAge: maxAge, delay: initial}
}

func (w *latencyWindow) add(duration time.Duration, at time.Time) {
	if duration < 0 {
		return
	}
	w.mu.Lock()
	index := w.count
	if w.count < len(w.samples) {
		w.count++
	} else {
		index = 0
		for i := 1; i < w.count; i++ {
			if w.samples[i].at.Before(w.samples[index].at) {
				index = i
			}
		}
		if at.Before(w.samples[index].at) {
			w.mu.Unlock()
			return
		}
	}
	w.samples[index] = latencySample{duration: duration, at: at}
	w.recompute(at)
	w.mu.Unlock()
}

func (w *latencyWindow) current(now time.Time) time.Duration {
	w.mu.Lock()
	if !w.nextExpiry.IsZero() && !now.Before(w.nextExpiry) {
		w.recompute(now)
	}
	delay := w.delay
	w.mu.Unlock()
	return delay
}

func (w *latencyWindow) recompute(now time.Time) {
	var durations [latencyWindowSize]time.Duration
	count := 0
	var earliest time.Time
	for i := range w.count {
		sample := w.samples[i]
		if now.Sub(sample.at) >= w.maxAge {
			continue
		}
		durations[count] = sample.duration
		count++
		expires := sample.at.Add(w.maxAge)
		if earliest.IsZero() || expires.Before(earliest) {
			earliest = expires
		}
	}
	w.nextExpiry = earliest
	if count < latencySamplesForAdaptive {
		w.delay = w.initial
		return
	}
	slices.Sort(durations[:count])
	// For an even count 2×median is the sum of the two central values.
	lower, upper := durations[(count-1)/2], durations[count/2]
	const largest = time.Duration(1<<63 - 1)
	delay := largest
	if lower <= largest-upper {
		delay = lower + upper
	}
	if delay < w.min {
		delay = w.min
	}
	if delay > w.max {
		delay = w.max
	}
	w.delay = delay
}
