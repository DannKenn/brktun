//go:build linux

package contracts

import "time"

type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

type Clock interface {
	Now() time.Time
	NewTimer(duration time.Duration) Timer
}

type RealClock struct{}

type realTimer struct{ timer *time.Timer }

func (RealClock) Now() time.Time                 { return time.Now() }
func (RealClock) NewTimer(d time.Duration) Timer { return realTimer{timer: time.NewTimer(d)} }
func (t realTimer) C() <-chan time.Time          { return t.timer.C }
func (t realTimer) Stop() bool                   { return t.timer.Stop() }
