//go:build linux

package supervisor

import (
	"fmt"
	"syscall"

	"github.com/dannkenn/brktun/internal/runtime/internal/kernelptr"
)

const (
	prSetChildSubreaper = 36
	prGetChildSubreaper = 37
)

// SetChildSubreaper makes this process the reaper for orphaned descendants.
// The PID1 runtime needs this so descendants of supervised services remain
// owned by the controller and can be waited after supervisor failure.
func SetChildSubreaper() error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, uintptr(prSetChildSubreaper), 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("set child subreaper: %w", errno)
	}
	return nil
}

// ChildSubreaper reports the kernel's current PR_GET_CHILD_SUBREAPER value.
func ChildSubreaper() (bool, error) {
	var value int32
	// PRCTL requires the address of an output integer; this is the narrow
	// syscall boundary for factual observation only.
	addr, release := kernelptr.Pin(&value)
	defer release()
	_, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, uintptr(prGetChildSubreaper), addr, 0, 0, 0, 0)
	if errno != 0 {
		return false, fmt.Errorf("get child subreaper: %w", errno)
	}
	return value != 0, nil
}
