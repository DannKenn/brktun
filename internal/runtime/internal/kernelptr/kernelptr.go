// Package kernelptr is the single place where a Go object's address is handed
// to a raw system call (waitid siginfo, prctl output and BPF program
// arguments). The runtime keeps the object in place until the returned
// release function runs, and the address is obtained from reflect rather than
// from an unsafe pointer conversion, so callers need no unsafe code.
package kernelptr

import (
	"reflect"
	"runtime"
	"syscall"
)

// Object is the closed set of Go values the runtime hands to the kernel: a
// siginfo_t buffer, a prctl integer output, a seccomp program header and the
// BPF filter instructions it points at.
type Object interface {
	[128]byte | int32 | syscall.SockFprog | [4]syscall.SockFilter
}

// Pin fixes *p at its current address and returns that address for use as a
// raw syscall argument. The kernel may read or write *p until release is
// called; the caller MUST call release after the syscall returns and MUST NOT
// use the address afterwards. Pointers reachable from *p that the kernel
// follows must be pinned separately.
func Pin[T Object](p *T) (addr uintptr, release func()) {
	pinner := new(runtime.Pinner)
	pinner.Pin(p)
	return reflect.ValueOf(p).Pointer(), pinner.Unpin
}
