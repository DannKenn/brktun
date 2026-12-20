//go:build linux

package supervisor

import (
	"context"
	"encoding/binary"
	"errors"
	"math/bits"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/dannkenn/brktun/internal/runtime/internal/kernelptr"
)

const (
	waitidPAll    = 0
	waitidWExit   = 4
	waitidWNoHang = 1
	waitidWNoWait = 0x01000000
)

// ChildReaper reaps only children not owned by runtime.Process. It peeks with
// waitid(WNOWAIT) before issuing a PID-specific wait, preserving managed exit
// status for os.Process.Wait.
type ChildReaper struct {
	cancel  context.CancelFunc
	done    chan struct{}
	signals chan os.Signal
}

func StartChildReaper(ctx context.Context) (*ChildReaper, error) {
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	childCtx, cancel := context.WithCancel(ctx)
	r := &ChildReaper{cancel: cancel, done: make(chan struct{}), signals: make(chan os.Signal, 1)}
	signal.Notify(r.signals, syscall.SIGCHLD)
	go r.loop(childCtx)
	return r, nil
}

func (r *ChildReaper) Close() {
	r.cancel()
	<-r.done
}

func (r *ChildReaper) loop(ctx context.Context) {
	defer close(r.done)
	defer signal.Stop(r.signals)
	r.ReapExitedChildren()
	for {
		select {
		case <-ctx.Done():
			r.ReapExitedChildren()
			return
		case <-r.signals:
		case <-managedWaitChanged:
		}
		r.ReapExitedChildren()
	}
}

func (r *ChildReaper) ReapExitedChildren() {
	reapExitedChildrenWith(peekExitedChild, syscall.Wait4, reapUnmanagedChildren)
}

func reapExitedChildrenWith(
	peek func() (int, error),
	wait4 func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error),
	reap func(),
) {
	for {
		pid, err := peek()
		if err != nil || pid == 0 {
			// A managed zombie can remain first in waitid(P_ALL)'s results
			// until its owner calls Wait. Scan the child lists by PID so it
			// cannot hide unrelated adopted zombies.
			reap()
			return
		}
		managedChildren.Lock()
		_, managed := managedChildren.pids[pid]
		if !managed {
			var status syscall.WaitStatus
			_, waitErr := wait4(pid, &status, syscall.WNOHANG, nil)
			managedChildren.Unlock()
			if errors.Is(waitErr, syscall.EINTR) {
				continue
			}
			if waitErr != nil {
				reap()
				return
			}
			continue
		}
		managedChildren.Unlock()
		reap()
		return
	}
}

// reapUnmanagedChildren enumerates children of every task in this process.
// Unlike waitid(P_ALL), PID-specific nonblocking waits do not stop at an
// un-waited managed zombie.
func reapUnmanagedChildren() {
	reapUnmanagedChildrenWith(os.ReadDir, os.ReadFile, strconv.Atoi, syscall.Wait4)
}

func reapUnmanagedChildrenWith(
	readDir func(string) ([]os.DirEntry, error),
	readFile func(string) ([]byte, error),
	parsePID func(string) (int, error),
	wait4 func(int, *syscall.WaitStatus, int, *syscall.Rusage) (int, error),
) {
	tasks, err := readDir("/proc/self/task")
	if err != nil {
		return
	}
	for _, task := range tasks {
		children, err := readFile("/proc/self/task/" + task.Name() + "/children")
		if err != nil {
			continue
		}
		for _, field := range strings.Fields(string(children)) {
			pid, err := parsePID(field)
			if err != nil {
				continue
			}
			managedChildren.Lock()
			_, managed := managedChildren.pids[pid]
			var waitErr error
			if !managed {
				var status syscall.WaitStatus
				_, waitErr = wait4(pid, &status, syscall.WNOHANG, nil)
			}
			managedChildren.Unlock()
			if waitErr != nil && !errors.Is(waitErr, syscall.ECHILD) && !errors.Is(waitErr, syscall.EINTR) {
				return
			}
		}
	}
}

// Linux siginfo_t has si_pid at byte 16 on 64-bit architectures and byte 12
// on 32-bit architectures. waitid(P_ALL, WNOWAIT) observes without consuming.
func siginfoPIDOffset(pointerSize uintptr) int {
	if pointerSize == 4 {
		return 12
	}
	return 16
}

func peekExitedChild() (int, error) {
	return peekExitedChildWith(waitidAllChildren)
}

func peekExitedChildWith(waitid func(*[128]byte) error) (int, error) {
	var info [128]byte
	for {
		err := waitid(&info)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		return int(binary.NativeEndian.Uint32(info[siginfoPIDOffset(bits.UintSize>>3):])), nil
	}
}

func waitidAllChildren(info *[128]byte) error {
	return waitidAllChildrenWith(info, syscall.Syscall6)
}

func waitidAllChildrenWith(
	info *[128]byte,
	call func(uintptr, uintptr, uintptr, uintptr, uintptr, uintptr, uintptr) (uintptr, uintptr, syscall.Errno),
) error {
	addr, release := kernelptr.Pin(info)
	defer release()
	_, _, errno := call(syscall.SYS_WAITID, waitidPAll, 0, addr, waitidWExit|waitidWNoHang|waitidWNoWait, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
