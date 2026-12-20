//go:build linux

package supervisor

import (
	"fmt"
	"os"
	"syscall"
)

// startOwnedProcess starts a child with the supervisor's output pipes and
// registers it before the reaper can observe an immediately exiting process.
func startOwnedProcess(spec CommandSpec, stdout, stderr *os.File) (*os.Process, error) {
	argv := append([]string{spec.Path}, spec.Args...)
	managedChildren.Lock()
	proc, err := os.StartProcess(spec.Path, argv, &os.ProcAttr{
		Dir:   spec.Dir,
		Env:   spec.Env,
		Files: []*os.File{nil, stdout, stderr},
		Sys:   &syscall.SysProcAttr{Setpgid: true},
	})
	if err == nil {
		managedChildren.pids[proc.Pid] = struct{}{}
	}
	managedChildren.Unlock()
	if err != nil {
		return nil, fmt.Errorf("start owned process: %w", err)
	}
	return proc, nil
}
