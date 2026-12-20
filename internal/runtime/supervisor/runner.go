//go:build linux

package supervisor

import (
	"context"
	"time"
)

const DefaultSudoPath = "/usr/bin/sudo"

type CommandResult struct {
	Exit Exit
	Args []string
}

type CommandRunner interface {
	RunCommand(ctx context.Context, spec CommandSpec, grace time.Duration) (CommandResult, error)
}

type ProcessRunner struct{}

func (ProcessRunner) RunCommand(ctx context.Context, spec CommandSpec, grace time.Duration) (CommandResult, error) {
	p, err := Start(ctx, spec, grace)
	if err != nil {
		return CommandResult{}, err
	}
	return CommandResult{Exit: p.Wait(), Args: append([]string{spec.Path}, spec.Args...)}, nil
}
