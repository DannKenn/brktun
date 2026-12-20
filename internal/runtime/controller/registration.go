//go:build linux

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dannkenn/brktun/internal/registration"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
)

type RegistrationState uint8

const unknownRegistrationState = "unknown"
const (
	RegistrationMissing RegistrationState = iota
	RegistrationPersisted
	RegistrationCorrupt
)

const (
	DefaultWARPStateDir         = "/var/lib/cloudflare-warp"
	defaultWARPRegistrationPath = "/var/lib/cloudflare-warp/reg.json"
)

func (s RegistrationState) String() string {
	switch s {
	case RegistrationMissing:
		return "missing"
	case RegistrationPersisted:
		return "persisted"
	case RegistrationCorrupt:
		return "corrupt"
	default:
		return unknownRegistrationState
	}
}

type RegistrationObservation struct {
	State                 RegistrationState
	RegPath               string
	MDMPath               string
	MDMExists             bool
	LicenseConfigured     bool
	RegisterWhenMDMExists bool
}

func ObserveRegistration(stateDir string, licenseConfigured, registerWhenMDMExists bool) (RegistrationObservation, error) {
	return observeRegistration(stateDir, licenseConfigured, registerWhenMDMExists, os.ReadFile)
}

func ObserveRegistrationPrivileged(stateDir string, licenseConfigured, registerWhenMDMExists bool, env []string) (RegistrationObservation, error) {
	return ObserveRegistrationPrivilegedContext(context.Background(), stateDir, licenseConfigured, registerWhenMDMExists, env)
}

func ObserveRegistrationPrivilegedContext(ctx context.Context, stateDir string, licenseConfigured, registerWhenMDMExists bool, env []string) (RegistrationObservation, error) {
	return observeRegistrationPrivilegedContext(ctx, stateDir, licenseConfigured, registerWhenMDMExists, env, supervisor.ProcessRunner{})
}

func observeRegistrationPrivilegedContext(ctx context.Context, stateDir string, licenseConfigured, registerWhenMDMExists bool, env []string, runner supervisor.CommandRunner) (RegistrationObservation, error) {
	return observeRegistrationPrivilegedContextWithRead(ctx, stateDir, licenseConfigured, registerWhenMDMExists, env, runner, os.ReadFile, readRegistrationFileAsSudoContext)
}

func observeRegistrationPrivilegedContextWithRead(ctx context.Context, stateDir string, licenseConfigured, registerWhenMDMExists bool, env []string, runner supervisor.CommandRunner, readFile func(string) ([]byte, error), privilegedRead func(context.Context, string, []string, supervisor.CommandRunner) ([]byte, error)) (RegistrationObservation, error) {
	return observeRegistrationContext(ctx, stateDir, licenseConfigured, registerWhenMDMExists, func(ctx context.Context, path string) ([]byte, error) {
		contents, err := readFile(path)
		if err == nil || !errors.Is(err, os.ErrPermission) {
			return contents, err
		}
		return privilegedRead(ctx, path, env, runner)
	})
}

func observeRegistration(stateDir string, licenseConfigured, registerWhenMDMExists bool, readFile func(string) ([]byte, error)) (RegistrationObservation, error) {
	return observeRegistrationContext(context.Background(), stateDir, licenseConfigured, registerWhenMDMExists, func(_ context.Context, path string) ([]byte, error) {
		return readFile(path)
	})
}

func observeRegistrationContext(ctx context.Context, stateDir string, licenseConfigured, registerWhenMDMExists bool, readFile func(context.Context, string) ([]byte, error)) (RegistrationObservation, error) {
	if ctx == nil {
		return RegistrationObservation{}, ErrNilRegistrationContext
	}
	return observeRegistrationWithContext(ctx, stateDir, licenseConfigured, registerWhenMDMExists, readFile)
}

func observeRegistrationWithContext(ctx context.Context, stateDir string, licenseConfigured, registerWhenMDMExists bool, readFile func(context.Context, string) ([]byte, error)) (RegistrationObservation, error) {
	if stateDir == "" {
		return RegistrationObservation{}, errors.New("empty WARP state directory")
	}
	obs := RegistrationObservation{
		State:                 RegistrationMissing,
		RegPath:               filepath.Join(stateDir, "reg.json"),
		MDMPath:               filepath.Join(stateDir, "mdm.xml"),
		LicenseConfigured:     licenseConfigured,
		RegisterWhenMDMExists: registerWhenMDMExists,
	}
	info, err := os.Stat(obs.RegPath)
	// Hoisted into a statement so the comparison lies inside a coverage block;
	// a switch case expression after the first clause is not instrumented.
	statFailed := err != nil
	switch {
	case errors.Is(err, os.ErrNotExist):
	case statFailed:
		return obs, fmt.Errorf("%w: %w", errStatRegistrationFile, err)
	case !info.Mode().IsRegular():
		obs.State = RegistrationCorrupt
	default:
		contents, readErr := readFile(ctx, obs.RegPath)
		if readErr != nil {
			return obs, fmt.Errorf("read registration file: %w", readErr)
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(contents, &object) != nil || object == nil {
			obs.State = RegistrationCorrupt
		} else {
			obs.State = RegistrationPersisted
		}
	}
	mdmInfo, mdmErr := os.Stat(obs.MDMPath)
	if mdmErr == nil {
		obs.MDMExists = mdmInfo.Mode().IsRegular()
	} else if !errors.Is(mdmErr, os.ErrNotExist) {
		return obs, fmt.Errorf("%w: %w", errStatMDMFile, mdmErr)
	}
	return obs, nil
}

func readRegistrationFileAsSudo(path string, env []string, runner supervisor.CommandRunner) ([]byte, error) {
	return readRegistrationFileAsSudoContext(context.Background(), path, env, runner)
}

func readRegistrationFileAsSudoContext(ctx context.Context, path string, env []string, runner supervisor.CommandRunner) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("nil privileged registration context")
	}
	if path != defaultWARPRegistrationPath {
		return nil, fmt.Errorf("refusing privileged read of non-canonical WARP registration path %q", path)
	}
	if runner == nil {
		return nil, errors.New("nil privileged registration reader")
	}
	result, err := runner.RunCommand(ctx, supervisor.CommandSpec{
		Path: supervisor.DefaultSudoPath,
		Args: []string{"/bin/cat", defaultWARPRegistrationPath},
		Env:  env,
	}, supervisor.DefaultGrace)
	if err != nil {
		return nil, fmt.Errorf("read privileged WARP registration: %w", err)
	}
	if result.Exit.Class != supervisor.ExitCode || result.Exit.Code != 0 {
		return nil, fmt.Errorf("sudo cat failed: %s", result.Exit.Class)
	}
	return []byte(result.Exit.Stdout), nil
}

func (o RegistrationObservation) Inputs() registration.Inputs {
	return registration.Inputs{
		RegJSONExists:         o.State != RegistrationMissing,
		RegJSONCorrupt:        o.State == RegistrationCorrupt,
		MDMXMLExists:          o.MDMExists,
		RegisterWhenMDMExists: o.RegisterWhenMDMExists,
		LicenseConfigured:     o.LicenseConfigured,
	}
}

func (o RegistrationObservation) Decide() registration.Decision {
	return registration.Decide(o.Inputs())
}
