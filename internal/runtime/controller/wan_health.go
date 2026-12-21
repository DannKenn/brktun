//go:build linux

package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"

	appconfig "github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/health"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/runtime/contracts"
	"github.com/dannkenn/brktun/internal/runtime/netpath"
	"github.com/dannkenn/brktun/internal/runtime/supervisor"
	"github.com/dannkenn/brktun/internal/warp"
)

type underlayOutcomeProbe interface {
	ProbeUnderlay(ctx context.Context) netpath.UnderlayProbeOutcome
}

func (c *Controller) underlayTracker() *netpath.UnderlayTracker {
	useOption2 := c.usesOption2Underlay()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.underlay == nil {
		cfg := c.config.UnderlayHysteresis
		if cfg.FailureThreshold <= 0 && cfg.RecoveryThreshold <= 0 {
			if useOption2 {
				cfg = netpath.UnderlayTrackerConfig{FailureThreshold: 3, RecoveryThreshold: 2}
			} else {
				// Preserve single-tick test semantics for direct legacy probe stubs.
				cfg = netpath.UnderlayTrackerConfig{FailureThreshold: 1, RecoveryThreshold: 1}
			}
		}
		c.underlay = netpath.NewUnderlayTracker(cfg)
	}
	return c.underlay
}

func (c *Controller) defaultNetworkHealth() netpath.NetworkHealth {
	switch c.transport() {
	case appconfig.TransportWireGuard:
		return netpath.NetworkHealth{
			Underlay:  netpath.PathUnknown,
			Warp:      netpath.PathNotApplicable,
			WireGuard: netpath.PathUnknown,
		}
	case appconfig.TransportNone:
		return netpath.NetworkHealth{
			Underlay:  netpath.PathNotApplicable,
			Warp:      netpath.PathNotApplicable,
			WireGuard: netpath.PathNotApplicable,
		}
	case appconfig.TransportWARP:
		return netpath.NetworkHealth{
			Underlay: netpath.PathUnknown,
			Warp:     netpath.PathUnknown,
		}
	default:
		return netpath.NetworkHealth{
			Underlay: netpath.PathUnknown,
			Warp:     netpath.PathUnknown,
		}
	}
}

func (c *Controller) normalizeNetworkHealth(h netpath.NetworkHealth) netpath.NetworkHealth {
	def := c.defaultNetworkHealth()
	normalized := h.NormalizeWith(def.Underlay, def.Warp)
	if def.WireGuard != "" && normalized.WireGuard == "" {
		normalized.WireGuard = def.WireGuard
	}
	return normalized
}

func networkHealthAttr(h netpath.NetworkHealth) slog.Attr {
	fields := make([]slog.Attr, 0, 3)
	fields = append(fields,
		slog.String("underlay", string(h.Underlay)),
		slog.String("warp", string(h.Warp)),
	)
	if h.WireGuard != "" {
		fields = append(fields, slog.String("wireguard", string(h.WireGuard)))
	}
	return slog.Attr{Key: "network_health", Value: slog.GroupValue(fields...)}
}

// NetworkHealth returns the latest independent underlay, WARP, and WireGuard health states.
func (c *Controller) NetworkHealth() netpath.NetworkHealth {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.normalizeNetworkHealth(c.networkHealth)
}

// UnderlaySnapshot returns a value copy of the controller's underlay FSM state.
func (c *Controller) UnderlaySnapshot() netpath.UnderlayTracker {
	tracker := c.underlayTracker()
	c.mu.Lock()
	defer c.mu.Unlock()
	return *tracker
}

func (c *Controller) setNetworkHealth(ctx context.Context, h netpath.NetworkHealth) {
	c.mu.Lock()
	normalized := c.normalizeNetworkHealth(h)
	c.networkHealth = normalized
	changed := !c.hasLoggedNetworkHealth || c.lastLoggedHealth != normalized
	if changed {
		c.lastLoggedHealth = normalized
		c.hasLoggedNetworkHealth = true
	}
	c.mu.Unlock()
	if changed {
		logging.Emit(ctx, c.config.Logger, logging.LevelInfo, logging.Record{
			Component: logging.ComponentController,
			Action:    logging.EventRecoveryObserved,
			Outcome:   logging.OutcomeSuccess,
			Message:   "Network path health updated",
			Attrs:     []slog.Attr{networkHealthAttr(normalized)},
		})
	}
}

func (c *Controller) maybeLogUnderlayObservation(ctx context.Context, outcome netpath.UnderlayProbeOutcome, underlayHealth netpath.PathHealth) {
	c.mu.Lock()
	current := c.normalizeNetworkHealth(netpath.NetworkHealth{
		Underlay:  underlayHealth,
		Warp:      c.networkHealth.Warp,
		WireGuard: c.networkHealth.WireGuard,
	})
	c.networkHealth = current
	policyChanged := !c.hasLoggedPolicy || c.lastLoggedPolicy != outcome.Policy
	if policyChanged {
		c.lastLoggedPolicy = outcome.Policy
		c.hasLoggedPolicy = true
	}
	healthChanged := !c.hasLoggedNetworkHealth || c.lastLoggedHealth.Underlay != current.Underlay || c.lastLoggedHealth.Warp == ""
	if healthChanged {
		c.lastLoggedHealth = current
		c.hasLoggedNetworkHealth = true
	}
	c.mu.Unlock()
	if !policyChanged && !healthChanged {
		return
	}
	attrs := []slog.Attr{
		networkHealthAttr(current),
		slog.Group("policy",
			slog.String("decision", outcome.Policy.String()),
			slog.String("detail", outcome.Detail),
		),
	}
	logging.Emit(ctx, c.config.Logger, logging.LevelInfo, logging.Record{
		Component: logging.ComponentController,
		Action:    logging.EventRecoveryObserved,
		Outcome:   logging.OutcomeSuccess,
		Message:   "Underlay policy and path state observed",
		Attrs:     attrs,
	})
}

func (c *Controller) observeControlPhaseWAN(ctx context.Context) (netpath.UnderlayProbeOutcome, netpath.UnderlayTransition) {
	outcome := c.evaluateUnderlayProbe(ctx)
	tracker := c.underlayTracker()
	c.mu.Lock()
	transition := tracker.Observe(outcome)
	if outcome.Health == netpath.PathUnavailable {
		c.lastWANResult = contracts.ProbeResult{Status: health.Unavailable, Detail: outcome.Detail}
		c.lastWANErr = outcome.Err
	}
	c.networkHealth = c.normalizeNetworkHealth(netpath.NetworkHealth{
		Underlay:  transition.Health,
		Warp:      c.networkHealth.Warp,
		WireGuard: c.networkHealth.WireGuard,
	})
	c.mu.Unlock()
	c.maybeLogUnderlayObservation(ctx, outcome, transition.Health)
	return outcome, transition
}

func (c *Controller) usesOption2Underlay() bool {
	if c.config.DirectEgress != nil {
		return true
	}
	if !isNilWANProbe(c.config.WAN) {
		if _, ok := c.config.WAN.(underlayOutcomeProbe); ok {
			return true
		}
	}
	return c.config.UnderlayHysteresis.FailureThreshold > 0 || c.config.UnderlayHysteresis.RecoveryThreshold > 0
}

func (c *Controller) inspectDirectEgress(ctx context.Context) (netpath.UnderlayProbeOutcome, bool) {
	if c.config.DirectEgress == nil {
		return netpath.UnderlayProbeOutcome{}, true
	}
	targets, quorum, specErr := c.underlayInspectionSpec()
	if specErr != nil {
		return netpath.UnderlayProbeOutcome{
			RoundID:    netpath.NextUnderlayRoundID(),
			ObservedAt: c.now(),
			Health:     netpath.PathUnknown,
			Policy:     netpath.DirectEgressUnknown,
			Detail:     specErr.Error(),
			Err:        specErr,
		}, false
	}
	return netpath.InspectDirectEgressOutcome(ctx, c.config.DirectEgress, targets, quorum, netpath.NextUnderlayRoundID, c.now())
}

func (c *Controller) connectedUnderlayOutcome(ctx context.Context) netpath.UnderlayProbeOutcome {
	if c.config.DirectEgress == nil {
		return netpath.UnderlayProbeOutcome{
			RoundID:    netpath.NextUnderlayRoundID(),
			ObservedAt: c.now(),
			Health:     netpath.PathNotObservable,
			Policy:     netpath.DirectEgressUnknown,
			Detail:     "WARP connected; direct underlay probing skipped without policy inspection",
		}
	}
	if outcome, allowed := c.inspectDirectEgress(ctx); !allowed {
		if outcome.Detail != "" && !strings.HasPrefix(outcome.Detail, "WARP connected;") {
			outcome.Detail = "WARP connected; " + outcome.Detail
		}
		return outcome
	}
	return netpath.UnderlayProbeOutcome{
		RoundID:    netpath.NextUnderlayRoundID(),
		ObservedAt: c.now(),
		Health:     netpath.PathNotObservable,
		Policy:     netpath.DirectEgressAllowed,
		Detail:     "WARP connected; direct underlay probing deferred while tunnel active",
	}
}

func (c *Controller) observeRecoverWAN(ctx context.Context) (
	underlayHealth netpath.PathHealth,
	outcome netpath.UnderlayProbeOutcome,
	transition netpath.UnderlayTransition,
	status warp.ConnectionState,
	cmdRes supervisor.CommandResult,
	statusErr error,
	hasStatus bool,
) {
	if c.config.CLI != nil && c.usesOption2Underlay() {
		status, cmdRes, statusErr = c.config.CLI.ReadStatus(ctx)
		if statusErr != nil {
			statusErr = fmt.Errorf("read WARP underlay status: %w", statusErr)
		}
		hasStatus = true
		if statusErr == nil && status == warp.StatusConnected {
			outcome = c.connectedUnderlayOutcome(ctx)
			tracker := c.underlayTracker()
			c.mu.Lock()
			c.hasUnderlayOutcome = false
			transition = tracker.Observe(outcome)
			c.networkHealth = c.normalizeNetworkHealth(netpath.NetworkHealth{
				Underlay:  transition.Health,
				Warp:      c.networkHealth.Warp,
				WireGuard: c.networkHealth.WireGuard,
			})
			c.mu.Unlock()
			return transition.Health, outcome, transition, status, cmdRes, statusErr, hasStatus
		}
	}
	outcome = c.evaluateUnderlayProbe(ctx)
	tracker := c.underlayTracker()
	c.mu.Lock()
	transition = tracker.Observe(outcome)
	if outcome.Health == netpath.PathUnavailable {
		c.lastWANResult = contracts.ProbeResult{Status: health.Unavailable, Detail: outcome.Detail}
		c.lastWANErr = outcome.Err
	}
	c.networkHealth = c.normalizeNetworkHealth(netpath.NetworkHealth{
		Underlay:  transition.Health,
		Warp:      c.networkHealth.Warp,
		WireGuard: c.networkHealth.WireGuard,
	})
	c.mu.Unlock()
	return transition.Health, outcome, transition, status, cmdRes, statusErr, hasStatus
}

func (c *Controller) evaluateUnderlayProbe(ctx context.Context) netpath.UnderlayProbeOutcome {
	now := c.now()
	if interval := c.config.UnderlayInterval; interval > 0 {
		c.mu.Lock()
		if c.hasUnderlayOutcome && now.Sub(c.lastUnderlayCheckedAt) < interval {
			cached := c.lastUnderlayOutcome
			c.mu.Unlock()
			return cached
		}
		c.mu.Unlock()
	}
	outcome := c.evaluateUnderlayProbeFresh(ctx)
	c.mu.Lock()
	c.lastUnderlayCheckedAt = c.now()
	c.lastUnderlayOutcome = outcome
	// Do not cache transient PathUnknown outcomes (e.g. inet cloudflare-warp
	// still absent during warp-svc boot) across UnderlayInterval so the next
	// recovery tick immediately retries policy inspection once initialized.
	c.hasUnderlayOutcome = outcome.Health != netpath.PathUnknown
	c.mu.Unlock()
	return outcome
}

func (c *Controller) evaluateUnderlayProbeFresh(ctx context.Context) netpath.UnderlayProbeOutcome {
	if outcome, allowed := c.inspectDirectEgress(ctx); !allowed {
		return outcome
	}
	if isNilWANProbe(c.config.WAN) {
		return netpath.UnderlayProbeOutcome{
			RoundID:    netpath.NextUnderlayRoundID(),
			ObservedAt: c.now(),
			Health:     netpath.PathUnknown,
			Detail:     "no WAN probe configured",
		}
	}
	if probe, ok := c.config.WAN.(underlayOutcomeProbe); ok {
		return probe.ProbeUnderlay(ctx)
	}
	wan, probeErr := c.config.WAN.Probe(ctx)
	h := netpath.PathHealthy
	if errors.Is(probeErr, context.Canceled) && (ctx.Err() != nil || c.isStopped()) {
		h = netpath.PathNotObservable
	} else if probeErr != nil || wan.Status != health.Healthy {
		h = netpath.PathUnavailable
	}
	return netpath.UnderlayProbeOutcome{
		RoundID:    netpath.NextUnderlayRoundID(),
		ObservedAt: c.now(),
		Health:     h,
		Detail:     wan.Detail,
		Err:        probeErr,
	}
}

func isNilWANProbe(probe contracts.Probe) bool {
	if probe == nil {
		return true
	}
	rv := reflect.ValueOf(probe)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

func extractUnderlayProbeSpec(probe contracts.Probe) ([]string, int) {
	switch cfg := probe.(type) {
	case netpath.UnderlayWANProbe:
		return cfg.Targets, cfg.SuccessQuorum
	case *netpath.UnderlayWANProbe:
		if cfg != nil {
			return cfg.Targets, cfg.SuccessQuorum
		}
	}
	return nil, 0
}

func (c *Controller) underlayInspectionSpec() ([]string, int, error) {
	targets, quorum := extractUnderlayProbeSpec(c.config.WAN)
	if len(targets) == 0 {
		targets = netpath.DefaultUnderlayProbeTargets()
	}
	if quorum < 0 {
		return nil, 0, fmt.Errorf("invalid negative underlay quorum %d", quorum)
	}
	if quorum > len(targets) {
		return nil, 0, fmt.Errorf("underlay quorum %d exceeds target count %d", quorum, len(targets))
	}
	if quorum == 0 {
		quorum = min(2, len(targets))
	}
	return targets, quorum, nil
}

func (c *Controller) underlayAlertPayload(outcome netpath.UnderlayProbeOutcome) (contracts.ProbeResult, error) {
	if outcome.Err != nil || outcome.Detail != "" {
		return contracts.ProbeResult{Status: health.Unavailable, Detail: outcome.Detail}, outcome.Err
	}
	c.mu.Lock()
	res, err := c.lastWANResult, c.lastWANErr
	c.mu.Unlock()
	return res, err
}

func dataPlaneOperational(data contracts.ProbeResult, dataErr error) bool {
	return dataErr == nil && (data.Status == health.Healthy || data.Status == health.Degraded)
}

func deriveWarpPathHealth(tunnelReady bool, statusErr error, data contracts.ProbeResult, dataErr error) netpath.PathHealth {
	if statusErr != nil && !dataPlaneOperational(data, dataErr) {
		return netpath.PathUnknown
	}
	if !tunnelReady {
		return netpath.PathUnavailable
	}
	if dataErr != nil {
		return netpath.PathUnavailable
	}
	switch data.Status {
	case health.Healthy:
		return netpath.PathHealthy
	case health.Degraded:
		return netpath.PathDegraded
	case health.Unavailable:
		return netpath.PathUnavailable
	case health.Unknown:
		return netpath.PathUnknown
	default:
		return netpath.PathUnknown
	}
}

func (c *Controller) observeWarpStatusAndDataPlane(
	opCtx context.Context,
	underlayHealth netpath.PathHealth,
	hasPreStatus bool,
	preStatus warp.ConnectionState,
	preStatusResult supervisor.CommandResult,
	preStatusErr error,
) (tunnelReady, dataReady bool, obsEvents []contracts.Event) {
	var data contracts.ProbeResult
	var dataErr error
	if c.config.DataPlane != nil {
		data, dataErr = c.config.DataPlane.Probe(opCtx)
	} else {
		dataErr = ErrControllerStopped
	}
	dataReady = dataPlaneOperational(data, dataErr)
	var status warp.ConnectionState
	var statusResult supervisor.CommandResult
	var statusErr error
	if c.config.CLI != nil {
		switch {
		case hasPreStatus:
			status, statusResult, statusErr = preStatus, preStatusResult, preStatusErr
		case !c.usesOption2Underlay() && dataReady:
			status = warp.StatusConnected
		default:
			status, statusResult, statusErr = c.config.CLI.ReadStatus(opCtx)
		}
		if statusErr != nil && !c.isCanceledShutdown(opCtx, statusErr) {
			// Report CLI status failure as an explicit observation without halting
			// recovery FSM progress; preserve healthy/degraded data-plane signal.
			obsEvents = append(obsEvents, contracts.Event{
				Type:   contracts.EventRecoveryObserved,
				Detail: statusResult.Exit.Stderr,
				Err:    statusErr,
			})
		}
		if statusErr != nil {
			tunnelReady = dataReady
		} else {
			tunnelReady = status == warp.StatusConnected
		}
	} else {
		tunnelReady = dataReady
	}
	c.setNetworkHealth(opCtx, netpath.NetworkHealth{
		Underlay: underlayHealth,
		Warp:     deriveWarpPathHealth(tunnelReady, statusErr, data, dataErr),
	})
	return tunnelReady, dataReady, obsEvents
}
