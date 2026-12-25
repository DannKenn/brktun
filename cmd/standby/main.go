package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/logging"
	"github.com/dannkenn/brktun/internal/standby"
	"github.com/dannkenn/brktun/internal/standby/hfp"
	"github.com/dannkenn/brktun/internal/standby/report"
)

const yamlTrue = "true"

func main() {
	if code := runMain(); code != 0 {
		os.Exit(code)
	}
}

func newStandbyLogger(output io.Writer, getenv func(string) string) *slog.Logger {
	level := logging.LevelInfo
	if rawLevel := getenv("LOG_LEVEL"); rawLevel != "" {
		if parsed, err := logging.ParseLevel(rawLevel); err == nil {
			level = parsed
		}
	}
	source, sourceErr := logging.ParseSource(getenv("LOG_SOURCE"))
	return logging.NewWithOptions(logging.Options{
		Level:         level,
		Output:        output,
		DisableSource: sourceErr == nil && !source,
	})
}

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := newStandbyLogger(os.Stderr, os.Getenv)
	return runMainContext(ctx, os.Args[1:], logger, os.Stdout, serveStandbyWithLogger(logger))
}

func runMainContext(ctx context.Context, args []string, logger *slog.Logger, out io.Writer, serve func(context.Context, standby.Config) error) int {
	if err := runWithLogger(ctx, args, logger, out, serve); err != nil {
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return 0
		}
		logging.Emit(ctx, logger, logging.LevelError, logging.Record{
			Action: logging.EventStandbyFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_STANDBY_SERVER",
		})
		return 2
	}
	return 0
}

func serveStandbyWithLogger(logger *slog.Logger) func(context.Context, standby.Config) error {
	return func(ctx context.Context, cfg standby.Config) error {
		return serveStandby(ctx, cfg, logger)
	}
}

func serveStandby(ctx context.Context, cfg standby.Config, logger *slog.Logger) error {
	server, err := standby.New(cfg)
	if err != nil {
		return fmt.Errorf("create standby server: %w", err)
	}
	startedAttrs := make([]slog.Attr, 0, 4)
	startedAttrs = append(startedAttrs, slog.String(logKeyListen, cfg.Listen.String()))
	if cfg.HTTPListen.IsValid() {
		startedAttrs = append(startedAttrs, slog.String(logKeyHTTPListen, cfg.HTTPListen.String()))
	}
	startedAttrs = append(startedAttrs, preferredPathAttrs(server.PreferredLane())...)
	logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
		Action: logging.EventStandbyStarted, Attrs: startedAttrs,
	})
	monitorCtx, cancelMonitor := context.WithCancel(ctx)
	var monitorWG sync.WaitGroup
	defer monitorWG.Wait()
	defer cancelMonitor()
	spawnMonitor := func(fn func()) {
		monitorWG.Add(1)
		go func() {
			defer monitorWG.Done()
			fn()
		}()
	}
	alerts := &events{pending: make(chan report.Event, 16), logger: logger}
	spawnMonitor(func() { alerts.publish(monitorCtx, cfg.EventDir) })
	spawnMonitor(func() { monitorTelemetry(monitorCtx, server, alerts) })
	if (cfg.HFPStateDir != "" || cfg.HFPPrimaryURL != "") && cfg.PrimaryEnabled && cfg.StandbyEnabled {
		spawnMonitor(func() { monitorHFP(monitorCtx, server, cfg, alerts) })
	}
	if cfg.Probe.Enabled {
		spawnMonitor(func() { monitorSOCKSProbe(monitorCtx, server, cfg, logger) })
	}
	if rawPrimary, rawStandby := cfg.PrimaryEndpoint, cfg.StandbyEndpoint; (rawPrimary != "" || rawStandby != "") && cfg.PrimaryEnabled && cfg.StandbyEnabled {
		spawnMonitor(func() { refreshHostnameEndpoints(monitorCtx, logger, server, rawPrimary, rawStandby) })
	}
	if err := server.ListenAndServe(ctx); err != nil {
		return fmt.Errorf("serve standby: %w", err)
	}
	return nil
}

func run(ctx context.Context, args []string, serve func(context.Context, standby.Config) error) error {
	return runWithLogger(ctx, args, slog.New(slog.DiscardHandler), io.Discard, serve)
}

func runWithLogger(ctx context.Context, args []string, logger *slog.Logger, out io.Writer, serve func(context.Context, standby.Config) error) error {
	cfg := standby.DefaultConfig()
	flags := flag.NewFlagSet("standby", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", config.DefaultConfigPath, "standby YAML configuration")
	listen := flags.String("listen", cfg.Listen.String(), "TCP listen address (IP:port or :port)")
	httpListen := flags.String("http-listen", "", "optional HTTP/HTTPS proxy TCP listen address (IP:port or :port)")
	primary := flags.String("primary", "", "primary SOCKS5 backend address (IP:port or host:port)")
	fallback := flags.String("standby", "", "standby SOCKS5 backend address (IP:port or host:port)")
	hedgeMin := flags.Duration("hedge-min", cfg.HedgeMin, "minimum adaptive standby delay")
	hedgeMax := flags.Duration("hedge-max", cfg.HedgeMax, "maximum adaptive standby delay")
	hedgeInitial := flags.Duration("hedge-initial", cfg.HedgeInitial, "cold-start standby delay")
	hedgeReserve := flags.Duration("hedge-attempt-reserve", cfg.HedgeAttemptReserve, "minimum time reserved for a second backend attempt")
	hedgeSampleAge := flags.Duration("hedge-sample-max-age", cfg.HedgeSampleMaxAge, "maximum age of a latency sample")
	labUncalibrated := flags.Bool("lab-uncalibrated", false, "allow laboratory timing without a reviewed calibration revision")
	timeout := flags.Duration("setup-timeout", cfg.SetupTimeout, "absolute SOCKS setup deadline")
	limit := flags.Int("max-connections", cfg.MaxSessions, "maximum admitted live sessions")
	hfpStateDir := flags.String("hfp-state-dir", "", "optional directory containing primary/observation.json and standby/observation.json")
	hfpPrimaryURL := flags.String("hfp-primary-url", "", "optional HTTP /hfpz URL for primary backend")
	hfpStandbyURL := flags.String("hfp-standby-url", "", "optional HTTP /hfpz URL for standby backend")
	hfpFailover := flags.Uint("hfp-failover-after", 3, "fresh primary failure streak required for failover")
	hfpFailback := flags.Uint("hfp-failback-after", 4, "fresh primary success streak required for failback")
	hfpInterval := flags.Duration("hfp-poll-interval", 50*time.Millisecond, "worker observation poll interval")
	hfpTolerance := flags.Uint("hfp-missed-tolerance", 3, "worker intervals tolerated before an observation is stale")
	hfpObservationInterval := flags.Duration("hfp-observation-interval", cfg.HFPObservationInterval, "expected worker observation interval")
	dualPhaseStabilize := flags.Duration("dual-phase-stabilize", cfg.DualPhaseStabilizeWindow, "primary stabilization window before disengaging dual-phase boost")
	eventDir := flags.String("event-dir", "", "optional local alert spool")
	recoveryThreshold := flags.Int("recovery-threshold", cfg.RecoveryThreshold, "recovered CONNECT count that raises an early warning")
	recoveryWindow := flags.Duration("recovery-window", cfg.RecoveryWindow, "rolling early-warning window")
	check := flags.Bool("check", false, "validate the configuration, print effective settings as JSON, and exit")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse standby flags: %w", err)
	}
	seenFlags := make(map[string]bool)
	flags.Visit(func(fl *flag.Flag) { seenFlags[fl.Name] = true })

	values, err := config.LoadConfigFile(*configPath, false)
	if err != nil {
		return fmt.Errorf("load standby configuration: %w", err)
	}
	if err := applyStandbyEnvDefaults(values, seenFlags, listen, httpListen, primary, fallback, hfpPrimaryURL, hfpStandbyURL, hedgeReserve, labUncalibrated); err != nil {
		return err
	}
	enabled := values["FAILOVER_ENABLED"] == yamlTrue
	if !enabled {
		if *check {
			return writeStandbyCheck(out, values, cfg, false)
		}
		logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{Action: logging.EventStandbyDisabled})
		return nil
	}
	cfg.PrimaryEnabled = yamlEnabled(values, "FAILOVER_PRIMARY_ENABLED")
	cfg.StandbyEnabled = yamlEnabled(values, "FAILOVER_STANDBY_ENABLED")
	cfg.PreemptPrimary = values["FAILOVER_PREEMPT_PRIMARY"] == yamlTrue
	if err := resolveStandbyEndpoints(ctx, &cfg, seenFlags, *listen, *httpListen, *primary, *fallback); err != nil {
		return err
	}
	cfg.HedgeMin, cfg.HedgeMax, cfg.HedgeInitial = *hedgeMin, *hedgeMax, *hedgeInitial
	cfg.HedgeAttemptReserve, cfg.HedgeSampleMaxAge = *hedgeReserve, *hedgeSampleAge
	cfg.SetupTimeout, cfg.MaxSessions = *timeout, *limit
	cfg.HFPStateDir = *hfpStateDir
	cfg.HFPPrimaryURL = strings.TrimSpace(*hfpPrimaryURL)
	cfg.HFPStandbyURL = strings.TrimSpace(*hfpStandbyURL)
	cfg.PrimaryEndpoint = strings.TrimSpace(*primary)
	cfg.StandbyEndpoint = strings.TrimSpace(*fallback)
	if *hfpFailover == 0 || *hfpFailover > math.MaxUint32 || *hfpFailback == 0 || *hfpFailback > math.MaxUint32 || *hfpTolerance > 1000 {
		return errors.New("HFP thresholds must be positive 32-bit counts and missed tolerance at most 1000")
	}
	cfg.HFPFailoverAfter, cfg.HFPFailbackAfter = uint32(*hfpFailover), uint32(*hfpFailback)
	cfg.HFPMissedTolerance = uint32(*hfpTolerance)
	cfg.HFPObservationInterval = *hfpObservationInterval
	cfg.DualPhaseStabilizeWindow = *dualPhaseStabilize
	cfg.HFPPollInterval = *hfpInterval
	if cfg.HFPPrimaryURL != "" && !seenFlags["hfp-poll-interval"] {
		cfg.HFPPollInterval = cfg.HFPObservationInterval
	}
	if cfg.HFPAuth, err = standbyHFPZAuth(values); err != nil {
		return err
	}
	cfg.EventDir = *eventDir
	cfg.RecoveryThreshold, cfg.RecoveryWindow = *recoveryThreshold, *recoveryWindow
	cfg.TimeZone = valuesOr(values, "FAILOVER_TIME_ZONE", cfg.TimeZone)
	cfg.PeakWindow = values["FAILOVER_PEAK_WINDOW"]
	if err := parseStandbyProbeConfig(values, &cfg); err != nil {
		return err
	}
	timings := map[string]*standby.Timing{
		"FAILOVER_QUIET_PRIMARY_TIMING": &cfg.QuietPrimaryTiming,
		"FAILOVER_QUIET_STANDBY_TIMING": &cfg.QuietStandbyTiming,
		"FAILOVER_PEAK_PRIMARY_TIMING":  &cfg.PeakPrimaryTiming,
		"FAILOVER_PEAK_STANDBY_TIMING":  &cfg.PeakStandbyTiming,
	}
	for key, target := range timings {
		if raw := values[key]; raw != "" {
			*target, err = parseTiming(raw)
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	if *check {
		logger = nil
	}
	if err := validateDualPathCalibration(ctx, values, cfg, timings, *labUncalibrated, logger); err != nil {
		return err
	}
	if *check {
		return writeStandbyCheck(out, values, cfg, true)
	}
	return serve(ctx, cfg)
}

type standbyCheckReport struct {
	Enabled             bool              `json:"enabled"`
	PrimaryEnabled      bool              `json:"primary_enabled"`
	StandbyEnabled      bool              `json:"standby_enabled"`
	TimeZone            string            `json:"time_zone"`
	PeakWindow          string            `json:"peak_window"`
	CalibrationRevision string            `json:"calibration_revision"`
	QuietPrimaryTiming  string            `json:"quiet_primary_timing"`
	QuietStandbyTiming  string            `json:"quiet_standby_timing"`
	PeakPrimaryTiming   string            `json:"peak_primary_timing"`
	PeakStandbyTiming   string            `json:"peak_standby_timing"`
	Values              map[string]string `json:"values"`
}

func timingValue(timing standby.Timing, raw string) string {
	if !timing.Configured {
		return raw
	}
	parts := []string{timing.Min.String(), timing.Initial.String(), timing.Max.String(), timing.Reserve.String()}
	return strings.Join(parts, ",")
}

// writeStandbyCheck reports the effective failover settings without
// opening a listener. It never includes backend URLs or other secrets.
func writeStandbyCheck(out io.Writer, values map[string]string, cfg standby.Config, enabled bool) error {
	primary, secondary := cfg.PrimaryEnabled, cfg.StandbyEnabled
	if !enabled {
		primary = yamlEnabled(values, "FAILOVER_PRIMARY_ENABLED")
		secondary = yamlEnabled(values, "FAILOVER_STANDBY_ENABLED")
	}
	checkValues := make(map[string]string)
	for key, value := range values {
		if strings.HasPrefix(key, "FAILOVER_") && key != "FAILOVER_PRIMARY" && key != "FAILOVER_STANDBY" &&
			key != "FAILOVER_PRIMARY_HFP_URL" && key != "FAILOVER_STANDBY_HFP_URL" {
			checkValues[key] = value
		}
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(standbyCheckReport{
		Enabled:             enabled,
		PrimaryEnabled:      primary,
		StandbyEnabled:      secondary,
		TimeZone:            valuesOr(values, "FAILOVER_TIME_ZONE", cfg.TimeZone),
		PeakWindow:          values["FAILOVER_PEAK_WINDOW"],
		CalibrationRevision: values["FAILOVER_CALIBRATION_REVISION"],
		QuietPrimaryTiming:  timingValue(cfg.QuietPrimaryTiming, values["FAILOVER_QUIET_PRIMARY_TIMING"]),
		QuietStandbyTiming:  timingValue(cfg.QuietStandbyTiming, values["FAILOVER_QUIET_STANDBY_TIMING"]),
		PeakPrimaryTiming:   timingValue(cfg.PeakPrimaryTiming, values["FAILOVER_PEAK_PRIMARY_TIMING"]),
		PeakStandbyTiming:   timingValue(cfg.PeakStandbyTiming, values["FAILOVER_PEAK_STANDBY_TIMING"]),
		Values:              checkValues,
	}); err != nil {
		return fmt.Errorf("write standby check report: %w", err)
	}
	return nil
}

func validateDualPathCalibration(ctx context.Context, values map[string]string, cfg standby.Config, timings map[string]*standby.Timing, labUncalibrated bool, logger *slog.Logger) error {
	if !cfg.PrimaryEnabled || !cfg.StandbyEnabled {
		return nil
	}
	revision := strings.TrimSpace(values["FAILOVER_CALIBRATION_REVISION"])
	if labUncalibrated && revision == "" {
		logging.Emit(ctx, logger, logging.LevelWarn, logging.Record{Action: logging.EventStandbyUncalibrated})
		return nil
	}
	if revision == "" || cfg.PeakWindow == "" {
		return errors.New("dual-path standby requires failover.calibration_revision and peak_window")
	}
	for key, timing := range timings {
		if !timing.Configured {
			return fmt.Errorf("calibration %q requires %s", revision, key)
		}
	}
	logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
		Action: logging.EventStandbyCalibrationLoaded, Outcome: logging.OutcomeSuccess,
		Attrs: []slog.Attr{slog.String(logKeyCalibrationRevision, revision)},
	})
	return nil
}

func parseStandbyProbeConfig(values map[string]string, cfg *standby.Config) error {
	p := &cfg.Probe
	p.Enabled = values["FAILOVER_PROBE_ENABLED"] == "true"
	p.DecisionEnabled = values["FAILOVER_PROBE_DECISION_ENABLED"] == "true"
	if raw := values["FAILOVER_PROBE_INTERVAL"]; raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("FAILOVER_PROBE_INTERVAL: %w", err)
		}
		p.Interval = d
	}
	if raw := values["FAILOVER_PROBE_TIMEOUT"]; raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("FAILOVER_PROBE_TIMEOUT: %w", err)
		}
		p.Timeout = d
	}
	for key, target := range map[string]*int{
		"FAILOVER_PROBE_FAILURE_THRESHOLD": &p.FailureThreshold,
		"FAILOVER_PROBE_SUCCESS_THRESHOLD": &p.SuccessThreshold,
	} {
		if raw := values[key]; raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			*target = n
		}
	}
	if raw := values["FAILOVER_PROBE_TARGETS"]; raw != "" {
		p.Targets = strings.Split(raw, ",")
	}
	return nil
}

func valuesOr(values map[string]string, key, fallback string) string {
	if v := values[key]; v != "" {
		return v
	}
	return fallback
}

func parseTiming(raw string) (standby.Timing, error) {
	parts := strings.Split(raw, ",")
	if len(parts) != 4 {
		return standby.Timing{}, errors.New("expected [min, initial, max, reserve]")
	}
	values := [4]time.Duration{}
	for i, part := range parts {
		v, err := time.ParseDuration(strings.TrimSpace(part))
		if err != nil {
			return standby.Timing{}, fmt.Errorf("parse timing value %d: %w", i+1, err)
		}
		values[i] = v
	}
	return standby.Timing{Min: values[0], Initial: values[1], Max: values[2], Reserve: values[3], Configured: true}, nil
}

func observeHFPPreference(preference *hfp.Preference, primary hfp.Observation, primaryFresh, standbyHealthy, preemptPrimary bool) hfp.Lane {
	if preemptPrimary && primaryFresh && primary.Healthy {
		preference.Preferred = hfp.Primary
		return hfp.Primary
	}
	if preference.Preferred == hfp.Standby {
		// Without preemption the standby keeps serving new connections until it
		// becomes unhealthy while the primary is healthy.
		if !standbyHealthy && primaryFresh && primary.Healthy {
			preference.Preferred = hfp.Primary
		}
		return preference.Preferred
	}
	return preference.Observe(true, true, primary, primaryFresh, standbyHealthy)
}

func monitorHFP(ctx context.Context, server *standby.Server, cfg standby.Config, alerts *events) {
	maxAge := cfg.HFPObservationInterval * time.Duration(cfg.HFPMissedTolerance+1)
	preference := hfp.NewPreference(true, true, cfg.HFPFailoverAfter, cfg.HFPFailbackAfter)
	started := time.Now()
	ticker := time.NewTicker(cfg.HFPPollInterval)
	defer ticker.Stop()
	httpClient := newHFPClient(cfg)
	var loss hfpLoss
	var hadPrimaryErr, hadStandbyErr bool
	var hfpLogger *slog.Logger
	if alerts != nil {
		hfpLogger = alerts.logger
	}
	booster := newDualPhaseController(server, cfg, hfpLogger)
	var sagWG sync.WaitGroup
	sagCtx, cancelSag := context.WithCancel(ctx)
	sagWG.Go(func() { booster.runLiveSagLoop(sagCtx) })
	defer func() {
		cancelSag()
		sagWG.Wait()
	}()
	for ctx.Err() == nil {
		var primary, standbyObs hfp.Observation
		var primaryFresh, standbyFresh bool
		var primaryErr, standbyErr error
		if cfg.HFPPrimaryURL != "" && cfg.HFPStandbyURL != "" {
			primary, primaryFresh, primaryErr, standbyObs, standbyFresh, standbyErr = readHFPURLs(ctx, httpClient, cfg.HFPPrimaryURL, cfg.HFPStandbyURL, maxAge)
		} else {
			primary, primaryFresh, primaryErr, standbyObs, standbyFresh, standbyErr = readHFPFiles(cfg.HFPStateDir, time.Now(), maxAge)
		}
		if ctx.Err() != nil {
			return
		}
		reportHFPReadError(ctx, hfpLogger, "primary", &hadPrimaryErr, primaryErr)
		reportHFPReadError(ctx, hfpLogger, "standby", &hadStandbyErr, standbyErr)
		primaryFresh = primaryFresh && !primary.ObservedAt.Before(started)
		standbyFresh = standbyFresh && !standbyObs.ObservedAt.Before(started)
		standbyHealthy := standbyFresh && standbyObs.Healthy
		previous := preference.Preferred
		current := observeHFPPreference(&preference, primary, primaryFresh, standbyHealthy, cfg.PreemptPrimary)
		if current != previous && !cfg.Probe.DecisionEnabled {
			server.SetPreferredLane(current)
			logging.Emit(ctx, hfpLogger, logging.LevelInfo, logging.Record{
				Action:  logging.EventStandbyHFPPreference,
				Outcome: logging.OutcomeSuccess,
				Attrs:   preferredPathAttrs(current),
			})
			var message string
			switch {
			case current == hfp.Standby:
				message = "Standby is preferred based on fresh HFP observations. New requests prefer the standby."
			case cfg.PreemptPrimary:
				message = "Primary HFP returned healthy with preemption enabled. New requests prefer the primary."
			case !standbyHealthy:
				message = "Standby became unhealthy while primary HFP is healthy. New requests prefer the primary."
			default:
				message = "Independent primary HFP recovery reached its threshold. New requests prefer the primary."
			}
			alerts.emit(report.PreferenceChanged, message)
		}
		booster.observeHFP(ctx, server.PreferredLane(), primary, primaryFresh, standbyHealthy)
		primaryHealthy := primaryFresh && primary.Healthy
		primaryMissed := primaryFresh && primary.ConsecutiveFailures >= cfg.HFPFailoverAfter
		standbyMissed := standbyFresh && standbyObs.ConsecutiveFailures >= cfg.HFPFailoverAfter
		next := loss.observe(primaryHealthy, standbyHealthy, primaryMissed, standbyMissed)
		if loss != next {
			switch next {
			case hfpBothMissed:
				alerts.emit(report.RedundancyLost, "Neither path can verify the HFP target. Target or shared failure is possible; no tunnel failure is attributed.")
			case hfpPrimaryMissed:
				alerts.emit(report.RedundancyLost, "The HFP target answered over standby but not over primary. The primary data path is unverified; the root cause is not established.")
			case hfpStandbyMissed:
				alerts.emit(report.RedundancyLost, "The HFP target answered over primary but not over standby. The standby data path is unverified; the root cause is not established.")
			case hfpNoLoss:
				alerts.emit(report.RedundancyRestored, "Both configured tunnel paths answered independent HFP probes again.")
			}
			loss = next
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type hfpLoss uint8

const (
	hfpNoLoss hfpLoss = iota
	hfpPrimaryMissed
	hfpStandbyMissed
	hfpBothMissed
)

func (loss hfpLoss) observe(primaryHealthy, standbyHealthy, primaryMissed, standbyMissed bool) hfpLoss {
	switch {
	case primaryMissed && standbyMissed:
		return hfpBothMissed
	case primaryMissed && standbyHealthy:
		return hfpPrimaryMissed
	case standbyMissed && primaryHealthy:
		return hfpStandbyMissed
	case primaryHealthy && standbyHealthy:
		return hfpNoLoss
	default:
		return loss // Missing or sub-threshold evidence cannot resolve an incident.
	}
}

func reportHFPReadError(ctx context.Context, logger *slog.Logger, lane string, active *bool, err error) {
	if (err != nil) == *active {
		return
	}
	*active = err != nil
	if err != nil {
		logging.Emit(ctx, logger, logging.LevelWarn, logging.Record{
			Action: logging.EventStandbyHFPReadFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_STANDBY_HFP_READ",
			Attrs: []slog.Attr{slog.String(logKeyLane, lane)},
		})
		return
	}
	logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
		Action: logging.EventStandbyHFPReadRecovered, Outcome: logging.OutcomeSuccess,
		Attrs: []slog.Attr{slog.String(logKeyLane, lane)},
	})
}

func readHFPURLs(
	ctx context.Context,
	client *http.Client,
	primaryURL, standbyURL string,
	maxAge time.Duration,
) (hfp.Observation, bool, error, hfp.Observation, bool, error) {
	var primary, standbyObs hfp.Observation
	var primaryFresh, standbyFresh bool
	var primaryErr, standbyErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		primary, primaryFresh, primaryErr = hfp.ReadObservationURL(ctx, client, primaryURL, time.Now, maxAge)
	}()
	go func() {
		defer wg.Done()
		standbyObs, standbyFresh, standbyErr = hfp.ReadObservationURL(ctx, client, standbyURL, time.Now, maxAge)
	}()
	wg.Wait()
	if primaryErr != nil {
		primaryErr = fmt.Errorf("read primary HFP URL: %w", primaryErr)
	}
	if standbyErr != nil {
		standbyErr = fmt.Errorf("read standby HFP URL: %w", standbyErr)
	}
	return primary, primaryFresh, primaryErr, standbyObs, standbyFresh, standbyErr
}

func applyStandbyEnvDefaults(
	values map[string]string,
	seenFlags map[string]bool,
	listen, httpListen, primary, fallback, hfpPrimaryURL, hfpStandbyURL *string,
	hedgeReserve *time.Duration,
	labUncalibrated *bool,
) error {
	for _, key := range []string{"FAILOVER_ENABLED", "FAILOVER_PRIMARY_ENABLED", "FAILOVER_STANDBY_ENABLED"} {
		if _, ok := values[key]; !ok {
			if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
				values[key] = strings.ToLower(raw)
			}
		}
	}
	if !seenFlags["listen"] {
		*listen = configuredValue(values, "FAILOVER_LISTEN", *listen)
	}
	if !seenFlags["http-listen"] && *httpListen == "" {
		*httpListen = configuredValue(values, "FAILOVER_HTTP_LISTEN", *httpListen)
	}
	if !seenFlags["primary"] && *primary == "" {
		*primary = configuredValue(values, "FAILOVER_PRIMARY", *primary)
	}
	if !seenFlags["standby"] && *fallback == "" {
		*fallback = configuredValue(values, "FAILOVER_STANDBY", *fallback)
	}
	if !seenFlags["hfp-primary-url"] && *hfpPrimaryURL == "" {
		*hfpPrimaryURL = configuredValue(values, "FAILOVER_PRIMARY_HFP_URL", *hfpPrimaryURL)
	}
	if !seenFlags["hfp-standby-url"] && *hfpStandbyURL == "" {
		*hfpStandbyURL = configuredValue(values, "FAILOVER_STANDBY_HFP_URL", *hfpStandbyURL)
	}
	if !seenFlags["hedge-attempt-reserve"] {
		if raw := configuredValue(values, "FAILOVER_HEDGE_ATTEMPT_RESERVE", ""); raw != "" {
			d, err := time.ParseDuration(raw)
			if err != nil {
				return fmt.Errorf("FAILOVER_HEDGE_ATTEMPT_RESERVE: %w", err)
			}
			*hedgeReserve = d
		}
	}
	if !seenFlags["lab-uncalibrated"] {
		if strings.EqualFold(configuredValue(values, "FAILOVER_LAB_UNCALIBRATED", ""), "true") {
			*labUncalibrated = true
		}
	}
	return nil
}

// configuredValue reads a YAML-derived failover setting first and falls back
// to the legacy environment variable when the key is absent.
// standbyHFPZAuth reads the /hfpz pair with the same YAML-over-environment
// precedence as other frontend settings, keeping the values untrimmed.
func standbyHFPZAuth(values map[string]string) (config.BasicCredentials, error) {
	merged := config.ParseEnvSlice(os.Environ())
	for key, value := range values {
		if value != "" {
			merged[key] = value
		}
	}
	auth, err := config.ParseHFPZCredentials(merged)
	if err != nil {
		return auth, fmt.Errorf("parse HFP credentials: %w", err)
	}
	return auth, nil
}

// newHFPClient builds the HFP observation poller. Redirects are not followed,
// so credentials are only ever sent to the configured URLs.
func newHFPClient(cfg standby.Config) *http.Client {
	client := &http.Client{Timeout: max(cfg.HFPObservationInterval, 250*time.Millisecond)}
	if cfg.HFPAuth.Enabled() {
		client.Transport = basicAuthTransport{auth: cfg.HFPAuth, next: http.DefaultTransport}
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return client
}

type basicAuthTransport struct {
	auth config.BasicCredentials
	next http.RoundTripper
}

func (t basicAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.SetBasicAuth(t.auth.Username, t.auth.Password.Reveal())
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("authenticated HFP request: %w", err)
	}
	return resp, nil
}

func configuredValue(values map[string]string, key, fallback string) string {
	if raw := strings.TrimSpace(values[key]); raw != "" {
		return raw
	}
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		return raw
	}
	return fallback
}

func resolveStandbyEndpoints(ctx context.Context, cfg *standby.Config, seenFlags map[string]bool, listenRaw, httpListenRaw, primaryRaw, standbyRaw string) error {
	var err error
	if cfg.Listen, err = resolveListenEndpoint(listenRaw); err != nil {
		return fmt.Errorf("invalid listen address: %w", err)
	}
	if strings.TrimSpace(httpListenRaw) != "" {
		if cfg.HTTPListen, err = resolveListenEndpoint(httpListenRaw); err != nil {
			return fmt.Errorf("invalid HTTP listen address: %w", err)
		}
	}
	if cfg.PrimaryEnabled {
		if primaryRaw == "" {
			return errors.New("-primary is required when failover.primary_enabled is true")
		}
		if seenFlags["primary"] {
			cfg.Primary, err = netip.ParseAddrPort(primaryRaw)
		} else {
			cfg.Primary, err = resolveBackendEndpoint(ctx, primaryRaw)
		}
		if err != nil {
			return fmt.Errorf("invalid primary address: %w", err)
		}
	}
	if cfg.StandbyEnabled {
		if standbyRaw == "" {
			return errors.New("-standby is required when failover.standby_enabled is true")
		}
		if seenFlags["standby"] {
			cfg.Standby, err = netip.ParseAddrPort(standbyRaw)
		} else {
			cfg.Standby, err = resolveBackendEndpoint(ctx, standbyRaw)
		}
		if err != nil {
			return fmt.Errorf("invalid standby address: %w", err)
		}
	}
	return nil
}

func resolveListenEndpoint(raw string) (netip.AddrPort, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, ":") {
		raw = "0.0.0.0" + raw
	}
	addr, err := netip.ParseAddrPort(raw)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("parse listen endpoint: %w", err)
	}
	return addr, nil
}

func resolveBackendEndpoint(ctx context.Context, raw string) (netip.AddrPort, error) {
	raw = strings.TrimSpace(raw)
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap, nil
	}
	host, portRaw, err := net.SplitHostPort(raw)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("split backend endpoint: %w", err)
	}
	port, err := strconv.ParseUint(portRaw, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, errors.New("backend port must be in 1..65535")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return netip.AddrPort{}, fmt.Errorf("resolve backend %q: %w", host, err)
		}
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}

func refreshHostnameEndpoints(ctx context.Context, logger *slog.Logger, server *standby.Server, primaryRaw, standbyRaw string) {
	refreshHostnameEndpointsEvery(ctx, logger, server, primaryRaw, standbyRaw, 5*time.Second)
}

func refreshHostnameEndpointsEvery(ctx context.Context, logger *slog.Logger, server *standby.Server, primaryRaw, standbyRaw string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	refreshFailed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refreshHostnameEndpointsOnce(ctx, logger, server, primaryRaw, standbyRaw, &refreshFailed)
		}
	}
}

func refreshHostnameEndpointsOnce(ctx context.Context, logger *slog.Logger, server *standby.Server, primaryRaw, standbyRaw string, refreshFailed *bool) {
	p, pErr := resolveBackendEndpoint(ctx, primaryRaw)
	sb, sErr := resolveBackendEndpoint(ctx, standbyRaw)
	if ctx.Err() != nil {
		return
	}
	err := endpointRefreshError(primaryRaw, pErr, standbyRaw, sErr)
	reportHostnameRefresh(ctx, logger, refreshFailed, err)
	if err == nil {
		server.SetEndpoints(p, sb)
	}
}

func endpointRefreshError(primaryRaw string, primaryErr error, standbyRaw string, standbyErr error) error {
	var errs []error
	if primaryErr != nil {
		errs = append(errs, fmt.Errorf("primary %s: %w", primaryRaw, primaryErr))
	}
	if standbyErr != nil {
		errs = append(errs, fmt.Errorf("standby %s: %w", standbyRaw, standbyErr))
	}
	return errors.Join(errs...)
}

func reportHostnameRefresh(ctx context.Context, logger *slog.Logger, failing *bool, err error) {
	if err == nil {
		if !*failing {
			return
		}
		*failing = false
		logging.Emit(ctx, logger, logging.LevelInfo, logging.Record{
			Action: logging.EventStandbyHostnameRefreshOk, Outcome: logging.OutcomeSuccess,
		})
		return
	}
	if !*failing {
		*failing = true
		logging.Emit(ctx, logger, logging.LevelWarn, logging.Record{
			Action: logging.EventStandbyHostnameRefreshFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_STANDBY_HOSTNAME_REFRESH",
		})
		return
	}
	logging.Emit(ctx, logger, logging.LevelDebug, logging.Record{
		Action: logging.EventStandbyHostnameRefreshFailed, Outcome: logging.OutcomeFailure, Err: err, ErrorCode: "E_STANDBY_HOSTNAME_REFRESH",
	})
}

func readHFPFiles(dir string, now time.Time, maxAge time.Duration) (hfp.Observation, bool, error, hfp.Observation, bool, error) {
	primary, primaryFresh, primaryErr := hfp.ReadObservation(filepath.Join(dir, "primary", "observation.json"), now, maxAge)
	standby, standbyFresh, standbyErr := hfp.ReadObservation(filepath.Join(dir, "standby", "observation.json"), now, maxAge)
	if primaryErr != nil {
		primaryErr = fmt.Errorf("read primary HFP file: %w", primaryErr)
	}
	if standbyErr != nil {
		standbyErr = fmt.Errorf("read standby HFP file: %w", standbyErr)
	}
	return primary, primaryFresh, primaryErr, standby, standbyFresh, standbyErr
}

func yamlEnabled(values map[string]string, key string) bool {
	value, ok := values[key]
	return !ok || value == "true"
}
