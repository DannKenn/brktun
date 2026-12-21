package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

type Kind string

const (
	PreferenceChanged      Kind = "preference-changed"
	RedundancyLost         Kind = "redundancy-lost"
	RedundancyRestored     Kind = "redundancy-restored"
	ConnectRecoveryCluster Kind = "connect-recovery-cluster"
)

var kinds = [...]Kind{PreferenceChanged, RedundancyLost, RedundancyRestored, ConnectRecoveryCluster}

type Event struct {
	Kind       Kind      `json:"kind"`
	ObservedAt time.Time `json:"observed_at"`
	Message    string    `json:"message"`
}

// Publish stores the latest event of its kind. Individual events are logged by
// the producer; the control-plane spool bounds unattended backlog by coalescing.
func Publish(dir string, event Event) (retErr error) {
	if !validEvent(event) {
		return errors.New("invalid standby alert")
	}
	file, err := os.CreateTemp(dir, ".standby-event-")
	if err != nil {
		return fmt.Errorf("create standby alert file: %w", err)
	}
	return writeEventTempFile(file, dir, event)
}

type eventTempFile interface {
	io.WriteCloser
	Name() string
}

func writeEventTempFile(file eventTempFile, dir string, event Event) (retErr error) {
	defer func() {
		if err := os.Remove(file.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			retErr = errors.Join(retErr, err)
		}
	}()
	writeErr := json.NewEncoder(file).Encode(event)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(dir, string(event.Kind)+".json")); err != nil {
		return fmt.Errorf("publish standby alert: %w", err)
	}
	return nil
}

func validEvent(event Event) bool {
	if event.ObservedAt.IsZero() || event.Message == "" || len(event.Message) > 1024 {
		return false
	}
	for _, kind := range kinds {
		if event.Kind == kind {
			return true
		}
	}
	return false
}

// Cluster detects a bounded rolling set of recovered requests. A cluster
// alerts once and rearms after an entire window without another recovery.
// Neither it nor the event spool reads or updates route preference.
type Cluster struct {
	mu          sync.Mutex
	times       []time.Time
	window      time.Duration
	next, count int
	last        time.Time
	latched     bool
}

func NewCluster(threshold int, window time.Duration) (*Cluster, error) {
	if threshold < 1 || threshold > 1024 || window <= 0 {
		return nil, errors.New("cluster requires a positive window and threshold in [1,1024]")
	}
	return &Cluster{times: make([]time.Time, threshold), window: window}, nil
}

func (c *Cluster) Add(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Before(c.last) {
		now = c.last
	}
	if now.Sub(c.last) >= c.window {
		c.count, c.latched = 0, false
	}
	c.last = now
	c.times[c.next] = now
	c.next = (c.next + 1) % len(c.times)
	if c.count < len(c.times) {
		c.count++
	}
	if c.latched || c.count < len(c.times) || now.Sub(c.times[c.next]) >= c.window {
		return false
	}
	c.latched = true
	return true
}

type Reporter struct {
	client   *http.Client
	endpoint string
}

func NewReporter(endpoint string, timeout time.Duration) (*Reporter, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || timeout <= 0 {
		return nil, errors.New("standby webhook requires an HTTPS endpoint and positive timeout")
	}
	client := &http.Client{
		Transport:     &http.Transport{},
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Reporter{client: client, endpoint: endpoint}, nil
}

// DeliverPending is called by one notification process in the management
// network. The in-flight slot is never written by producers, so delivering an
// older event cannot delete a new event of the same kind. A retry reuses the
// same Idempotency-Key when the webhook receiver supports it.
func (r *Reporter) DeliverPending(ctx context.Context, dir string) error {
	var failures []error
	for _, kind := range kinds {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("deliver standby alerts: %w", err)
		}
		if err := r.deliverKind(ctx, dir, kind); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", kind, err))
		}
	}
	return errors.Join(failures...)
}

// ErrDiscardedInvalidAlert indicates a malformed or oversized alert record was
// permanently removed from the spool and will not be retried.
var ErrDiscardedInvalidAlert = errors.New("discarded invalid alert record")

func (r *Reporter) deliverKind(ctx context.Context, dir string, kind Kind) error {
	pending := filepath.Join(dir, string(kind)+".json")
	inFlight := filepath.Join(dir, string(kind)+".sending.json")
	if _, err := os.Stat(inFlight); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(pending, inFlight); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return fmt.Errorf("claim standby alert: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("check in-flight standby alert: %w", err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open standby alert directory: %w", err)
	}
	file, openErr := root.Open(string(kind) + ".sending.json")
	if err := errors.Join(openErr, root.Close()); err != nil {
		return err
	}
	body, readErr := io.ReadAll(io.LimitReader(file, 8193))
	if err := errors.Join(readErr, file.Close()); err != nil {
		return err
	}
	var event Event
	if len(body) > 8192 || json.Unmarshal(body, &event) != nil || event.Kind != kind || !validEvent(event) {
		return errors.Join(ErrDiscardedInvalidAlert, os.Remove(inFlight))
	}
	if err := r.post(ctx, event, body); err != nil {
		return err
	}
	if err := os.Remove(inFlight); err != nil {
		return fmt.Errorf("remove delivered standby alert: %w", err)
	}
	return nil
}

func (r *Reporter) post(ctx context.Context, event Event, body []byte) (retErr error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", string(event.Kind)+"-"+strconv.FormatInt(event.ObservedAt.UnixNano(), 10))
	resp, err := r.client.Do(req)
	if err != nil {
		// net/http wraps errors with the URL, which may carry credentials.
		return errors.New("webhook request failed")
	}
	defer func() { retErr = errors.Join(retErr, resp.Body.Close()) }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
