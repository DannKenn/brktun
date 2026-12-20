//go:build linux

package contracts

import (
	"context"
	"errors"
	"net/url"

	"github.com/dannkenn/brktun/internal/health"
)

const (
	ProbeNetworkTCP  = "tcp"
	ProbeNetworkTCP4 = "tcp4"
	ProbeNetworkTCP6 = "tcp6"
)

// ProbeNetworkFor selects the dial network for probe traffic. Conflicting
// IPv4+IPv6 disable flags are rejected by config validation; if both reach a
// caller anyway, fall back to unconstrained tcp rather than an arbitrary family.
func ProbeNetworkFor(disableIPv4, disableIPv6 bool) string {
	switch {
	case disableIPv4 && disableIPv6:
		return ProbeNetworkTCP
	case disableIPv4:
		return ProbeNetworkTCP6
	case disableIPv6:
		return ProbeNetworkTCP4
	default:
		return ProbeNetworkTCP
	}
}

type ProbeResult struct {
	Status health.Status
	Detail string
}

type Probe interface {
	Probe(ctx context.Context) (ProbeResult, error)
}

// ProbeRequestError strips the request URL from an *url.Error when the
// probe target is operator input (StatusOnly): the underlying cause stays,
// the URL (possibly carrying a token) never reaches logs or events.
func ProbeRequestError(err error, statusOnly bool) error {
	var urlErr *url.Error
	if statusOnly && errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}
