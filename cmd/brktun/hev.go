//go:build linux

package main

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/dannkenn/brktun/internal/config"
	"github.com/dannkenn/brktun/internal/runtime/hev"
)

// launchHev supervises Hev. onlyProxy marks a gateway without GOST, whose HFP
// lane is unusable while Hev is not ready.
func launchHev(ctx context.Context, cfg config.HevConfig, onlyProxy bool, readiness *readinessServer, logger *slog.Logger) func() {
	service := new(hev.Service)
	ctx, cancel := context.WithCancel(ctx)
	if readiness != nil {
		readiness.mu.Lock()
		readiness.hevReady = service.Ready
		readiness.hfpRequiresHev = onlyProxy
		readiness.mu.Unlock()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		service.Run(ctx, cfg, logger.With(logKeyComponent, "hev"))
	}()
	return func() {
		cancel()
		<-done
	}
}

func (r *readinessServer) serveHevReadiness(w http.ResponseWriter, req *http.Request) {
	r.mu.RLock()
	ready := r.hevReady
	closed := r.closed
	r.mu.RUnlock()
	if ready == nil {
		http.NotFound(w, req)
		return
	}
	select {
	case <-r.stopping:
		closed = true
	default:
	}
	w.Header().Set("Cache-Control", "no-store")
	if closed || !ready() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}
