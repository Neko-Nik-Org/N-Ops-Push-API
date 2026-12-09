// Package health serves GET /health for Docker and load balancers, and a
// tiny client for the container's HEALTHCHECK.
package health

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Counter reports how many devices are registered.
type Counter interface {
	DeviceCount(ctx context.Context) (int, error)
}

// Handler answers {"status":"ok","devices":N}, or 503 if the store fails.
func Handler(c Counter) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		w.Header().Set("Content-Type", "application/json")
		n, err := c.DeviceCount(ctx)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "error"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "devices": n})
	})
	return mux
}

// Check calls the health endpoint at addr and returns an error unless it
// answers 200. Used by "nops-push healthcheck" because the container has no
// shell or curl.
func Check(addr string) error {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health: status %d", resp.StatusCode)
	}
	return nil
}
