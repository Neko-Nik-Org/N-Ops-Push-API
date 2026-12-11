// Package health serves GET /health for Docker and load balancers, and a
// tiny client for the container's HEALTHCHECK.
package health

import (
	"fmt"
	"net/http"
	"time"
)

// Handler answers {"status":"ok"}. The gateway keeps no state, so being able
// to answer is the health check.
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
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
