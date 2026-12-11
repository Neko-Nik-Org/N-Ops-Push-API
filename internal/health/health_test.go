package health

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandler(t *testing.T) {
	srv := httptest.NewServer(Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"status":"ok"`) {
		t.Fatalf("got %d %s", resp.StatusCode, body)
	}
	if err := Check(strings.TrimPrefix(srv.URL, "http://")); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestCheckFailsWhenDown(t *testing.T) {
	srv := httptest.NewServer(Handler())
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Close()
	if err := Check(addr); err == nil {
		t.Fatal("Check passed against a closed server")
	}
}
