package health

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type counter struct {
	n   int
	err error
}

func (c counter) DeviceCount(context.Context) (int, error) { return c.n, c.err }

func TestHandler(t *testing.T) {
	srv := httptest.NewServer(Handler(counter{n: 7}))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"devices":7`) {
		t.Fatalf("got %d %s", resp.StatusCode, body)
	}
	if err := Check(strings.TrimPrefix(srv.URL, "http://")); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestHandlerStoreError(t *testing.T) {
	srv := httptest.NewServer(Handler(counter{err: errors.New("disk")}))
	defer srv.Close()
	if err := Check(strings.TrimPrefix(srv.URL, "http://")); err == nil {
		t.Fatal("Check passed while the store fails")
	}
}
