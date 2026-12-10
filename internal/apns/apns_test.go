package apns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
)

type seen struct {
	proto   int
	path    string
	headers http.Header
	body    map[string]any
}

type fakeAPNs struct {
	t   *testing.T
	pub *ecdsa.PublicKey
	mu  sync.Mutex
	got []seen
	// answers maps a device token to a status and reason.
	answers map[string][2]string
}

func (f *fakeAPNs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	f.got = append(f.got, seen{proto: r.ProtoMajor, path: r.URL.Path, headers: r.Header.Clone(), body: body})
	f.mu.Unlock()

	if !f.validJWT(strings.TrimPrefix(r.Header.Get("authorization"), "bearer ")) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"reason":"InvalidProviderToken"}`))
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/3/device/")
	if a, ok := f.answers[token]; ok {
		w.WriteHeader(map[string]int{"400": 400, "410": 410, "429": 429}[a[0]])
		_, _ = w.Write([]byte(`{"reason":"` + a[1] + `"}`))
		return
	}
	w.Header().Set("apns-id", "abc")
	w.WriteHeader(http.StatusOK)
}

// validJWT checks the ES256 provider token like Apple does.
func (f *fakeAPNs) validJWT(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return false
	}
	var header, claims map[string]any
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(h, &header) != nil || json.Unmarshal(c, &claims) != nil {
		return false
	}
	if header["alg"] != "ES256" || header["kid"] != "KEYID12345" || claims["iss"] != "TEAMID1234" {
		return false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return ecdsa.Verify(f.pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func newTestClient(t *testing.T, answers map[string][2]string) (*Client, *fakeAPNs) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	p8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	fake := &fakeAPNs{t: t, pub: &key.PublicKey, answers: answers}
	srv := httptest.NewUnstartedServer(fake)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	c, err := New(Config{KeyPEM: p8, KeyID: "KEYID12345", TeamID: "TEAMID1234", Topic: "com.Neko-Nik-Org.nops"})
	if err != nil {
		t.Fatal(err)
	}
	c.http = srv.Client()
	c.prodURL = srv.URL
	c.devURL = srv.URL + "/sandbox"
	return c, fake
}

func device(token, env string) gateway.Device {
	return gateway.Device{Identifier: "dev", Provider: gateway.ProviderAPNs, PushToken: token, APNsEnvironment: env}
}

func TestSendAlert(t *testing.T) {
	c, fake := newTestClient(t, nil)
	tok := strings.Repeat("ab", 32)
	out, err := c.Send(context.Background(), device(tok, gateway.EnvProduction), gateway.Push{
		Type: gateway.TypeAlert, Priority: gateway.PriorityHigh, CollapseID: "c1",
		TTL: time.Hour, Ciphertext: []byte{1, 2, 3},
	})
	if out != gateway.Delivered || err != nil {
		t.Fatalf("Send = %v, %v", out, err)
	}
	got := fake.got[0]
	if got.proto != 2 {
		t.Errorf("used HTTP/%d, APNs needs HTTP/2", got.proto)
	}
	if got.path != "/3/device/"+tok {
		t.Errorf("path = %s", got.path)
	}
	for k, want := range map[string]string{
		"apns-topic": "com.Neko-Nik-Org.nops", "apns-push-type": "alert", "apns-priority": "10", "apns-collapse-id": "c1",
	} {
		if v := got.headers.Get(k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	if got.headers.Get("apns-expiration") == "" {
		t.Error("apns-expiration missing")
	}
	aps := got.body["aps"].(map[string]any)
	if aps["mutable-content"] != float64(1) || aps["interruption-level"] != "time-sensitive" {
		t.Errorf("aps = %v", aps)
	}
	if got.body["nops-subject"] != base64.StdEncoding.EncodeToString([]byte{1, 2, 3}) {
		t.Errorf("nops-subject = %v", got.body["nops-subject"])
	}
}

func TestSendCriticalAndBackground(t *testing.T) {
	c, fake := newTestClient(t, nil)
	tok := strings.Repeat("cd", 32)
	ctx := context.Background()
	c.Send(ctx, device(tok, gateway.EnvProduction), gateway.Push{Type: gateway.TypeAlert, Priority: gateway.PriorityCritical, Ciphertext: []byte{1}})
	c.Send(ctx, device(tok, gateway.EnvProduction), gateway.Push{Type: gateway.TypeBackground, Priority: gateway.PriorityHigh, Ciphertext: []byte{1}})

	crit := fake.got[0].body["aps"].(map[string]any)
	if crit["interruption-level"] != "critical" || crit["sound"].(map[string]any)["critical"] != float64(1) {
		t.Errorf("critical aps = %v", crit)
	}
	bg := fake.got[1]
	if bg.headers.Get("apns-push-type") != "background" || bg.headers.Get("apns-priority") != "5" {
		t.Errorf("background headers = %v", bg.headers)
	}
	if aps := bg.body["aps"].(map[string]any); aps["content-available"] != float64(1) || aps["alert"] != nil {
		t.Errorf("background aps = %v", aps)
	}
}

func TestSendDevelopmentEndpoint(t *testing.T) {
	c, fake := newTestClient(t, nil)
	tok := strings.Repeat("ef", 32)
	c.Send(context.Background(), device(tok, gateway.EnvDevelopment), gateway.Push{Type: gateway.TypeAlert, Priority: gateway.PriorityNormal, Ciphertext: []byte{1}})
	if fake.got[0].path != "/sandbox/3/device/"+tok {
		t.Fatalf("path = %s, want the development endpoint", fake.got[0].path)
	}
	if fake.got[0].headers.Get("apns-priority") != "5" {
		t.Errorf("normal priority should map to 5")
	}
}

func TestSendClassifiesErrors(t *testing.T) {
	gone := strings.Repeat("01", 32)
	bad := strings.Repeat("02", 32)
	busy := strings.Repeat("03", 32)
	c, _ := newTestClient(t, map[string][2]string{
		gone: {"410", "Unregistered"},
		bad:  {"400", "BadDeviceToken"},
		busy: {"429", "TooManyRequests"},
	})
	push := gateway.Push{Type: gateway.TypeAlert, Priority: gateway.PriorityHigh, Ciphertext: []byte{1}}
	for tok, want := range map[string]gateway.Outcome{gone: gateway.Gone, bad: gateway.Gone, busy: gateway.Failed} {
		out, err := c.Send(context.Background(), device(tok, gateway.EnvProduction), push)
		if out != want || err == nil {
			t.Errorf("token %s: outcome %v, err %v; want %v", tok[:4], out, err, want)
		}
		if err != nil && strings.Contains(err.Error(), tok) {
			t.Errorf("error leaks the device token: %v", err)
		}
	}
}

func TestProviderTokenIsCachedAndRenewed(t *testing.T) {
	c, _ := newTestClient(t, nil)
	now := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return now }
	a, _ := c.providerToken()
	b, _ := c.providerToken()
	if a != b {
		t.Fatal("token not cached")
	}
	now = now.Add(tokenLifetime + time.Second)
	if d, _ := c.providerToken(); d == a {
		t.Fatal("token not renewed after its lifetime")
	}
}

func TestNewRejectsBadKey(t *testing.T) {
	if _, err := New(Config{KeyPEM: []byte("nope"), KeyID: "k", TeamID: "t", Topic: "x"}); err == nil {
		t.Fatal("bad key accepted")
	}
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
}
