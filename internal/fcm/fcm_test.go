package fcm

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
)

type fakeGoogle struct {
	t          *testing.T
	pub        *rsa.PublicKey
	mu         sync.Mutex
	tokenCalls int
	sends      []map[string]any
	// sendStatus and sendBody answer message sends when set.
	sendStatus int
	sendBody   string
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/token":
		f.tokenCalls++
		if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			http.Error(w, "bad grant", 400)
			return
		}
		if !f.validJWT(r.Form.Get("assertion")) {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"ya29.test","expires_in":3600,"token_type":"Bearer"}`))
	case "/v1/projects/demo-project/messages:send":
		if r.Header.Get("Authorization") != "Bearer ya29.test" {
			w.WriteHeader(401)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.sends = append(f.sends, body)
		if f.sendStatus != 0 {
			w.WriteHeader(f.sendStatus)
			_, _ = w.Write([]byte(f.sendBody))
			return
		}
		_, _ = w.Write([]byte(`{"name":"projects/demo-project/messages/1"}`))
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeGoogle) validJWT(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	var claims map[string]any
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(c, &claims) != nil || claims["iss"] != "push@demo-project.iam.gserviceaccount.com" ||
		claims["scope"] != scope || !strings.HasSuffix(claims["aud"].(string), "/token") {
		return false
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, digest[:], sig) == nil
}

func newTestClient(t *testing.T) (*Client, *fakeGoogle) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeGoogle{t: t, pub: &key.PublicKey}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	der, _ := x509.MarshalPKCS8PrivateKey(key)
	sa, _ := json.Marshal(map[string]string{
		"type":         "service_account",
		"project_id":   "demo-project",
		"client_email": "push@demo-project.iam.gserviceaccount.com",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"token_uri":    srv.URL + "/token",
	})
	c, err := New("demo-project", sa)
	if err != nil {
		t.Fatal(err)
	}
	c.sendURL = srv.URL + "/v1/projects/demo-project/messages:send"
	return c, fake
}

func TestSendDataOnlyMessage(t *testing.T) {
	c, fake := newTestClient(t)
	d := gateway.Device{Provider: gateway.ProviderFCMToken, PushToken: "tok-123"}
	out, err := c.Send(context.Background(), d, gateway.Push{
		Type: gateway.TypeAlert, Priority: gateway.PriorityHigh, CollapseID: "c1",
		TTL: 2 * time.Hour, Ciphertext: []byte{9, 8, 7},
	})
	if out != gateway.Delivered || err != nil {
		t.Fatalf("Send = %v, %v", out, err)
	}
	msg := fake.sends[0]["message"].(map[string]any)
	if msg["token"] != "tok-123" || msg["fid"] != nil {
		t.Errorf("target = %v / %v", msg["token"], msg["fid"])
	}
	if msg["notification"] != nil {
		t.Error("message has a notification block; it must be data-only")
	}
	data := msg["data"].(map[string]any)
	if data["nops-subject"] != base64.StdEncoding.EncodeToString([]byte{9, 8, 7}) || data["nops-type"] != "alert" {
		t.Errorf("data = %v", data)
	}
	android := msg["android"].(map[string]any)
	if android["priority"] != "HIGH" || android["collapse_key"] != "c1" || android["ttl"] != "7200s" {
		t.Errorf("android = %v", android)
	}
}

func TestSendToFID(t *testing.T) {
	c, fake := newTestClient(t)
	d := gateway.Device{Provider: gateway.ProviderFCMFID, PushToken: "fid-abcdefghijklmnop"}
	if out, err := c.Send(context.Background(), d, gateway.Push{Type: gateway.TypeAlert, Priority: gateway.PriorityNormal, Ciphertext: []byte{1}}); out != gateway.Delivered {
		t.Fatalf("Send = %v, %v", out, err)
	}
	msg := fake.sends[0]["message"].(map[string]any)
	if msg["fid"] != "fid-abcdefghijklmnop" || msg["token"] != nil {
		t.Errorf("target = %v", msg)
	}
	if msg["android"].(map[string]any)["priority"] != "NORMAL" {
		t.Error("normal priority not mapped to NORMAL")
	}
}

func TestAccessTokenIsCached(t *testing.T) {
	c, fake := newTestClient(t)
	d := gateway.Device{Provider: gateway.ProviderFCMToken, PushToken: "tok"}
	p := gateway.Push{Type: gateway.TypeAlert, Priority: gateway.PriorityHigh, Ciphertext: []byte{1}}
	for i := 0; i < 3; i++ {
		if out, err := c.Send(context.Background(), d, p); out != gateway.Delivered {
			t.Fatalf("Send = %v, %v", out, err)
		}
	}
	if fake.tokenCalls != 1 {
		t.Fatalf("token endpoint called %d times, want 1", fake.tokenCalls)
	}
}

func TestSendClassifiesErrors(t *testing.T) {
	tests := []struct {
		status int
		body   string
		want   gateway.Outcome
	}{
		{404, `{"error":{"code":404,"status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}`, gateway.Gone},
		{400, `{"error":{"code":400,"status":"INVALID_ARGUMENT"}}`, gateway.Failed},
		{429, `{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"QUOTA_EXCEEDED"}]}}`, gateway.Failed},
		{503, `not json`, gateway.Failed},
	}
	for _, tt := range tests {
		c, fake := newTestClient(t)
		fake.sendStatus, fake.sendBody = tt.status, tt.body
		out, err := c.Send(context.Background(), gateway.Device{Provider: gateway.ProviderFCMToken, PushToken: "secret-token"},
			gateway.Push{Type: gateway.TypeAlert, Priority: gateway.PriorityHigh, Ciphertext: []byte{1}})
		if out != tt.want || err == nil {
			t.Errorf("status %d: outcome %v, err %v; want %v", tt.status, out, err, tt.want)
		}
		if err != nil && strings.Contains(err.Error(), "secret-token") {
			t.Errorf("error leaks the token: %v", err)
		}
	}
}

func TestNewRejectsBadServiceAccount(t *testing.T) {
	for _, in := range []string{`not json`, `{"type":"authorized_user"}`, `{"type":"service_account","client_email":"a","private_key":"nope"}`} {
		if _, err := New("p", []byte(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
}
