package gateway_test

// This test runs the whole path with the real APNs and FCM clients:
// Main API seals and signs -> gateway checks -> provider client -> fake
// Apple/Google server -> the device decrypts what arrived.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/apns"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/fcm"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
	"github.com/Neko-Nik-Org/N-Ops-Push-API/pkg/e2e"
)

// recorder is a fake Apple + Google: it accepts everything and keeps the
// "nops-subject" of each push.
type recorder struct {
	mu       sync.Mutex
	subjects []string
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/token" {
		_, _ = w.Write([]byte(`{"access_token":"t","expires_in":3600}`))
		return
	}
	var body map[string]any
	_ = json.NewDecoder(req.Body).Decode(&body)
	subject, _ := body["nops-subject"].(string) // APNs shape
	if msg, ok := body["message"].(map[string]any); ok {
		subject = msg["data"].(map[string]any)["nops-subject"].(string) // FCM shape
	}
	r.mu.Lock()
	r.subjects = append(r.subjects, subject)
	r.mu.Unlock()
	_, _ = w.Write([]byte(`{}`))
}

func TestPipeline(t *testing.T) {
	rec := &recorder{}
	srv := httptest.NewUnstartedServer(rec)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	// Real provider clients, pointed at the fake.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	apnsClient, err := apns.New(apns.Config{
		KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}),
		KeyID:  "KEYID12345", TeamID: "TEAMID1234", Topic: "com.Neko-Nik-Org.nops",
	})
	if err != nil {
		t.Fatal(err)
	}
	apnsClient.WithEndpoints(srv.URL, srv.URL, srv.Client())

	saKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	saDER, _ := x509.MarshalPKCS8PrivateKey(saKey)
	sa, _ := json.Marshal(map[string]string{
		"type": "service_account", "client_email": "push@demo.iam.gserviceaccount.com",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: saDER})),
		"token_uri":   srv.URL + "/token",
	})
	fcmClient, err := fcm.New("demo", sa)
	if err != nil {
		t.Fatal(err)
	}
	fcmClient.WithEndpoint(srv.URL+"/send", srv.Client())

	gw := gateway.New(gateway.NewMemoryStore(), apnsClient, fcmClient, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// The Main API's signer key, and two devices with their own keys.
	signer, _ := rsa.GenerateKey(rand.Reader, 2048)
	signerPEM, _ := e2e.MarshalPublicKeyPEM(&signer.PublicKey)
	type phone struct {
		id, provider, token, env string
		key                      *rsa.PrivateKey
	}
	phones := []phone{
		{id: "iphone-1", provider: gateway.ProviderAPNs, token: strings.Repeat("ab", 32), env: gateway.EnvProduction},
		{id: "pixel-1", provider: gateway.ProviderFCMFID, token: "fid-abcdefghijklmnopqr"},
	}
	ctx := context.Background()
	var batch []gateway.Notification
	for i := range phones {
		p := &phones[i]
		p.key, _ = rsa.GenerateKey(rand.Reader, 2048)
		sig, _ := e2e.Sign(signer, []byte(p.id))
		if err := gw.Register(ctx, gateway.Registration{
			DeviceIdentifier: p.id, DeviceIdentifierSignature: sig, SignerPublicKeyPEM: string(signerPEM),
			Provider: p.provider, PushToken: p.token, APNsEnvironment: p.env,
		}); err != nil {
			t.Fatalf("register %s: %v", p.id, err)
		}
		env, err := e2e.SealAndSign(signer, &p.key.PublicKey, p.id, p.token,
			e2e.Options{Priority: "critical"}, []byte("PANIC: building A, "+p.id))
		if err != nil {
			t.Fatal(err)
		}
		batch = append(batch, gateway.Notification{
			DeviceIdentifier: env.DeviceIdentifier, PushTokenHash: env.PushTokenHash,
			Ciphertext: env.Ciphertext, Signature: env.Signature,
			Type: env.Type, Priority: env.Priority, CollapseID: env.CollapseID, TTLSeconds: env.TTLSeconds,
		})
	}

	res, err := gw.Deliver(ctx, batch)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 2 || res.Failed != 0 || len(res.Unknown) != 0 {
		t.Fatalf("result = %+v", res)
	}

	// Each phone can decrypt exactly one of the pushes that reached the
	// provider: its own. The gateway and the provider saw only ciphertext.
	for _, p := range phones {
		opened := 0
		for _, s := range rec.subjects {
			ct, _ := base64.StdEncoding.DecodeString(s)
			if pt, err := e2e.Open(p.key, ct); err == nil {
				if string(pt) != "PANIC: building A, "+p.id {
					t.Errorf("%s decrypted %q", p.id, pt)
				}
				opened++
			}
		}
		if opened != 1 {
			t.Errorf("%s could open %d pushes, want 1", p.id, opened)
		}
	}
}
