package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/pkg/e2e"
)

// fakeSender records sends and answers with a fixed outcome.
type fakeSender struct {
	mu      sync.Mutex
	outcome Outcome
	sent    []Push
}

func (f *fakeSender) Send(_ context.Context, _ Device, p Push) (Outcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, p)
	if f.outcome != Delivered {
		return f.outcome, errors.New("fake provider error")
	}
	return Delivered, nil
}

func (f *fakeSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

type fixture struct {
	gw      *Gateway
	store   *MemoryStore
	apns    *fakeSender
	fcm     *fakeSender
	signer  *rsa.PrivateKey
	pubPEM  string
	device  *rsa.PrivateKey
	fcmTok  string
	apnsTok string
}

var (
	keyOnce   sync.Once
	keySigner *rsa.PrivateKey
	keyDevice *rsa.PrivateKey
	keyOther  *rsa.PrivateKey
)

func testKeys(t *testing.T) (signer, device, other *rsa.PrivateKey) {
	keyOnce.Do(func() {
		var err error
		for _, k := range []**rsa.PrivateKey{&keySigner, &keyDevice, &keyOther} {
			if *k, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
				panic(err)
			}
		}
	})
	return keySigner, keyDevice, keyOther
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	signer, device, _ := testKeys(t)
	pubPEM, err := e2e.MarshalPublicKeyPEM(&signer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		store:   NewMemoryStore(),
		apns:    &fakeSender{},
		fcm:     &fakeSender{},
		signer:  signer,
		pubPEM:  string(pubPEM),
		device:  device,
		fcmTok:  "fcm-token-" + strings.Repeat("a", 40),
		apnsTok: strings.Repeat("ab", 32),
	}
	f.gw = New(f.store, f.apns, f.fcm, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return f
}

func (f *fixture) sign(t *testing.T, msg []byte) []byte {
	t.Helper()
	sig, err := e2e.Sign(f.signer, msg)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (f *fixture) register(t *testing.T, id, provider, token, env string) error {
	t.Helper()
	return f.gw.Register(context.Background(), Registration{
		DeviceIdentifier:          id,
		DeviceIdentifierSignature: f.sign(t, []byte(id)),
		SignerPublicKeyPEM:        f.pubPEM,
		Provider:                  provider,
		PushToken:                 token,
		APNsEnvironment:           env,
	})
}

// notification builds a correctly encrypted and signed entry.
func (f *fixture) notification(t *testing.T, id, token, text string) Notification {
	t.Helper()
	ct, err := e2e.Seal(&f.device.PublicKey, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	n := Notification{
		DeviceIdentifier: id, PushTokenHash: e2e.PushTokenHash(token), Ciphertext: ct,
		Type: TypeAlert, Priority: PriorityHigh, CollapseID: "c-1", TTLSeconds: 3600,
	}
	n.Signature = f.sign(t, e2e.SigningInput(e2e.Fields{
		DeviceIdentifier: n.DeviceIdentifier, PushTokenHash: n.PushTokenHash, Type: n.Type,
		Priority: n.Priority, CollapseID: n.CollapseID, TTLSeconds: n.TTLSeconds, Ciphertext: n.Ciphertext,
	}))
	return n
}

func TestRegisterValidation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	good := Registration{
		DeviceIdentifier: "dev-1", DeviceIdentifierSignature: f.sign(t, []byte("dev-1")),
		SignerPublicKeyPEM: f.pubPEM, Provider: ProviderFCMToken, PushToken: f.fcmTok,
	}
	if err := f.gw.Register(ctx, good); err != nil {
		t.Fatalf("valid registration: %v", err)
	}

	tests := []struct {
		name   string
		change func(*Registration)
		code   string
	}{
		{"bad identifier", func(r *Registration) { r.DeviceIdentifier = "has space" }, "INVALID_DEVICE_IDENTIFIER"},
		{"bad key", func(r *Registration) { r.SignerPublicKeyPEM = "nope" }, "INVALID_SIGNER_PUBLIC_KEY"},
		{"bad signature", func(r *Registration) { r.DeviceIdentifierSignature = []byte("x") }, "INVALID_SIGNATURE"},
		{"bad provider", func(r *Registration) { r.Provider = "sms" }, "INVALID_PROVIDER"},
		{"short fcm token", func(r *Registration) { r.PushToken = "short" }, "INVALID_PUSH_TOKEN"},
		{"env on fcm", func(r *Registration) { r.APNsEnvironment = EnvProduction }, "INVALID_APNS_ENVIRONMENT"},
		{"apns without env", func(r *Registration) {
			r.Provider, r.PushToken = ProviderAPNs, f.apnsTok
		}, "INVALID_APNS_ENVIRONMENT"},
		{"apns non-hex token", func(r *Registration) {
			r.Provider, r.PushToken, r.APNsEnvironment = ProviderAPNs, strings.Repeat("zz", 32), EnvProduction
		}, "INVALID_PUSH_TOKEN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := good
			tt.change(&r)
			var ie *InvalidError
			err := f.gw.Register(ctx, r)
			if !errors.As(err, &ie) || ie.Code != tt.code {
				t.Fatalf("err = %v, want %s", err, tt.code)
			}
		})
	}
}

func TestRegisterPinsSignerKey(t *testing.T) {
	f := newFixture(t)
	if err := f.register(t, "dev-1", ProviderFCMToken, f.fcmTok, ""); err != nil {
		t.Fatal(err)
	}
	// Token refresh under the same key is accepted.
	newTok := "fcm-token-" + strings.Repeat("b", 40)
	if err := f.register(t, "dev-1", ProviderFCMToken, newTok, ""); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	d, _ := f.store.Get(context.Background(), "dev-1")
	if d.PushToken != newTok || d.PushTokenHash != e2e.PushTokenHash(newTok) {
		t.Fatal("token was not refreshed")
	}

	// Another key cannot take the device over.
	_, _, other := testKeys(t)
	otherPEM, _ := e2e.MarshalPublicKeyPEM(&other.PublicKey)
	sig, _ := e2e.Sign(other, []byte("dev-1"))
	err := f.gw.Register(context.Background(), Registration{
		DeviceIdentifier: "dev-1", DeviceIdentifierSignature: sig, SignerPublicKeyPEM: string(otherPEM),
		Provider: ProviderFCMToken, PushToken: f.fcmTok,
	})
	if !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("takeover err = %v, want ErrKeyMismatch", err)
	}
}

func TestAPNsTokenMustBeLowercase(t *testing.T) {
	f := newFixture(t)
	var ie *InvalidError
	err := f.register(t, "ios-1", ProviderAPNs, strings.ToUpper(f.apnsTok), EnvDevelopment)
	if !errors.As(err, &ie) || ie.Code != "INVALID_PUSH_TOKEN" {
		t.Fatalf("uppercase token: err = %v", err)
	}
	if err := f.register(t, "ios-1", ProviderAPNs, f.apnsTok, EnvDevelopment); err != nil {
		t.Fatalf("lowercase token: %v", err)
	}
}

func TestDeliverRoutesAndCounts(t *testing.T) {
	f := newFixture(t)
	if err := f.register(t, "android-1", ProviderFCMToken, f.fcmTok, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.register(t, "ios-1", ProviderAPNs, f.apnsTok, EnvProduction); err != nil {
		t.Fatal(err)
	}

	res, err := f.gw.Deliver(context.Background(), []Notification{
		f.notification(t, "android-1", f.fcmTok, "hello android"),
		f.notification(t, "ios-1", f.apnsTok, "hello ios"),
		f.notification(t, "nobody", f.fcmTok, "hello?"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 2 || res.Failed != 0 || len(res.Unknown) != 1 || res.Unknown[0] != "nobody" {
		t.Fatalf("result = %+v", res)
	}
	if f.fcm.count() != 1 || f.apns.count() != 1 {
		t.Fatalf("fcm sent %d, apns sent %d", f.fcm.count(), f.apns.count())
	}

	// The gateway forwards the ciphertext untouched; only the device can open it.
	got, err := e2e.Open(f.device, f.fcm.sent[0].Ciphertext)
	if err != nil || string(got) != "hello android" {
		t.Fatalf("device decrypt = %q, %v", got, err)
	}
	if p := f.fcm.sent[0]; p.Type != TypeAlert || p.Priority != PriorityHigh || p.TTL != time.Hour || p.CollapseID != "c-1" {
		t.Fatalf("push = %+v", p)
	}
}

func TestDeliverRejectsForgedOrMismatched(t *testing.T) {
	f := newFixture(t)
	if err := f.register(t, "dev-1", ProviderFCMToken, f.fcmTok, ""); err != nil {
		t.Fatal(err)
	}

	tampered := f.notification(t, "dev-1", f.fcmTok, "hi")
	tampered.Priority = PriorityCritical // not what was signed

	wrongHash := f.notification(t, "dev-1", "fcm-token-"+strings.Repeat("z", 40), "hi")

	_, _, other := testKeys(t)
	forged := f.notification(t, "dev-1", f.fcmTok, "hi")
	forged.Signature, _ = e2e.Sign(other, e2e.SigningInput(e2e.Fields{
		DeviceIdentifier: forged.DeviceIdentifier, PushTokenHash: forged.PushTokenHash, Type: forged.Type,
		Priority: forged.Priority, CollapseID: forged.CollapseID, TTLSeconds: forged.TTLSeconds,
		Ciphertext: forged.Ciphertext,
	}))

	malformed := f.notification(t, "dev-1", f.fcmTok, "hi")
	malformed.Type = "voip"

	res, err := f.gw.Deliver(context.Background(), []Notification{tampered, wrongHash, forged, malformed})
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 0 || res.Failed != 4 || len(res.Unknown) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if f.fcm.count() != 0 {
		t.Fatal("a rejected notification reached the provider")
	}
}

func TestDeliverBlocksReplay(t *testing.T) {
	f := newFixture(t)
	if err := f.register(t, "dev-1", ProviderFCMToken, f.fcmTok, ""); err != nil {
		t.Fatal(err)
	}
	n := f.notification(t, "dev-1", f.fcmTok, "once")

	// The same entry twice in one batch, then again in a later batch.
	res, _ := f.gw.Deliver(context.Background(), []Notification{n, n})
	if res.Sent != 1 || res.Failed != 1 {
		t.Fatalf("first batch = %+v", res)
	}
	res, _ = f.gw.Deliver(context.Background(), []Notification{n})
	if res.Sent != 0 || res.Failed != 1 {
		t.Fatalf("replayed batch = %+v", res)
	}
	if f.fcm.count() != 1 {
		t.Fatalf("provider called %d times", f.fcm.count())
	}
}

func TestDeliverFailureAllowsRetryOfSameEntry(t *testing.T) {
	f := newFixture(t)
	if err := f.register(t, "dev-1", ProviderFCMToken, f.fcmTok, ""); err != nil {
		t.Fatal(err)
	}
	n := f.notification(t, "dev-1", f.fcmTok, "retry me")
	f.fcm.outcome = Failed
	if res, _ := f.gw.Deliver(context.Background(), []Notification{n}); res.Failed != 1 {
		t.Fatalf("result = %+v", res)
	}
	f.fcm.outcome = Delivered
	if res, _ := f.gw.Deliver(context.Background(), []Notification{n}); res.Sent != 1 {
		t.Fatalf("retry result = %+v (a failed send must not block the retry)", res)
	}
}

func TestGoneTokenIsUnknownAndRemoved(t *testing.T) {
	f := newFixture(t)
	if err := f.register(t, "dev-1", ProviderFCMToken, f.fcmTok, ""); err != nil {
		t.Fatal(err)
	}
	f.fcm.outcome = Gone
	res, _ := f.gw.Deliver(context.Background(), []Notification{f.notification(t, "dev-1", f.fcmTok, "x")})
	if len(res.Unknown) != 1 || res.Unknown[0] != "dev-1" {
		t.Fatalf("result = %+v", res)
	}
	if _, err := f.store.Get(context.Background(), "dev-1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("gone device was not removed")
	}
}

func TestUnknownIsCappedPerHour(t *testing.T) {
	f := newFixture(t)
	var batch []Notification
	for i := 0; i < unknownPerHour+5; i++ {
		batch = append(batch, f.notification(t, "ghost-"+string(rune('a'+i)), f.fcmTok, "x"))
	}
	res, _ := f.gw.Deliver(context.Background(), batch)
	if len(res.Unknown) != unknownPerHour || res.Failed != 5 {
		t.Fatalf("unknown = %d, failed = %d", len(res.Unknown), res.Failed)
	}
}

func TestUnconfiguredProviderFails(t *testing.T) {
	f := newFixture(t)
	f.gw.apns = nil
	if err := f.register(t, "ios-1", ProviderAPNs, f.apnsTok, EnvProduction); err != nil {
		t.Fatal(err)
	}
	res, _ := f.gw.Deliver(context.Background(), []Notification{f.notification(t, "ios-1", f.apnsTok, "x")})
	if res.Failed != 1 {
		t.Fatalf("result = %+v", res)
	}
}

func TestDeliverBatchSize(t *testing.T) {
	f := newFixture(t)
	if _, err := f.gw.Deliver(context.Background(), nil); err == nil {
		t.Error("empty batch accepted")
	}
	if _, err := f.gw.Deliver(context.Background(), make([]Notification, MaxBatch+1)); err == nil {
		t.Error("oversized batch accepted")
	}
}

func TestDelete(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.register(t, "dev-1", ProviderFCMToken, f.fcmTok, ""); err != nil {
		t.Fatal(err)
	}
	var ie *InvalidError
	if err := f.gw.Delete(ctx, "dev-1", []byte("bad")); !errors.As(err, &ie) {
		t.Fatalf("bad signature err = %v", err)
	}
	if err := f.gw.Delete(ctx, "dev-1", f.sign(t, []byte("dev-1"))); err != nil {
		t.Fatal(err)
	}
	if n, _ := f.store.Count(ctx); n != 0 {
		t.Fatal("device not deleted")
	}
	if err := f.gw.Delete(ctx, "never-registered", nil); err != nil {
		t.Fatalf("unknown device err = %v", err)
	}
}

func TestNormalizePEM(t *testing.T) {
	a := normalizePEM("  -----BEGIN X-----\r\nabc\r\n-----END X-----\r\n\r\n")
	b := normalizePEM("-----BEGIN X-----\nabc\n-----END X-----")
	if a != b || !bytes.HasSuffix([]byte(a), []byte("\n")) {
		t.Fatalf("%q != %q", a, b)
	}
}
