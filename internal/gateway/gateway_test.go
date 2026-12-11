package gateway

import (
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
	apns    *fakeSender
	fcm     *fakeSender
	signer  *rsa.PrivateKey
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
	f := &fixture{
		apns:    &fakeSender{},
		fcm:     &fakeSender{},
		signer:  signer,
		device:  device,
		fcmTok:  "fcm-token-" + strings.Repeat("a", 40),
		apnsTok: strings.Repeat("ab", 32),
	}
	f.gw = New([]*rsa.PublicKey{&signer.PublicKey}, f.apns, f.fcm, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return f
}

// notification builds a correctly encrypted and signed entry for a push target.
func (f *fixture) notification(t *testing.T, id, provider, token, env, text string) Notification {
	t.Helper()
	ct, err := e2e.Seal(&f.device.PublicKey, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	n := Notification{
		DeviceIdentifier: id, Provider: provider, PushToken: token, APNsEnvironment: env,
		PushTokenHash: e2e.PushTokenHash(token), Ciphertext: ct,
		Type: TypeAlert, Priority: PriorityHigh, CollapseID: "c-1", TTLSeconds: 3600,
	}
	n.Signature = f.signWith(t, f.signer, n)
	return n
}

func (f *fixture) signWith(t *testing.T, key *rsa.PrivateKey, n Notification) []byte {
	t.Helper()
	sig, err := e2e.Sign(key, e2e.SigningInput(e2e.Fields{
		DeviceIdentifier: n.DeviceIdentifier, PushTokenHash: n.PushTokenHash, Type: n.Type,
		Priority: n.Priority, CollapseID: n.CollapseID, TTLSeconds: n.TTLSeconds, Ciphertext: n.Ciphertext,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (f *fixture) fcmNote(t *testing.T, id, text string) Notification {
	return f.notification(t, id, ProviderFCMToken, f.fcmTok, "", text)
}

func TestValidateTarget(t *testing.T) {
	f := newFixture(t)
	tests := []struct {
		name                 string
		provider, token, env string
		code                 string
	}{
		{"fcm ok", ProviderFCMToken, f.fcmTok, "", ""},
		{"apns ok", ProviderAPNs, f.apnsTok, EnvProduction, ""},
		{"bad provider", "sms", f.fcmTok, "", "INVALID_PROVIDER"},
		{"short fcm token", ProviderFCMToken, "short", "", "INVALID_PUSH_TOKEN"},
		{"env on fcm", ProviderFCMToken, f.fcmTok, EnvProduction, "INVALID_APNS_ENVIRONMENT"},
		{"apns without env", ProviderAPNs, f.apnsTok, "", "INVALID_APNS_ENVIRONMENT"},
		{"apns non-hex token", ProviderAPNs, strings.Repeat("zz", 32), EnvProduction, "INVALID_PUSH_TOKEN"},
		{"apns uppercase token", ProviderAPNs, strings.ToUpper(f.apnsTok), EnvDevelopment, "INVALID_PUSH_TOKEN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateTarget(tt.provider, tt.token, tt.env)
			var ie *InvalidError
			switch {
			case tt.code == "" && err != nil:
				t.Fatalf("err = %v", err)
			case tt.code != "" && (!errors.As(err, &ie) || ie.Code != tt.code):
				t.Fatalf("err = %v, want %s", err, tt.code)
			}
		})
	}
}

func TestDeliverRoutesAndCounts(t *testing.T) {
	f := newFixture(t)
	res, err := f.gw.Deliver(context.Background(), []Notification{
		f.fcmNote(t, "android-1", "hello android"),
		f.notification(t, "ios-1", ProviderAPNs, f.apnsTok, EnvProduction, "hello ios"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 2 || res.Failed != 0 || len(res.Unknown) != 0 {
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
	_, _, other := testKeys(t)

	tampered := f.fcmNote(t, "dev-1", "hi")
	tampered.Priority = PriorityCritical // not what was signed

	// A different token than the one the signature vouches for.
	swapped := f.fcmNote(t, "dev-1", "hi")
	swapped.PushToken = "fcm-token-" + strings.Repeat("z", 40)

	forged := f.fcmNote(t, "dev-1", "hi")
	forged.Signature = f.signWith(t, other, forged)

	malformed := f.fcmNote(t, "dev-1", "hi")
	malformed.Type = "voip"

	badTarget := f.fcmNote(t, "dev-1", "hi")
	badTarget.Provider = "sms"

	res, err := f.gw.Deliver(context.Background(), []Notification{tampered, swapped, forged, malformed, badTarget})
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 0 || res.Failed != 5 || len(res.Unknown) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if f.fcm.count() != 0 {
		t.Fatal("a rejected notification reached the provider")
	}
}

func TestAnyTrustedSignerIsAccepted(t *testing.T) {
	f := newFixture(t)
	_, _, other := testKeys(t)
	f.gw.signers = append(f.gw.signers, &other.PublicKey) // key rotation: old and new
	n := f.fcmNote(t, "dev-1", "hi")
	n.Signature = f.signWith(t, other, n)
	if res, _ := f.gw.Deliver(context.Background(), []Notification{n}); res.Sent != 1 {
		t.Fatalf("result = %+v", res)
	}
}

func TestDeliverBlocksReplay(t *testing.T) {
	f := newFixture(t)
	n := f.fcmNote(t, "dev-1", "once")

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
	n := f.fcmNote(t, "dev-1", "retry me")
	f.fcm.outcome = Failed
	if res, _ := f.gw.Deliver(context.Background(), []Notification{n}); res.Failed != 1 {
		t.Fatalf("result = %+v", res)
	}
	f.fcm.outcome = Delivered
	if res, _ := f.gw.Deliver(context.Background(), []Notification{n}); res.Sent != 1 {
		t.Fatalf("retry result = %+v (a failed send must not block the retry)", res)
	}
}

func TestGoneTokenIsReportedUnknown(t *testing.T) {
	f := newFixture(t)
	f.fcm.outcome = Gone
	res, _ := f.gw.Deliver(context.Background(), []Notification{f.fcmNote(t, "dev-1", "x")})
	if len(res.Unknown) != 1 || res.Unknown[0] != "dev-1" {
		t.Fatalf("result = %+v", res)
	}
}

func TestUnknownIsCappedPerHour(t *testing.T) {
	f := newFixture(t)
	f.fcm.outcome = Gone
	var batch []Notification
	for i := 0; i < unknownPerHour+5; i++ {
		batch = append(batch, f.fcmNote(t, "ghost-"+string(rune('a'+i)), "x"))
	}
	res, _ := f.gw.Deliver(context.Background(), batch)
	if len(res.Unknown) != unknownPerHour || res.Failed != 5 {
		t.Fatalf("unknown = %d, failed = %d", len(res.Unknown), res.Failed)
	}
}

func TestUnconfiguredProviderFails(t *testing.T) {
	f := newFixture(t)
	f.gw.apns = nil
	res, _ := f.gw.Deliver(context.Background(), []Notification{
		f.notification(t, "ios-1", ProviderAPNs, f.apnsTok, EnvProduction, "x"),
	})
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
