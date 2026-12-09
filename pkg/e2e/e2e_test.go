package e2e

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func newKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealOpenRoundTrip(t *testing.T) {
	device := newKey(t, 2048)
	msg := []byte(`{"title":"Disk full on db-1","body":"97% used","org":"acme"}`)

	ct, err := Seal(&device.PublicKey, msg)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if ct[0] != Version {
		t.Fatalf("version byte = %d", ct[0])
	}
	if bytes.Contains(ct, msg) {
		t.Fatal("ciphertext contains the plaintext")
	}
	got, err := Open(device, ct)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("Open = %q, want %q", got, msg)
	}
}

func TestOpenRejectsTamperingAndWrongKey(t *testing.T) {
	device := newKey(t, 2048)
	other := newKey(t, 2048)
	ct, err := Seal(&device.PublicKey, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}

	tampered := bytes.Clone(ct)
	tampered[len(tampered)-1] ^= 1
	if _, err := Open(device, tampered); err == nil {
		t.Error("tampered ciphertext was accepted")
	}
	if _, err := Open(other, ct); err == nil {
		t.Error("another device's key opened the ciphertext")
	}
	for _, bad := range [][]byte{nil, {Version}, {2, 0, 1, 0}, ct[:20]} {
		if _, err := Open(device, bad); err == nil {
			t.Errorf("Open(%x) accepted malformed input", bad)
		}
	}
}

func TestSealRejectsOversizedPayload(t *testing.T) {
	device := newKey(t, 2048)
	if _, err := Seal(&device.PublicKey, make([]byte, MaxCiphertext)); err != ErrTooLarge {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestSignVerify(t *testing.T) {
	signer := newKey(t, 2048)
	f := Fields{
		DeviceIdentifier: "dev-1", PushTokenHash: PushTokenHash("tok"),
		Type: "alert", Priority: "high", CollapseID: "c1", TTLSeconds: 60,
		Ciphertext: []byte{1, 2, 3},
	}
	sig, err := Sign(signer, SigningInput(f))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(&signer.PublicKey, SigningInput(f), sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Changing any covered field must break the signature.
	changes := []func(*Fields){
		func(f *Fields) { f.DeviceIdentifier = "dev-2" },
		func(f *Fields) { f.PushTokenHash = PushTokenHash("other") },
		func(f *Fields) { f.Type = "background" },
		func(f *Fields) { f.Priority = "critical" },
		func(f *Fields) { f.CollapseID = "" },
		func(f *Fields) { f.TTLSeconds = 61 },
		func(f *Fields) { f.Ciphertext = []byte{1, 2, 4} },
	}
	for i, change := range changes {
		g := f
		change(&g)
		if err := Verify(&signer.PublicKey, SigningInput(g), sig); err == nil {
			t.Errorf("change %d still verified", i)
		}
	}
}

func TestSealAndSign(t *testing.T) {
	signer, device := newKey(t, 2048), newKey(t, 2048)
	env, err := SealAndSign(signer, &device.PublicKey, "dev-1", "tok", Options{CollapseID: "c"}, []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if env.Type != "alert" || env.Priority != "high" || env.PushTokenHash != PushTokenHash("tok") {
		t.Fatalf("defaults = %+v", env.Fields)
	}
	if err := Verify(&signer.PublicKey, SigningInput(env.Fields), env.Signature); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if got, err := Open(device, env.Ciphertext); err != nil || string(got) != "hi" {
		t.Fatalf("Open = %q, %v", got, err)
	}
}

func TestSigningInputIsUnambiguous(t *testing.T) {
	a := SigningInput(Fields{DeviceIdentifier: "ab", PushTokenHash: "c"})
	b := SigningInput(Fields{DeviceIdentifier: "a", PushTokenHash: "bc"})
	if bytes.Equal(a, b) {
		t.Fatal("different fields produced the same signing input")
	}
}

func TestPushTokenHash(t *testing.T) {
	h := PushTokenHash("abc")
	// sha512("abc") from FIPS 180-2.
	want := "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
		"2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
	if h != want {
		t.Fatalf("PushTokenHash = %s", h)
	}
}

func TestParseKeys(t *testing.T) {
	k := newKey(t, 2048)
	pkix, err := MarshalPublicKeyPEM(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&k.PublicKey)})
	for name, data := range map[string][]byte{"pkix": pkix, "pkcs1": pkcs1} {
		pub, err := ParsePublicKeyPEM(data)
		if err != nil || pub.N.Cmp(k.N) != 0 {
			t.Errorf("%s: ParsePublicKeyPEM = %v", name, err)
		}
	}

	privPEM, err := MarshalPrivateKeyPEM(k)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil || priv.N.Cmp(k.N) != 0 {
		t.Fatalf("ParsePrivateKeyPEM = %v", err)
	}

	small := newKey(t, 1024)
	smallPEM, _ := MarshalPublicKeyPEM(&small.PublicKey)
	if _, err := ParsePublicKeyPEM(smallPEM); err == nil || !strings.Contains(err.Error(), "bits") {
		t.Errorf("1024-bit key accepted: %v", err)
	}
	if _, err := ParsePublicKeyPEM([]byte("not pem")); err == nil {
		t.Error("garbage accepted")
	}
}
