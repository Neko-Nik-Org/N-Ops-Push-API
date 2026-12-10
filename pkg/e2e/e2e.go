// Package e2e is the end-to-end format shared by the sender (the Main API),
// the gateway and the receiving apps.
//
// The sender encrypts each notification for one device with that device's
// RSA public key and signs it with its own signer key. The gateway verifies
// the signature against the signer key pinned at registration and forwards
// the ciphertext untouched; only the device can decrypt it.
//
// Ciphertext layout (all integers big endian):
//
//	version     1 byte   = 1
//	keyLen      2 bytes  length of wrappedKey
//	wrappedKey  keyLen   RSA-OAEP (SHA-256, MGF1-SHA-256) of a fresh AES-256 key
//	nonce       12 bytes AES-GCM nonce
//	sealed      rest     AES-256-GCM ciphertext followed by its 16-byte tag
//
// Signatures are RSA PKCS#1 v1.5 with SHA-512.
package e2e

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
)

const (
	// Version is the first byte of every ciphertext.
	Version = 1
	// MaxCiphertext is the largest ciphertext the gateway forwards. It keeps
	// the provider payload, after base64, under the 4 KB APNs and FCM limits.
	MaxCiphertext = 2048
	// MinKeyBits and MaxKeyBits bound every RSA key used here.
	MinKeyBits = 2048
	MaxKeyBits = 8192
)

var (
	ErrBadCiphertext = errors.New("e2e: malformed ciphertext")
	ErrTooLarge      = errors.New("e2e: ciphertext larger than MaxCiphertext")
)

// Seal encrypts plaintext so that only the holder of devicePub's private key
// can read it.
func Seal(devicePub *rsa.PublicKey, plaintext []byte) ([]byte, error) {
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		return nil, err
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, devicePub, aesKey, nil)
	if err != nil {
		return nil, fmt.Errorf("e2e: wrap key: %w", err)
	}
	gcm, err := newGCM(aesKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	out := make([]byte, 0, 3+len(wrapped)+len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, Version)
	out = binary.BigEndian.AppendUint16(out, uint16(len(wrapped)))
	out = append(out, wrapped...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, nil)
	if len(out) > MaxCiphertext {
		return nil, ErrTooLarge
	}
	return out, nil
}

// Open reverses Seal. Apps implement the same steps in Swift or Kotlin; this
// Go version is the reference and is used in tests.
func Open(devicePriv *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 3 || ciphertext[0] != Version {
		return nil, ErrBadCiphertext
	}
	keyLen := int(binary.BigEndian.Uint16(ciphertext[1:3]))
	rest := ciphertext[3:]
	if len(rest) < keyLen+12+16 {
		return nil, ErrBadCiphertext
	}
	aesKey, err := rsa.DecryptOAEP(sha256.New(), nil, devicePriv, rest[:keyLen], nil)
	if err != nil {
		return nil, fmt.Errorf("e2e: unwrap key: %w", err)
	}
	gcm, err := newGCM(aesKey)
	if err != nil {
		return nil, err
	}
	nonce := rest[keyLen : keyLen+gcm.NonceSize()]
	return gcm.Open(nil, nonce, rest[keyLen+gcm.NonceSize():], nil)
}

// newGCM builds an AES-GCM cipher from a 16, 24 or 32 byte key.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Fields are the parts of a notification covered by its signature.
type Fields struct {
	DeviceIdentifier string
	PushTokenHash    string
	Type             string // "alert" or "background"
	Priority         string // "normal", "high" or "critical"
	CollapseID       string
	TTLSeconds       int32
	Ciphertext       []byte
}

// SigningInput returns the exact bytes the sender signs and the gateway
// verifies. Every field is length-prefixed so no two different notifications
// produce the same input.
func SigningInput(f Fields) []byte {
	var b []byte
	b = append(b, "nops-push/v1\x00"...)
	for _, part := range [][]byte{
		[]byte(f.DeviceIdentifier),
		[]byte(f.PushTokenHash),
		[]byte(f.Type),
		[]byte(f.Priority),
		[]byte(f.CollapseID),
		[]byte(strconv.FormatInt(int64(f.TTLSeconds), 10)),
		f.Ciphertext,
	} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(part)))
		b = append(b, part...)
	}
	return b
}

// Sign signs msg with RSA PKCS#1 v1.5 and SHA-512.
func Sign(priv *rsa.PrivateKey, msg []byte) ([]byte, error) {
	digest := sha512.Sum512(msg)
	return rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA512, digest[:])
}

// Verify checks a signature made by Sign.
func Verify(pub *rsa.PublicKey, msg, sig []byte) error {
	digest := sha512.Sum512(msg)
	return rsa.VerifyPKCS1v15(pub, crypto.SHA512, digest[:], sig)
}

// PushTokenHash is the lowercase hex SHA-512 of a push token, computed over
// its UTF-8 bytes exactly as received from the device.
func PushTokenHash(token string) string {
	sum := sha512.Sum512([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ParsePublicKeyPEM accepts a "PUBLIC KEY" (PKIX) or "RSA PUBLIC KEY"
// (PKCS#1) PEM block holding an RSA key of 2048 to 8192 bits.
func ParsePublicKeyPEM(data []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("e2e: no PEM block found")
	}
	var pub *rsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		k, ok := key.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("e2e: public key is not RSA")
		}
		pub = k
	case "RSA PUBLIC KEY":
		k, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		pub = k
	default:
		return nil, fmt.Errorf("e2e: unexpected PEM type %q", block.Type)
	}
	if bits := pub.N.BitLen(); bits < MinKeyBits || bits > MaxKeyBits {
		return nil, fmt.Errorf("e2e: RSA key has %d bits, want %d to %d", bits, MinKeyBits, MaxKeyBits)
	}
	return pub, nil
}

// ParsePrivateKeyPEM accepts a "PRIVATE KEY" (PKCS#8) or "RSA PRIVATE KEY"
// (PKCS#1) PEM block. Used by the sender and by tests, never by the gateway.
func ParsePrivateKeyPEM(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("e2e: no PEM block found")
	}
	switch block.Type {
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		k, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("e2e: private key is not RSA")
		}
		return k, nil
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("e2e: unexpected PEM type %q", block.Type)
	}
}

// Options are the delivery settings of one notification.
type Options struct {
	Type       string // "alert" (default) or "background"
	Priority   string // "normal", "high" (default) or "critical"
	CollapseID string
	TTLSeconds int32
}

// Envelope is a sealed and signed notification, ready to copy field by field
// into a pushv1.Notification.
type Envelope struct {
	Fields
	Signature []byte
}

// SealAndSign is what the Main API calls once per device: it encrypts
// plaintext for the device and signs every field with the signer key.
func SealAndSign(signer *rsa.PrivateKey, devicePub *rsa.PublicKey, deviceIdentifier, pushToken string, opts Options, plaintext []byte) (Envelope, error) {
	if opts.Type == "" {
		opts.Type = "alert"
	}
	if opts.Priority == "" {
		opts.Priority = "high"
	}
	ct, err := Seal(devicePub, plaintext)
	if err != nil {
		return Envelope{}, err
	}
	f := Fields{
		DeviceIdentifier: deviceIdentifier,
		PushTokenHash:    PushTokenHash(pushToken),
		Type:             opts.Type,
		Priority:         opts.Priority,
		CollapseID:       opts.CollapseID,
		TTLSeconds:       opts.TTLSeconds,
		Ciphertext:       ct,
	}
	sig, err := Sign(signer, SigningInput(f))
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Fields: f, Signature: sig}, nil
}

// MarshalPublicKeyPEM encodes pub as a PKIX "PUBLIC KEY" PEM block.
func MarshalPublicKeyPEM(pub *rsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// MarshalPrivateKeyPEM encodes priv as a PKCS#8 "PRIVATE KEY" PEM block.
func MarshalPrivateKeyPEM(priv *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
