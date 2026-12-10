// Package gateway holds the push gateway's rules: registration with key
// pinning, notification checks, and routing to APNs or FCM. It knows nothing
// about gRPC or SQL; those live in grpcapi and store.
package gateway

import (
	"context"
	"errors"
	"time"
)

// Provider names, as stored in the database.
const (
	ProviderAPNs     = "apns"
	ProviderFCMToken = "fcm_token"
	ProviderFCMFID   = "fcm_fid"
)

// APNs environments.
const (
	EnvDevelopment = "development"
	EnvProduction  = "production"
)

// Notification types and priorities, as they appear in signatures.
const (
	TypeAlert      = "alert"
	TypeBackground = "background"

	PriorityNormal   = "normal"
	PriorityHigh     = "high"
	PriorityCritical = "critical"
)

// Device is one registered phone or browser.
type Device struct {
	Identifier      string
	SignerKeyPEM    string // pinned at first registration
	Provider        string
	PushToken       string
	PushTokenHash   string // lowercase hex SHA-512 of PushToken
	APNsEnvironment string // "development" | "production" | "" for FCM
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

var (
	// ErrNotFound is returned by Store.Get for an unknown device.
	ErrNotFound = errors.New("device not found")
	// ErrKeyMismatch means the device is already registered under another
	// signer key.
	ErrKeyMismatch = errors.New("device registered with a different signer key")
)

// Store keeps registrations. The store package implements it with Postgres.
type Store interface {
	// Upsert inserts d, or updates the token fields of an existing row only
	// if its SignerKeyPEM equals d.SignerKeyPEM; otherwise ErrKeyMismatch.
	// The check and the write must be atomic.
	Upsert(ctx context.Context, d Device) error
	Get(ctx context.Context, identifier string) (Device, error)
	Delete(ctx context.Context, identifier string) error
	Count(ctx context.Context) (int, error)
}

// Push is what a provider sends; the gateway never sees plaintext.
type Push struct {
	Type       string
	Priority   string
	CollapseID string
	TTL        time.Duration
	Ciphertext []byte
}

// Outcome of one provider send.
type Outcome int

const (
	Delivered Outcome = iota
	Gone              // the token is permanently invalid
	Failed            // anything else; nothing to clean up
)

// Sender delivers to one provider (APNs or FCM).
type Sender interface {
	Send(ctx context.Context, d Device, p Push) (Outcome, error)
}

// InvalidError is a request the caller must fix. Code is a short, stable,
// upper-case reason such as "INVALID_SIGNATURE".
type InvalidError struct{ Code string }

// Error returns the reason code.
func (e *InvalidError) Error() string { return e.Code }

// invalid wraps a reason code as an InvalidError.
func invalid(code string) error { return &InvalidError{Code: code} }
