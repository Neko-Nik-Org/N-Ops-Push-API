// Package gateway holds the push gateway's rules: notification checks and
// routing to APNs or FCM. It keeps no state and knows nothing about gRPC.
package gateway

import (
	"context"
	"time"
)

// Provider names.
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

// Device is the push target of one notification, taken from the request.
type Device struct {
	Identifier      string
	Provider        string
	PushToken       string
	APNsEnvironment string // "development" | "production" | "" for FCM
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
