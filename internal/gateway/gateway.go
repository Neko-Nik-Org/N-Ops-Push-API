package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/pkg/e2e"
)

// Limits on what one request may contain.
const (
	MaxBatch       = 100
	MaxCollapseID  = 64
	MaxTTL         = 28 * 24 * time.Hour // FCM's maximum
	sendParallel   = 16
	replayWindow   = 5 * time.Minute
	replayCapacity = 16384
	unknownPerHour = 10
)

var (
	reIdentifier = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{1,256}$`)
	reAPNsToken  = regexp.MustCompile(`^[0-9a-f]{64,200}$`)
	reFCMToken   = regexp.MustCompile(`^[A-Za-z0-9_:-]+$`) // 32 to 4096 chars, checked in Register
	reFID        = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	reTokenHash  = regexp.MustCompile(`^[0-9a-f]{128}$`)
)

const (
	minFCMToken = 32
	maxFCMToken = 4096
)

// Gateway applies the rules. Create it with New.
type Gateway struct {
	store   Store
	apns    Sender // nil when not configured
	fcm     Sender // nil when not configured
	replay  *ReplayGuard
	unknown *Budget
	log     *slog.Logger
	now     func() time.Time
}

// New builds a Gateway. apns or fcm may be nil, but not both.
func New(store Store, apns, fcm Sender, log *slog.Logger) *Gateway {
	return &Gateway{
		store:   store,
		apns:    apns,
		fcm:     fcm,
		replay:  NewReplayGuard(replayWindow, replayCapacity),
		unknown: NewBudget(unknownPerHour, time.Hour),
		log:     log,
		now:     time.Now,
	}
}

// Registration is the input of Register.
type Registration struct {
	DeviceIdentifier          string
	DeviceIdentifierSignature []byte
	SignerPublicKeyPEM        string
	Provider                  string
	PushToken                 string
	APNsEnvironment           string
}

// Register validates r and stores the device, pinning its signer key.
func (g *Gateway) Register(ctx context.Context, r Registration) error {
	if !reIdentifier.MatchString(r.DeviceIdentifier) {
		return invalid("INVALID_DEVICE_IDENTIFIER")
	}
	pub, err := e2e.ParsePublicKeyPEM([]byte(r.SignerPublicKeyPEM))
	if err != nil {
		return invalid("INVALID_SIGNER_PUBLIC_KEY")
	}
	if e2e.Verify(pub, []byte(r.DeviceIdentifier), r.DeviceIdentifierSignature) != nil {
		return invalid("INVALID_SIGNATURE")
	}

	token := r.PushToken
	switch r.Provider {
	case ProviderAPNs:
		// Lowercase only: the Main API hashes the token exactly as sent, so
		// silently changing it here would break every later delivery.
		if !reAPNsToken.MatchString(token) {
			return invalid("INVALID_PUSH_TOKEN")
		}
		if r.APNsEnvironment != EnvDevelopment && r.APNsEnvironment != EnvProduction {
			return invalid("INVALID_APNS_ENVIRONMENT")
		}
	case ProviderFCMToken, ProviderFCMFID:
		ok := reFID.MatchString(token)
		if r.Provider == ProviderFCMToken {
			ok = len(token) >= minFCMToken && len(token) <= maxFCMToken && reFCMToken.MatchString(token)
		}
		if !ok {
			return invalid("INVALID_PUSH_TOKEN")
		}
		if r.APNsEnvironment != "" {
			return invalid("INVALID_APNS_ENVIRONMENT")
		}
	default:
		return invalid("INVALID_PROVIDER")
	}

	now := g.now().UTC()
	return g.store.Upsert(ctx, Device{
		Identifier:      r.DeviceIdentifier,
		SignerKeyPEM:    normalizePEM(r.SignerPublicKeyPEM),
		Provider:        r.Provider,
		PushToken:       token,
		PushTokenHash:   e2e.PushTokenHash(token),
		APNsEnvironment: r.APNsEnvironment,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
}

// Delete removes a device after checking the signature against its pinned
// key. Deleting an unknown device succeeds.
func (g *Gateway) Delete(ctx context.Context, identifier string, signature []byte) error {
	if !reIdentifier.MatchString(identifier) {
		return invalid("INVALID_DEVICE_IDENTIFIER")
	}
	d, err := g.store.Get(ctx, identifier)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	pub, err := e2e.ParsePublicKeyPEM([]byte(d.SignerKeyPEM))
	if err != nil {
		return err
	}
	if e2e.Verify(pub, []byte(identifier), signature) != nil {
		return invalid("INVALID_SIGNATURE")
	}
	return g.store.Delete(ctx, identifier)
}

// Notification is one entry of a Deliver call.
type Notification struct {
	DeviceIdentifier string
	PushTokenHash    string
	Ciphertext       []byte
	Signature        []byte
	Type             string
	Priority         string
	CollapseID       string
	TTLSeconds       int32
}

// Result of a Deliver call.
type Result struct {
	Sent    int
	Failed  int
	Unknown []string
}

// Deliver checks and sends each notification independently. It only returns
// an error for a malformed batch; per-entry problems count as failed or
// unknown.
func (g *Gateway) Deliver(ctx context.Context, batch []Notification) (Result, error) {
	if len(batch) == 0 || len(batch) > MaxBatch {
		return Result{}, invalid("INVALID_BATCH_SIZE")
	}
	outcomes := make([]entryOutcome, len(batch))
	sem := make(chan struct{}, sendParallel)
	var wg sync.WaitGroup
	for i := range batch {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			outcomes[i] = g.deliverOne(ctx, batch[i])
		}()
	}
	wg.Wait()

	var res Result
	for i, o := range outcomes {
		switch o {
		case outcomeSent:
			res.Sent++
		case outcomeUnknown:
			// Only a few devices per hour are reported as unknown; see Budget.
			if g.unknown.Take() {
				res.Unknown = append(res.Unknown, batch[i].DeviceIdentifier)
			} else {
				res.Failed++
			}
		default:
			res.Failed++
		}
	}
	return res, nil
}

type entryOutcome int

const (
	outcomeFailed entryOutcome = iota
	outcomeSent
	outcomeUnknown
)

// deliverOne runs one notification through the pipeline; any failed step stops it:
//
//  1. shape check (sizes, enums, formats)
//  2. look up the device; none means "unknown"
//  3. the push token hash must match the stored registration
//  4. the signature must verify against the device's pinned signer key
//  5. replay check: the same signature is sent only once per window
//  6. hand the ciphertext to APNs or FCM; a dead token deletes the device
func (g *Gateway) deliverOne(ctx context.Context, n Notification) entryOutcome {
	log := g.log.With("device", shortID(n.DeviceIdentifier))
	if !reIdentifier.MatchString(n.DeviceIdentifier) || !reTokenHash.MatchString(n.PushTokenHash) ||
		len(n.Ciphertext) == 0 || len(n.Ciphertext) > e2e.MaxCiphertext || len(n.Signature) == 0 ||
		(n.Type != TypeAlert && n.Type != TypeBackground) ||
		(n.Priority != PriorityNormal && n.Priority != PriorityHigh && n.Priority != PriorityCritical) ||
		len(n.CollapseID) > MaxCollapseID || n.TTLSeconds < 0 ||
		time.Duration(n.TTLSeconds)*time.Second > MaxTTL {
		log.Warn("notification rejected: malformed entry")
		return outcomeFailed
	}

	d, err := g.store.Get(ctx, n.DeviceIdentifier)
	if errors.Is(err, ErrNotFound) {
		log.Info("notification for unregistered device")
		return outcomeUnknown
	}
	if err != nil {
		log.Error("store lookup failed", "err", err)
		return outcomeFailed
	}
	if subtle.ConstantTimeCompare([]byte(n.PushTokenHash), []byte(d.PushTokenHash)) != 1 {
		log.Warn("notification rejected: push token hash does not match registration")
		return outcomeFailed
	}
	pub, err := e2e.ParsePublicKeyPEM([]byte(d.SignerKeyPEM))
	if err != nil {
		log.Error("stored signer key unreadable", "err", err)
		return outcomeFailed
	}
	input := e2e.SigningInput(e2e.Fields{
		DeviceIdentifier: n.DeviceIdentifier, PushTokenHash: n.PushTokenHash,
		Type: n.Type, Priority: n.Priority, CollapseID: n.CollapseID,
		TTLSeconds: n.TTLSeconds, Ciphertext: n.Ciphertext,
	})
	if e2e.Verify(pub, input, n.Signature) != nil {
		log.Warn("notification rejected: signature does not verify")
		return outcomeFailed
	}

	sigSum := sha256.Sum256(n.Signature)
	replayKey := n.DeviceIdentifier + "|" + hex.EncodeToString(sigSum[:])
	if !g.replay.Reserve(replayKey) {
		log.Warn("notification rejected: replay")
		return outcomeFailed
	}

	sender := g.senderFor(d.Provider)
	if sender == nil {
		g.replay.Forget(replayKey)
		log.Warn("notification failed: provider not configured", "provider", d.Provider)
		return outcomeFailed
	}
	outcome, err := sender.Send(ctx, d, Push{
		Type: n.Type, Priority: n.Priority, CollapseID: n.CollapseID,
		TTL: time.Duration(n.TTLSeconds) * time.Second, Ciphertext: n.Ciphertext,
	})
	switch outcome {
	case Delivered:
		log.Info("notification sent", "provider", d.Provider)
		return outcomeSent
	case Gone:
		g.replay.Forget(replayKey)
		log.Info("push token gone, removing device", "provider", d.Provider)
		if err := g.store.Delete(ctx, d.Identifier); err != nil {
			log.Error("delete gone device failed", "err", err)
		}
		return outcomeUnknown
	default:
		g.replay.Forget(replayKey)
		log.Warn("notification failed at provider", "provider", d.Provider, "err", err)
		return outcomeFailed
	}
}

// senderFor returns the sender for a provider, or nil when it is not configured.
func (g *Gateway) senderFor(provider string) Sender {
	switch provider {
	case ProviderAPNs:
		return g.apns
	case ProviderFCMToken, ProviderFCMFID:
		return g.fcm
	}
	return nil
}

// DeviceCount is used by the health endpoint.
func (g *Gateway) DeviceCount(ctx context.Context) (int, error) {
	return g.store.Count(ctx)
}

// normalizePEM trims surrounding whitespace so the same key always pins the
// same string.
func normalizePEM(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) + "\n"
}

// shortID keeps logs useful without writing full identifiers.
func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8] + "…"
}
