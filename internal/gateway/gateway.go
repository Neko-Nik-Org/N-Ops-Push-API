package gateway

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"log/slog"
	"regexp"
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
	reFCMToken   = regexp.MustCompile(`^[A-Za-z0-9_:-]+$`) // 32 to 4096 chars, checked in validateTarget
	reFID        = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	reTokenHash  = regexp.MustCompile(`^[0-9a-f]{128}$`)
)

const (
	minFCMToken = 32
	maxFCMToken = 4096
)

// Gateway applies the rules. Create it with New.
type Gateway struct {
	signers []*rsa.PublicKey // trusted signer keys; a notification must verify against one
	apns    Sender           // nil when not configured
	fcm     Sender           // nil when not configured
	replay  *ReplayGuard
	unknown *Budget
	log     *slog.Logger
	now     func() time.Time
}

// New builds a Gateway that trusts the given signer keys. apns or fcm may be
// nil, but not both.
func New(signers []*rsa.PublicKey, apns, fcm Sender, log *slog.Logger) *Gateway {
	return &Gateway{
		signers: signers,
		apns:    apns,
		fcm:     fcm,
		replay:  NewReplayGuard(replayWindow, replayCapacity),
		unknown: NewBudget(unknownPerHour, time.Hour),
		log:     log,
		now:     time.Now,
	}
}

// validateTarget checks a push token against its provider's format.
func validateTarget(provider, token, env string) error {
	switch provider {
	case ProviderAPNs:
		// Lowercase only: the Main API hashes the token exactly as sent, so
		// silently changing it here would break every later delivery.
		if !reAPNsToken.MatchString(token) {
			return invalid("INVALID_PUSH_TOKEN")
		}
		if env != EnvDevelopment && env != EnvProduction {
			return invalid("INVALID_APNS_ENVIRONMENT")
		}
	case ProviderFCMToken, ProviderFCMFID:
		ok := reFID.MatchString(token)
		if provider == ProviderFCMToken {
			ok = len(token) >= minFCMToken && len(token) <= maxFCMToken && reFCMToken.MatchString(token)
		}
		if !ok {
			return invalid("INVALID_PUSH_TOKEN")
		}
		if env != "" {
			return invalid("INVALID_APNS_ENVIRONMENT")
		}
	default:
		return invalid("INVALID_PROVIDER")
	}
	return nil
}

// verifySigner reports whether sig verifies against any trusted signer key.
func (g *Gateway) verifySigner(msg, sig []byte) bool {
	for _, k := range g.signers {
		if e2e.Verify(k, msg, sig) == nil {
			return true
		}
	}
	return false
}

// Notification is one entry of a Deliver call.
type Notification struct {
	DeviceIdentifier string
	Provider         string
	PushToken        string
	APNsEnvironment  string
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
//  1. shape check (sizes, enums, formats, token format for the provider)
//  2. the push token must hash to the signed push_token_hash
//  3. the signature must verify against a trusted signer key
//  4. replay check: the same signature is sent only once per window
//  5. hand the ciphertext to APNs or FCM; a dead token reports the device as unknown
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
	if err := validateTarget(n.Provider, n.PushToken, n.APNsEnvironment); err != nil {
		log.Warn("notification rejected: bad push target", "err", err)
		return outcomeFailed
	}
	if subtle.ConstantTimeCompare([]byte(n.PushTokenHash), []byte(e2e.PushTokenHash(n.PushToken))) != 1 {
		log.Warn("notification rejected: push token does not match its signed hash")
		return outcomeFailed
	}
	input := e2e.SigningInput(e2e.Fields{
		DeviceIdentifier: n.DeviceIdentifier, PushTokenHash: n.PushTokenHash,
		Type: n.Type, Priority: n.Priority, CollapseID: n.CollapseID,
		TTLSeconds: n.TTLSeconds, Ciphertext: n.Ciphertext,
	})
	if !g.verifySigner(input, n.Signature) {
		log.Warn("notification rejected: signature does not verify")
		return outcomeFailed
	}

	sigSum := sha256.Sum256(n.Signature)
	replayKey := n.DeviceIdentifier + "|" + hex.EncodeToString(sigSum[:])
	if !g.replay.Reserve(replayKey) {
		log.Warn("notification rejected: replay")
		return outcomeFailed
	}

	sender := g.senderFor(n.Provider)
	if sender == nil {
		g.replay.Forget(replayKey)
		log.Warn("notification failed: provider not configured", "provider", n.Provider)
		return outcomeFailed
	}
	d := Device{Identifier: n.DeviceIdentifier, Provider: n.Provider, PushToken: n.PushToken, APNsEnvironment: n.APNsEnvironment}
	outcome, err := sender.Send(ctx, d, Push{
		Type: n.Type, Priority: n.Priority, CollapseID: n.CollapseID,
		TTL: time.Duration(n.TTLSeconds) * time.Second, Ciphertext: n.Ciphertext,
	})
	switch outcome {
	case Delivered:
		log.Info("notification sent", "provider", n.Provider)
		return outcomeSent
	case Gone:
		g.replay.Forget(replayKey)
		log.Info("push token gone", "provider", n.Provider)
		return outcomeUnknown
	default:
		g.replay.Forget(replayKey)
		log.Warn("notification failed at provider", "provider", n.Provider, "err", err)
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

// shortID keeps logs useful without writing full identifiers.
func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8] + "…"
}
