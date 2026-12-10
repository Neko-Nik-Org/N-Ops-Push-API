// Package apns sends pushes to Apple Push Notification service over HTTP/2
// with token-based (.p8) authentication, using only the standard library.
package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
)

const (
	ProductionURL  = "https://api.push.apple.com"
	DevelopmentURL = "https://api.sandbox.push.apple.com"

	// Apple rejects provider tokens older than an hour and asks providers not
	// to refresh more often than every 20 minutes.
	tokenLifetime = 40 * time.Minute
)

// Config for one APNs key and app.
type Config struct {
	KeyPEM     []byte // contents of AuthKey_XXXXXXXXXX.p8
	KeyID      string
	TeamID     string
	Topic      string // the iOS app's bundle id
	AlertTitle string // generic title shown if the app cannot decrypt in time
}

// WithEndpoints points the client at other servers and an HTTP client
// (tests, or an egress proxy). It returns c for chaining.
func (c *Client) WithEndpoints(productionURL, developmentURL string, hc *http.Client) *Client {
	c.prodURL, c.devURL, c.http = productionURL, developmentURL, hc
	return c
}

// Client implements gateway.Sender for APNs.
type Client struct {
	cfg     Config
	key     *ecdsa.PrivateKey
	http    *http.Client
	prodURL string
	devURL  string
	now     func() time.Time

	mu       sync.Mutex
	token    string
	issuedAt time.Time
}

// New parses the .p8 key and prepares an HTTP/2 client.
func New(cfg Config) (*Client, error) {
	if cfg.KeyID == "" || cfg.TeamID == "" || cfg.Topic == "" {
		return nil, errors.New("apns: key id, team id and topic are required")
	}
	key, err := parseP8(cfg.KeyPEM)
	if err != nil {
		return nil, err
	}
	if cfg.AlertTitle == "" {
		cfg.AlertTitle = "New notification"
	}
	transport := &http.Transport{
		ForceAttemptHTTP2:   true, // APNs only speaks HTTP/2
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     5 * time.Minute,
	}
	return &Client{
		cfg:     cfg,
		key:     key,
		http:    &http.Client{Transport: transport, Timeout: 15 * time.Second},
		prodURL: ProductionURL,
		devURL:  DevelopmentURL,
		now:     time.Now,
	}, nil
}

// parseP8 reads the Apple .p8 auth key (PEM, PKCS#8) and requires an ECDSA key.
func parseP8(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("apns: .p8 key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("apns: parse .p8 key: %w", err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve.Params().BitSize != 256 {
		return nil, errors.New("apns: .p8 key must be an EC P-256 key")
	}
	return ec, nil
}

// Send delivers one push and classifies Apple's answer.
func (c *Client) Send(ctx context.Context, d gateway.Device, p gateway.Push) (gateway.Outcome, error) {
	body, pushType, priority := c.payload(p)
	base := c.prodURL
	if d.APNsEnvironment == gateway.EnvDevelopment {
		base = c.devURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+d.PushToken, bytes.NewReader(body))
	if err != nil {
		return gateway.Failed, err
	}
	token, err := c.providerToken()
	if err != nil {
		return gateway.Failed, err
	}
	req.Header.Set("authorization", "bearer "+token)
	req.Header.Set("apns-topic", c.cfg.Topic)
	req.Header.Set("apns-push-type", pushType)
	req.Header.Set("apns-priority", priority)
	req.Header.Set("content-type", "application/json")
	if p.CollapseID != "" {
		req.Header.Set("apns-collapse-id", p.CollapseID)
	}
	if p.TTL > 0 {
		req.Header.Set("apns-expiration", strconv.FormatInt(c.now().Add(p.TTL).Unix(), 10))
	}

	resp, err := c.http.Do(req)
	if err != nil {
		// Never include the URL: it contains the device token.
		return gateway.Failed, errors.New("apns: request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return gateway.Delivered, nil
	}

	var apiErr struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&apiErr)
	err = fmt.Errorf("apns: status=%d reason=%s", resp.StatusCode, apiErr.Reason)
	switch {
	case resp.StatusCode == http.StatusGone, apiErr.Reason == "Unregistered", apiErr.Reason == "BadDeviceToken":
		// BadDeviceToken is also what Apple answers when a token is sent to
		// the wrong environment; the gateway's unknown budget limits damage.
		return gateway.Gone, err
	case apiErr.Reason == "ExpiredProviderToken" || apiErr.Reason == "InvalidProviderToken":
		c.resetToken()
		return gateway.Failed, err
	default:
		return gateway.Failed, err
	}
}

// payload builds the APNs JSON. The ciphertext travels as "nops-subject";
// the app's Notification Service Extension decrypts it and replaces the
// generic title before the banner appears.
func (c *Client) payload(p gateway.Push) (body []byte, pushType, priority string) {
	subject := base64.StdEncoding.EncodeToString(p.Ciphertext)
	aps := map[string]any{}
	if p.Type == gateway.TypeBackground {
		aps["content-available"] = 1
		pushType, priority = "background", "5" // Apple requires priority 5 here
	} else {
		aps["alert"] = map[string]string{"title": c.cfg.AlertTitle}
		aps["mutable-content"] = 1
		aps["sound"] = "default"
		pushType, priority = "alert", "10"
		switch p.Priority {
		case gateway.PriorityNormal:
			priority = "5"
		case gateway.PriorityHigh:
			aps["interruption-level"] = "time-sensitive"
		case gateway.PriorityCritical:
			// Needs the critical-alerts entitlement in the app.
			aps["interruption-level"] = "critical"
			aps["sound"] = map[string]any{"critical": 1, "name": "default", "volume": 1.0}
		}
	}
	body, _ = json.Marshal(map[string]any{"aps": aps, "nops-subject": subject})
	return body, pushType, priority
}

// providerToken returns a cached ES256 JWT, renewing it when old.
func (c *Client) providerToken() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.token != "" && now.Sub(c.issuedAt) < tokenLifetime {
		return c.token, nil
	}
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": c.cfg.KeyID})
	claims, _ := json.Marshal(map[string]any{"iss": c.cfg.TeamID, "iat": now.Unix()})
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", err
	}
	// JWS wants the raw 64-byte r||s form, not ASN.1.
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	c.token = signingInput + "." + enc.EncodeToString(sig)
	c.issuedAt = now
	return c.token, nil
}

// resetToken drops the cached provider JWT so the next Send signs a new one,
// used after Apple rejects the current token.
func (c *Client) resetToken() {
	c.mu.Lock()
	c.token = ""
	c.mu.Unlock()
}
