// Package fcm sends data-only messages through Firebase Cloud Messaging's
// HTTP v1 API, authenticating with a service account key, using only the
// standard library.
package fcm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Neko-Nik-Org/N-Ops-Push-API/internal/gateway"
)

const (
	defaultTokenURL = "https://oauth2.googleapis.com/token"
	sendURLFormat   = "https://fcm.googleapis.com/v1/projects/%s/messages:send"
	scope           = "https://www.googleapis.com/auth/firebase.messaging"
)

// serviceAccount is the part of the Firebase service account JSON we need.
type serviceAccount struct {
	Type        string `json:"type"`
	ProjectID   string `json:"project_id"`
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
}

// WithEndpoint points the client at another send URL and HTTP client
// (tests, or an egress proxy). The token URL comes from the service account.
// It returns c for chaining.
func (c *Client) WithEndpoint(sendURL string, hc *http.Client) *Client {
	c.sendURL, c.http = sendURL, hc
	return c
}

// Client implements gateway.Sender for FCM.
type Client struct {
	email    string
	key      *rsa.PrivateKey
	tokenURL string
	sendURL  string
	http     *http.Client
	now      func() time.Time

	mu      sync.Mutex
	access  string
	expires time.Time
}

// New reads the service account JSON. projectID must be the Firebase project
// the apps are built against.
func New(projectID string, serviceAccountJSON []byte) (*Client, error) {
	var sa serviceAccount
	if err := json.Unmarshal(serviceAccountJSON, &sa); err != nil {
		return nil, fmt.Errorf("fcm: service account JSON: %w", err)
	}
	if sa.Type != "service_account" || sa.ClientEmail == "" || sa.PrivateKey == "" {
		return nil, errors.New("fcm: file is not a service account key")
	}
	if projectID == "" {
		return nil, errors.New("fcm: project id is required")
	}
	block, _ := pem.Decode([]byte(sa.PrivateKey))
	if block == nil {
		return nil, errors.New("fcm: private_key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("fcm: private_key: %w", err)
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("fcm: private_key is not RSA")
	}
	tokenURL := sa.TokenURI
	if tokenURL == "" {
		tokenURL = defaultTokenURL
	}
	return &Client{
		email:    sa.ClientEmail,
		key:      key,
		tokenURL: tokenURL,
		sendURL:  fmt.Sprintf(sendURLFormat, url.PathEscape(projectID)),
		http:     &http.Client{Timeout: 15 * time.Second},
		now:      time.Now,
	}, nil
}

// message mirrors the FCM v1 Message resource, data-only. There is no
// "notification" block, so Android never displays the ciphertext; the app
// decrypts it and builds the notification itself.
type message struct {
	Token   string            `json:"token,omitempty"`
	FID     string            `json:"fid,omitempty"`
	Data    map[string]string `json:"data"`
	Android *androidConfig    `json:"android,omitempty"`
	Webpush *webpushConfig    `json:"webpush,omitempty"`
}

type androidConfig struct {
	Priority    string `json:"priority"` // "HIGH" or "NORMAL"
	CollapseKey string `json:"collapse_key,omitempty"`
	TTL         string `json:"ttl,omitempty"` // e.g. "3600s"
}

type webpushConfig struct {
	Headers map[string]string `json:"headers"`
}

// Send delivers one data message and classifies FCM's answer.
func (c *Client) Send(ctx context.Context, d gateway.Device, p gateway.Push) (gateway.Outcome, error) {
	msg := message{
		Data: map[string]string{
			"nops-subject":  base64.StdEncoding.EncodeToString(p.Ciphertext),
			"nops-type":     p.Type,
			"nops-priority": p.Priority,
		},
		Android: &androidConfig{Priority: "HIGH", CollapseKey: p.CollapseID},
		Webpush: &webpushConfig{Headers: map[string]string{"Urgency": "high"}},
	}
	if p.Priority == gateway.PriorityNormal {
		msg.Android.Priority = "NORMAL"
		msg.Webpush.Headers["Urgency"] = "normal"
	}
	if p.TTL > 0 {
		secs := strconv.FormatInt(int64(p.TTL/time.Second), 10)
		msg.Android.TTL = secs + "s"
		msg.Webpush.Headers["TTL"] = secs
	}
	if d.Provider == gateway.ProviderFCMFID {
		msg.FID = d.PushToken
	} else {
		msg.Token = d.PushToken
	}
	body, err := json.Marshal(map[string]any{"message": msg})
	if err != nil {
		return gateway.Failed, err
	}

	access, err := c.accessToken(ctx)
	if err != nil {
		return gateway.Failed, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.sendURL, bytes.NewReader(body))
	if err != nil {
		return gateway.Failed, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return gateway.Failed, errors.New("fcm: request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return gateway.Delivered, nil
	}

	code := errorCode(resp.Body)
	err = fmt.Errorf("fcm: status=%d code=%s", resp.StatusCode, code)
	switch {
	case code == "UNREGISTERED":
		return gateway.Gone, err
	case resp.StatusCode == http.StatusUnauthorized:
		c.resetToken()
		return gateway.Failed, err
	default:
		return gateway.Failed, err
	}
}

// errorCode extracts FcmError.errorCode (e.g. UNREGISTERED), falling back to
// the generic status (e.g. INVALID_ARGUMENT).
func errorCode(r io.Reader) string {
	var e struct {
		Error struct {
			Status  string `json:"status"`
			Details []struct {
				Type      string `json:"@type"`
				ErrorCode string `json:"errorCode"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.NewDecoder(io.LimitReader(r, 16384)).Decode(&e) != nil {
		return "UNKNOWN"
	}
	for _, d := range e.Error.Details {
		if strings.HasSuffix(d.Type, "google.firebase.fcm.v1.FcmError") && d.ErrorCode != "" {
			return d.ErrorCode
		}
	}
	if e.Error.Status != "" {
		return e.Error.Status
	}
	return "UNKNOWN"
}

// accessToken returns a cached OAuth access token, exchanging a signed JWT
// for a new one shortly before the old one expires.
func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.access != "" && now.Before(c.expires.Add(-5*time.Minute)) {
		return c.access, nil
	}

	assertion, err := c.signedJWT(now)
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("fcm: oauth exchange: %w", err)
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&tok) != nil || tok.AccessToken == "" {
		// Usually a wrong key, a revoked key, or a wrong system clock.
		return "", fmt.Errorf("fcm: oauth exchange failed with status %d", resp.StatusCode)
	}
	c.access = tok.AccessToken
	c.expires = now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	return c.access, nil
}

// signedJWT builds the RS256 JWT, signed with the service account key, that is
// exchanged at the token URL for an OAuth access token.
func (c *Client) signedJWT(now time.Time) (string, error) {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{
		"iss":   c.email,
		"scope": scope,
		"aud":   c.tokenURL,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}

// resetToken drops the cached access token so the next Send fetches a new one,
// used after Google rejects the current token.
func (c *Client) resetToken() {
	c.mu.Lock()
	c.access = ""
	c.mu.Unlock()
}
