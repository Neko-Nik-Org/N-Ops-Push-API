// Package config reads all settings from environment variables.
package config

import (
	"errors"
	"strconv"
	"strings"
)

// Config holds every setting. See .env.example for descriptions.
type Config struct {
	ListenAddr        string
	HealthAddr        string
	SignerKeysPath    string
	APIKeys           []string
	RateLimitPerMin   int
	ReflectionEnabled bool

	TLSCert     string
	TLSKey      string
	TLSClientCA string

	APNsKeyPath    string
	APNsKeyID      string
	APNsTeamID     string
	APNsTopic      string
	APNsAlertTitle string

	FCMProjectID          string
	FCMServiceAccountPath string
}

// APNsEnabled reports whether all APNs settings are present.
func (c Config) APNsEnabled() bool { return c.APNsKeyPath != "" }

// FCMEnabled reports whether all FCM settings are present.
func (c Config) FCMEnabled() bool { return c.FCMProjectID != "" }

// MTLSEnabled reports whether client certificates are required.
func (c Config) MTLSEnabled() bool { return c.TLSClientCA != "" }

// Load reads the configuration through getenv (os.Getenv in production) and
// checks that it is complete and consistent.
func Load(getenv func(string) string) (Config, error) {
	get := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	c := Config{
		ListenAddr:            get("LISTEN_ADDR", ":50051"),
		HealthAddr:            get("HEALTH_ADDR", "127.0.0.1:8081"),
		SignerKeysPath:        get("SIGNER_PUBLIC_KEYS_PATH", ""),
		TLSCert:               get("TLS_CERT", ""),
		TLSKey:                get("TLS_KEY", ""),
		TLSClientCA:           get("TLS_CLIENT_CA", ""),
		APNsKeyPath:           get("APNS_KEY_PATH", ""),
		APNsKeyID:             get("APNS_KEY_ID", ""),
		APNsTeamID:            get("APNS_TEAM_ID", ""),
		APNsTopic:             get("APNS_TOPIC", ""),
		APNsAlertTitle:        get("APNS_ALERT_TITLE", "New notification"),
		FCMProjectID:          get("FCM_PROJECT_ID", ""),
		FCMServiceAccountPath: get("FCM_SERVICE_ACCOUNT_PATH", ""),
	}

	for _, k := range strings.Split(get("API_KEYS", ""), ",") {
		if k = strings.TrimSpace(k); k != "" {
			if len(k) < 32 {
				return c, errors.New("API_KEYS: every key must be at least 32 characters (use: openssl rand -hex 32)")
			}
			c.APIKeys = append(c.APIKeys, k)
		}
	}

	var err error
	if c.RateLimitPerMin, err = strconv.Atoi(get("RATE_LIMIT_PER_MINUTE", "1200")); err != nil || c.RateLimitPerMin < 1 {
		return c, errors.New("RATE_LIMIT_PER_MINUTE must be a positive number")
	}
	if c.ReflectionEnabled, err = strconv.ParseBool(get("GRPC_REFLECTION", "false")); err != nil {
		return c, errors.New("GRPC_REFLECTION must be true or false")
	}

	// A provider is either fully configured or not at all.
	apns := []string{c.APNsKeyPath, c.APNsKeyID, c.APNsTeamID, c.APNsTopic}
	if n := countSet(apns); n != 0 && n != len(apns) {
		return c, errors.New("APNs: set all of APNS_KEY_PATH, APNS_KEY_ID, APNS_TEAM_ID, APNS_TOPIC, or none")
	}
	fcm := []string{c.FCMProjectID, c.FCMServiceAccountPath}
	if n := countSet(fcm); n != 0 && n != len(fcm) {
		return c, errors.New("FCM: set both FCM_PROJECT_ID and FCM_SERVICE_ACCOUNT_PATH, or neither")
	}
	if !c.APNsEnabled() && !c.FCMEnabled() {
		return c, errors.New("configure at least one provider (APNs or FCM); there is nothing to deliver to")
	}

	if (c.TLSCert == "") != (c.TLSKey == "") {
		return c, errors.New("TLS: set both TLS_CERT and TLS_KEY, or neither")
	}
	if c.TLSClientCA != "" && c.TLSCert == "" {
		return c, errors.New("TLS_CLIENT_CA needs TLS_CERT and TLS_KEY")
	}
	if c.SignerKeysPath == "" {
		return c, errors.New("SIGNER_PUBLIC_KEYS_PATH must not be empty: it is the Main API's public signing key(s)")
	}
	return c, nil
}

// countSet returns how many of vals are non-empty; used to require that a
// provider's settings are all present or all absent.
func countSet(vals []string) int {
	n := 0
	for _, v := range vals {
		if v != "" {
			n++
		}
	}
	return n
}
