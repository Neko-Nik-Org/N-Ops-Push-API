package config

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func base() map[string]string {
	return map[string]string{
		"FCM_PROJECT_ID":           "demo",
		"FCM_SERVICE_ACCOUNT_PATH": "/secrets/fcm.json",
		"API_KEYS":                 strings.Repeat("a", 64) + ", " + strings.Repeat("b", 64),
		"DATABASE_URL":             "postgres://nops:nops@localhost:5432/nops_push?sslmode=disable",
	}
}

func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(base()))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":50051" || c.DatabaseURL != base()["DATABASE_URL"] || c.RateLimitPerMin != 1200 {
		t.Errorf("defaults = %+v", c)
	}
	if len(c.APIKeys) != 2 || !c.FCMEnabled() || c.APNsEnabled() || c.MTLSEnabled() || c.ReflectionEnabled {
		t.Errorf("parsed = %+v", c)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := map[string]func(m map[string]string){
		"no provider":        func(m map[string]string) { delete(m, "FCM_PROJECT_ID"); delete(m, "FCM_SERVICE_ACCOUNT_PATH") },
		"no database url":    func(m map[string]string) { delete(m, "DATABASE_URL") },
		"half fcm":           func(m map[string]string) { delete(m, "FCM_SERVICE_ACCOUNT_PATH") },
		"half apns":          func(m map[string]string) { m["APNS_KEY_PATH"] = "/k.p8" },
		"short api key":      func(m map[string]string) { m["API_KEYS"] = "short" },
		"bad rate":           func(m map[string]string) { m["RATE_LIMIT_PER_MINUTE"] = "0" },
		"cert without key":   func(m map[string]string) { m["TLS_CERT"] = "/c.pem" },
		"client CA, no cert": func(m map[string]string) { m["TLS_CLIENT_CA"] = "/ca.pem" },
		"bad reflection":     func(m map[string]string) { m["GRPC_REFLECTION"] = "maybe" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			m := base()
			change(m)
			if _, err := Load(env(m)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestLoadAPNsAndMTLS(t *testing.T) {
	m := base()
	m["APNS_KEY_PATH"], m["APNS_KEY_ID"], m["APNS_TEAM_ID"], m["APNS_TOPIC"] = "/k.p8", "KEY", "TEAM", "com.x"
	m["TLS_CERT"], m["TLS_KEY"], m["TLS_CLIENT_CA"] = "/c", "/k", "/ca"
	c, err := Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if !c.APNsEnabled() || !c.MTLSEnabled() || c.APNsAlertTitle != "New notification" {
		t.Errorf("parsed = %+v", c)
	}
}
