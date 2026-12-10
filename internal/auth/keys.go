// Package auth checks the API keys callers send in the x-api-key header.
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
)

// Keys holds SHA-256 digests of the accepted API keys, never the keys.
type Keys struct {
	digests [][32]byte
}

// NewKeys stores only the SHA-256 digest of each key.
func NewKeys(keys []string) *Keys {
	k := &Keys{}
	for _, key := range keys {
		k.digests = append(k.digests, sha256.Sum256([]byte(key)))
	}
	return k
}

// Empty reports whether no key is configured; then every call is refused.
func (k *Keys) Empty() bool { return len(k.digests) == 0 }

// Match reports whether presented is one of the keys. It compares against
// every key in constant time, and returns a short fingerprint that is safe
// to log and to use as the rate-limit bucket.
func (k *Keys) Match(presented string) (fingerprint string, ok bool) {
	d := sha256.Sum256([]byte(presented))
	match := 0
	for _, want := range k.digests {
		match |= subtle.ConstantTimeCompare(d[:], want[:])
	}
	if match != 1 {
		return "", false
	}
	return hex.EncodeToString(d[:4]), true
}
