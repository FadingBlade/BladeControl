// Package auth contains password hashing, secret token helpers and the
// rate limiter used for sensitive endpoints.
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// PBKDF2Iterations is the PBKDF2-HMAC-SHA256 work factor (OWASP 2023
// guidance for PBKDF2-HMAC-SHA256). The standard library implementation is
// used because third-party modules are not available in the current build
// environment; migrating to argon2id is tracked in docs/ROADMAP.md.
const PBKDF2Iterations = 600_000

const (
	saltLen = 16
	keyLen  = 32

	MinPasswordLen = 12
	MaxPasswordLen = 256
)

// ValidatePassword enforces the password policy.
func ValidatePassword(pw string) error {
	if utf8.RuneCountInString(pw) < MinPasswordLen {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLen)
	}
	if len(pw) > MaxPasswordLen {
		return fmt.Errorf("password must be at most %d bytes", MaxPasswordLen)
	}
	return nil
}

// ValidateUsername enforces the username policy.
func ValidateUsername(u string) error {
	if len(u) < 3 || len(u) > 64 {
		return errors.New("username must be 3-64 characters")
	}
	for _, r := range u {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return errors.New("username may contain only letters, digits, '.', '_' and '-'")
		}
	}
	return nil
}

// HashPassword returns "pbkdf2-sha256$<iter>$<salt>$<hash>" (base64, no padding).
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, PBKDF2Iterations, keyLen)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", PBKDF2Iterations, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// VerifyPassword checks pw against an encoded hash in constant time.
func VerifyPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > 10_000_000 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash is verified against when a username does not exist so that
// response time does not reveal which usernames are valid.
var dummyHash = func() string {
	h, err := HashPassword("blade-control-dummy-password")
	if err != nil {
		panic(err)
	}
	return h
}()

// VerifyDummy burns the same CPU time as a real verification.
func VerifyDummy(pw string) { VerifyPassword(pw, dummyHash) }

// RandomToken returns a URL-safe random secret with the given prefix and
// 256 bits of entropy.
func RandomToken(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failure: " + err.Error())
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// HashSecret returns the hex SHA-256 of a high-entropy secret. This is
// appropriate only for random 256-bit secrets (session cookies, enrollment
// tokens), never for passwords.
func HashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// maxLimiterKeys bounds the limiter's memory.
const maxLimiterKeys = 50000

// Limiter is a simple in-memory sliding-window failure limiter keyed by an
// arbitrary string (client IP, username, ...).
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
	now    func() time.Time
}

// NewLimiter allows max events per key within window.
func NewLimiter(max int, window time.Duration, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{max: max, window: window, hits: map[string][]time.Time{}, now: now}
}

func (l *Limiter) prune(key string, now time.Time) []time.Time {
	cut := now.Add(-l.window)
	h := l.hits[key]
	i := 0
	for i < len(h) && h[i].Before(cut) {
		i++
	}
	h = h[i:]
	if len(h) == 0 {
		delete(l.hits, key)
		return nil
	}
	l.hits[key] = h
	return h
}

// Blocked reports whether key has reached the limit, and how long until it
// is allowed again.
func (l *Limiter) Blocked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(key) > 128 {
		key = key[:128]
	}
	now := l.now()
	h := l.prune(key, now)
	if len(h) < l.max {
		return false, 0
	}
	return true, h[len(h)-l.max].Add(l.window).Sub(now)
}

// Record registers an event for key.
func (l *Limiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(key) > 128 {
		key = key[:128]
	}
	if len(l.hits) >= maxLimiterKeys {
		// Bound memory against attackers who spray unique keys: drop expired
		// entries, and if that is not enough, start over.
		for k := range l.hits {
			l.prune(k, now)
		}
		if len(l.hits) >= maxLimiterKeys {
			l.hits = map[string][]time.Time{}
		}
	}
	l.prune(key, now)
	l.hits[key] = append(l.hits[key], now)
}

// Reset clears key (e.g. after a successful login).
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
}
