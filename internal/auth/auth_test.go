package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashing(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h, "correct") {
		t.Fatal("hash contains the password")
	}
	if !VerifyPassword("correct horse battery", h) || VerifyPassword("wrong", h) {
		t.Fatal("verification wrong")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("hashes are not salted")
	}
	for _, bad := range []string{"", "x", "pbkdf2-sha256$0$a$b", "pbkdf2-sha256$600000$!!$!!", "md5$1$a$b"} {
		if VerifyPassword("x", bad) {
			t.Errorf("accepted malformed hash %q", bad)
		}
	}
}

func TestPolicies(t *testing.T) {
	if ValidatePassword("short") == nil || ValidatePassword(strings.Repeat("a", 300)) == nil || ValidatePassword("long enough pass") != nil {
		t.Error("password policy")
	}
	for u, ok := range map[string]bool{"admin": true, "a.b-c_9": true, "ab": false, "bad name": false, "x/y": false, "": false} {
		if (ValidateUsername(u) == nil) != ok {
			t.Errorf("username %q ok=%v", u, ok)
		}
	}
}

func TestTokens(t *testing.T) {
	a, b := RandomToken("bct_"), RandomToken("bct_")
	if a == b || !strings.HasPrefix(a, "bct_") || len(a) < 40 {
		t.Errorf("weak token %q", a)
	}
	if HashSecret(a) == a || HashSecret(a) != HashSecret(a) {
		t.Error("HashSecret")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(3, time.Minute, func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if b, _ := l.Blocked("k"); b {
			t.Fatal("blocked early")
		}
		l.Record("k")
	}
	if b, wait := l.Blocked("k"); !b || wait <= 0 {
		t.Fatal("not blocked at limit")
	}
	if b, _ := l.Blocked("other"); b {
		t.Fatal("limiter leaked across keys")
	}
	now = now.Add(61 * time.Second)
	if b, _ := l.Blocked("k"); b {
		t.Fatal("still blocked after window")
	}
	l.Record("k")
	l.Reset("k")
	if b, _ := l.Blocked("k"); b {
		t.Fatal("blocked after reset")
	}
}

func TestLimiterMemoryIsBounded(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(3, time.Hour, func() time.Time { return now })
	for i := 0; i < maxLimiterKeys*2+10; i++ {
		l.Record(strings.Repeat("x", 5000) + string(rune('a'+i%26)) + time.Duration(i).String())
	}
	l.mu.Lock()
	n := len(l.hits)
	l.mu.Unlock()
	if n > maxLimiterKeys {
		t.Fatalf("limiter holds %d keys, limit %d", n, maxLimiterKeys)
	}
}
