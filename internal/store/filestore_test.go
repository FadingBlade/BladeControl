package store

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FadingBlade/BladeControl/internal/protocol"
)

func open(t *testing.T, dir string) *FileStore {
	t.Helper()
	s, err := OpenFile(dir, Options{FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOwnerCreatedOnce(t *testing.T) {
	s := open(t, t.TempDir())
	defer s.Close()
	var ok, done int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.CreateOwner(&User{ID: NewID("u"), Username: "x", Role: RoleOwner})
			if err == nil {
				atomic.AddInt32(&ok, 1)
			} else if errors.Is(err, ErrSetupDone) {
				atomic.AddInt32(&done, 1)
			}
		}()
	}
	wg.Wait()
	if ok != 1 || done != 19 {
		t.Fatalf("created=%d refused=%d", ok, done)
	}
}

// The core single-use guarantee: concurrent enrollments with one token
// produce exactly one device.
func TestTokenSingleUseUnderConcurrency(t *testing.T) {
	s := open(t, t.TempDir())
	defer s.Close()
	now := time.Now()
	_ = s.CreateToken(&EnrollmentToken{ID: "tok_1", Hash: "h", ExpiresAt: now.Add(time.Hour), CreatedAt: now})
	var wins int32
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := s.EnrollDevice("h", now, func(*EnrollmentToken) (*Device, error) {
				return &Device{ID: NewID("dev_"), State: StateEnrolled}, nil
			})
			if err == nil {
				atomic.AddInt32(&wins, 1)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || len(s.ListDevices()) != 1 {
		t.Fatalf("wins=%d devices=%d", wins, len(s.ListDevices()))
	}
}

func TestFailedBuildDoesNotConsumeToken(t *testing.T) {
	s := open(t, t.TempDir())
	defer s.Close()
	now := time.Now()
	_ = s.CreateToken(&EnrollmentToken{ID: "tok_1", Hash: "h", ExpiresAt: now.Add(time.Hour)})
	boom := errors.New("boom")
	if _, _, err := s.EnrollDevice("h", now, func(*EnrollmentToken) (*Device, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, _, err := s.EnrollDevice("h", now, func(*EnrollmentToken) (*Device, error) { return &Device{ID: "dev_a"}, nil }); err != nil {
		t.Fatalf("token was consumed by a failed enrollment: %v", err)
	}
}

func TestPersistenceAndRevocation(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	now := time.Now().UTC()
	_ = s.CreateToken(&EnrollmentToken{ID: "tok_1", Hash: "h", ExpiresAt: now.Add(time.Hour)})
	d, _, _ := s.EnrollDevice("h", now, func(*EnrollmentToken) (*Device, error) {
		return &Device{ID: "dev_a", Name: "A", State: StateEnrolled}, nil
	})
	m := protocol.Metrics{MemoryTotalBytes: 9}
	_ = s.TouchDevice(d.ID, now, &m) // unflushed runtime state must survive Close
	_ = s.AddMetric(MetricSample{DeviceID: d.ID, At: now, Metrics: m})
	if _, err := s.RevokeDevice(d.ID, "usr_1", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeDevice(d.ID, "usr_1", now); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("second revoke: %v", err)
	}
	_ = s.AppendAudit(AuditEvent{Actor: "system", Action: "x", Outcome: "success"})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir)
	defer s.Close()
	got, ok := s.GetDevice("dev_a")
	if !ok || got.State != StateRevoked || got.LastMetrics == nil || got.LastMetrics.MemoryTotalBytes != 9 {
		t.Fatalf("after reopen: %+v", got)
	}
	if len(s.Metrics("dev_a", now.Add(-time.Minute), 10)) != 1 || len(s.ListAudit(10)) != 1 {
		t.Error("metrics/audit not persisted")
	}
	// A used token can't be revoked or reused.
	if _, err := s.RevokeToken("tok_1", now); !errors.Is(err, ErrTokenUsed) {
		t.Errorf("revoke used token: %v", err)
	}
}

func TestSessionExpiryAndRetention(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	defer s.Close()
	now := time.Now()
	_ = s.CreateSession(&Session{IDHash: "s", UserID: "u", ExpiresAt: now.Add(time.Hour), IdleUntil: now.Add(time.Minute)})
	if _, ok := s.SessionByHash("s", now, time.Minute); !ok {
		t.Fatal("valid session rejected")
	}
	if _, ok := s.SessionByHash("s", now.Add(2*time.Minute), time.Minute); ok {
		t.Fatal("idle-expired session accepted")
	}
	old := now.Add(-48 * time.Hour)
	_ = s.AddMetric(MetricSample{DeviceID: "d", At: old})
	_ = s.AddMetric(MetricSample{DeviceID: "d", At: now})
	_ = s.Cleanup(now)
	if n := len(s.Metrics("d", old.Add(-time.Hour), 0)); n != 1 {
		t.Fatalf("retention kept %d samples, want 1", n)
	}
}
