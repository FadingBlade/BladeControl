package store

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/FadingBlade/BladeControl/internal/fsutil"
	"github.com/FadingBlade/BladeControl/internal/protocol"
)

const (
	stateFile    = "state.json"
	metricsFile  = "metrics.jsonl"
	auditFile    = "audit.jsonl"
	stateVersion = 1

	maxAuditInMemory     = 10000
	maxSamplesPerDevice  = 20000
	tokenKeepAfterExpiry = 30 * 24 * time.Hour
)

// NewID returns a random identifier with the given prefix.
func NewID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand failure: " + err.Error())
	}
	return prefix + hex.EncodeToString(b[:])
}

// Options configures a FileStore.
type Options struct {
	MetricsRetention time.Duration    // default 24h
	FlushInterval    time.Duration    // default 30s
	Now              func() time.Time // default time.Now
}

type state struct {
	Version  int                         `json:"version"`
	Users    map[string]*User            `json:"users"`
	Sessions map[string]*Session         `json:"sessions"`
	Tokens   map[string]*EnrollmentToken `json:"tokens"`
	Devices  map[string]*Device          `json:"devices"`
}

// FileStore is a single-process embedded store. Entities are kept in memory
// and persisted to state.json with atomic replace; metrics and audit events
// are append-only JSON-lines files. It must not be opened by two processes
// at once.
type FileStore struct {
	mu        sync.RWMutex
	dir       string
	st        state
	dirty     bool
	metrics   map[string][]MetricSample
	audit     []AuditEvent
	metricsF  *os.File
	auditF    *os.File
	retention time.Duration
	now       func() time.Time
	stop      chan struct{}
	done      chan struct{}
	closed    bool
}

var _ Store = (*FileStore)(nil)

// OpenFile opens (creating if necessary) a FileStore in dir.
func OpenFile(dir string, opt Options) (*FileStore, error) {
	if opt.MetricsRetention <= 0 {
		opt.MetricsRetention = 24 * time.Hour
	}
	if opt.FlushInterval <= 0 {
		opt.FlushInterval = 30 * time.Second
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if err := fsutil.EnsureDir(dir, 0o700); err != nil {
		return nil, err
	}
	s := &FileStore{
		dir:       dir,
		metrics:   map[string][]MetricSample{},
		retention: opt.MetricsRetention,
		now:       opt.Now,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}
	if err := s.loadState(); err != nil {
		return nil, err
	}
	if err := s.loadMetrics(); err != nil {
		return nil, err
	}
	if err := s.loadAudit(); err != nil {
		return nil, err
	}
	var err error
	if s.metricsF, err = os.OpenFile(filepath.Join(dir, metricsFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
		return nil, err
	}
	if s.auditF, err = os.OpenFile(filepath.Join(dir, auditFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
		_ = s.metricsF.Close()
		return nil, err
	}
	go s.loop(opt.FlushInterval)
	return s, nil
}

func (s *FileStore) loadState() error {
	s.st = state{Version: stateVersion, Users: map[string]*User{}, Sessions: map[string]*Session{},
		Tokens: map[string]*EnrollmentToken{}, Devices: map[string]*Device{}}
	data, err := os.ReadFile(filepath.Join(s.dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", stateFile, err)
	}
	var loaded state
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("%s is corrupt (%v); refusing to start so it is not overwritten - restore it from a backup", stateFile, err)
	}
	if loaded.Version > stateVersion {
		return fmt.Errorf("%s was written by a newer version (schema %d > %d)", stateFile, loaded.Version, stateVersion)
	}
	if loaded.Users != nil {
		s.st.Users = loaded.Users
	}
	if loaded.Sessions != nil {
		s.st.Sessions = loaded.Sessions
	}
	if loaded.Tokens != nil {
		s.st.Tokens = loaded.Tokens
	}
	if loaded.Devices != nil {
		s.st.Devices = loaded.Devices
	}
	return nil
}

// readLines streams a JSON-lines file, skipping blank and malformed lines
// (a crash can leave a truncated final line).
func readLines(path string, fn func(line []byte)) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			fn(line)
		}
		if err != nil {
			return nil
		}
	}
}

func (s *FileStore) loadMetrics() error {
	cutoff := s.now().Add(-s.retention)
	return readLines(filepath.Join(s.dir, metricsFile), func(line []byte) {
		var m MetricSample
		if json.Unmarshal(line, &m) != nil || m.At.Before(cutoff) {
			return
		}
		s.metrics[m.DeviceID] = append(s.metrics[m.DeviceID], m)
	})
}

func (s *FileStore) loadAudit() error {
	return readLines(filepath.Join(s.dir, auditFile), func(line []byte) {
		var e AuditEvent
		if json.Unmarshal(line, &e) != nil {
			return
		}
		s.audit = append(s.audit, e)
		if len(s.audit) > maxAuditInMemory {
			s.audit = s.audit[len(s.audit)-maxAuditInMemory:]
		}
	})
}

func (s *FileStore) loop(flush time.Duration) {
	defer close(s.done)
	flushT := time.NewTicker(flush)
	cleanT := time.NewTicker(time.Hour)
	defer flushT.Stop()
	defer cleanT.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-flushT.C:
			s.mu.Lock()
			if s.dirty {
				_ = s.saveLocked()
			}
			s.mu.Unlock()
		case <-cleanT.C:
			_ = s.Cleanup(s.now())
		}
	}
}

// saveLocked persists state.json. Caller holds s.mu for writing.
func (s *FileStore) saveLocked() error {
	data, err := json.Marshal(&s.st)
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(s.dir, stateFile), data, 0o600); err != nil {
		return err
	}
	s.dirty = false
	return nil
}

// Close flushes pending state and closes files.
func (s *FileStore) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stop)
	s.mu.Unlock()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.saveLocked()
	if e := s.metricsF.Close(); err == nil {
		err = e
	}
	if e := s.auditF.Close(); err == nil {
		err = e
	}
	return err
}

// ---- users & sessions ------------------------------------------------------

func (s *FileStore) CountUsers() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.st.Users)
}

func (s *FileStore) CreateOwner(u *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.st.Users) > 0 {
		return ErrSetupDone
	}
	cp := *u
	s.st.Users[cp.ID] = &cp
	if err := s.saveLocked(); err != nil {
		delete(s.st.Users, cp.ID)
		return err
	}
	return nil
}

func (s *FileStore) UserByName(username string) (*User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.st.Users {
		if strings.EqualFold(u.Username, username) {
			cp := *u
			return &cp, true
		}
	}
	return nil, false
}

func (s *FileStore) UserByID(id string) (*User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if u, ok := s.st.Users[id]; ok {
		cp := *u
		return &cp, true
	}
	return nil, false
}

func (s *FileStore) ResetUsers() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Users = map[string]*User{}
	s.st.Sessions = map[string]*Session{}
	return s.saveLocked()
}

func (s *FileStore) CreateSession(sess *Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *sess
	s.st.Sessions[cp.IDHash] = &cp
	return s.saveLocked()
}

func (s *FileStore) SessionByHash(hash string, now time.Time, idle time.Duration) (*Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.st.Sessions[hash]
	if !ok {
		return nil, false
	}
	if !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleUntil) {
		delete(s.st.Sessions, hash)
		s.dirty = true
		return nil, false
	}
	next := now.Add(idle)
	if next.After(sess.ExpiresAt) {
		next = sess.ExpiresAt
	}
	sess.IdleUntil = next
	s.dirty = true
	cp := *sess
	return &cp, true
}

func (s *FileStore) DeleteSession(hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.Sessions, hash)
	return s.saveLocked()
}

// ---- enrollment tokens -----------------------------------------------------

func (s *FileStore) CreateToken(t *EnrollmentToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *t
	s.st.Tokens[cp.ID] = &cp
	if err := s.saveLocked(); err != nil {
		delete(s.st.Tokens, cp.ID)
		return err
	}
	return nil
}

func (s *FileStore) ListTokens() []EnrollmentToken {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]EnrollmentToken, 0, len(s.st.Tokens))
	for _, t := range s.st.Tokens {
		cp := *t
		cp.Hash = "" // never leave the store
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *FileStore) RevokeToken(id string, now time.Time) (*EnrollmentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.st.Tokens[id]
	if !ok {
		return nil, ErrNotFound
	}
	if t.UsedAt != nil {
		return nil, ErrTokenUsed
	}
	if t.RevokedAt == nil {
		t.RevokedAt = &now
		if err := s.saveLocked(); err != nil {
			t.RevokedAt = nil
			return nil, err
		}
	}
	cp := *t
	cp.Hash = ""
	return &cp, nil
}

func (s *FileStore) EnrollDevice(tokenHash string, now time.Time, build func(tok *EnrollmentToken) (*Device, error)) (*Device, *EnrollmentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var tok *EnrollmentToken
	for _, t := range s.st.Tokens {
		if subtle.ConstantTimeCompare([]byte(t.Hash), []byte(tokenHash)) == 1 {
			tok = t
			break
		}
	}
	switch {
	case tok == nil:
		return nil, nil, ErrTokenInvalid
	case tok.RevokedAt != nil:
		return nil, tok.sanitized(), ErrTokenRevoked
	case tok.UsedAt != nil:
		return nil, tok.sanitized(), ErrTokenUsed
	case !now.Before(tok.ExpiresAt):
		return nil, tok.sanitized(), ErrTokenExpired
	}
	dev, err := build(tok.sanitized())
	if err != nil {
		return nil, tok.sanitized(), err
	}
	if _, exists := s.st.Devices[dev.ID]; exists {
		return nil, tok.sanitized(), ErrExists
	}
	used := now
	tok.UsedAt = &used
	tok.DeviceID = dev.ID
	cp := *dev
	s.st.Devices[cp.ID] = &cp
	if err := s.saveLocked(); err != nil {
		tok.UsedAt = nil
		tok.DeviceID = ""
		delete(s.st.Devices, cp.ID)
		return nil, tok.sanitized(), err
	}
	out := cp
	return &out, tok.sanitized(), nil
}

func (t *EnrollmentToken) sanitized() *EnrollmentToken {
	cp := *t
	cp.Hash = ""
	return &cp
}

// ---- devices ---------------------------------------------------------------

func (s *FileStore) GetDevice(id string) (*Device, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.st.Devices[id]
	if !ok {
		return nil, false
	}
	cp := *d
	return &cp, true
}

func (s *FileStore) ListDevices() []Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Device, 0, len(s.st.Devices))
	for _, d := range s.st.Devices {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *FileStore) UpdateDevice(id string, fn func(d *Device)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.st.Devices[id]
	if !ok {
		return ErrNotFound
	}
	fn(d)
	return s.saveLocked()
}

func (s *FileStore) TouchDevice(id string, seen time.Time, m *protocol.Metrics) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.st.Devices[id]
	if !ok {
		return ErrNotFound
	}
	d.LastSeen = &seen
	if m != nil {
		mc := *m
		d.LastMetrics = &mc
		at := seen
		d.MetricsAt = &at
	}
	s.dirty = true
	return nil
}

func (s *FileStore) RevokeDevice(id, by string, now time.Time) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.st.Devices[id]
	if !ok {
		return nil, ErrNotFound
	}
	if d.State == StateRevoked {
		cp := *d
		return &cp, ErrDeviceRevoked
	}
	prevState, prevAt, prevBy := d.State, d.RevokedAt, d.RevokedBy
	d.State = StateRevoked
	d.RevokedAt = &now
	d.RevokedBy = by
	if err := s.saveLocked(); err != nil {
		d.State, d.RevokedAt, d.RevokedBy = prevState, prevAt, prevBy
		return nil, err
	}
	cp := *d
	return &cp, nil
}

// ---- metrics ---------------------------------------------------------------

func (s *FileStore) AddMetric(m MetricSample) error {
	line, err := json.Marshal(m)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.metricsF.Write(append(line, '\n')); err != nil {
		return err
	}
	list := append(s.metrics[m.DeviceID], m)
	if len(list) > maxSamplesPerDevice {
		list = list[len(list)-maxSamplesPerDevice:]
	}
	s.metrics[m.DeviceID] = list
	return nil
}

func (s *FileStore) Metrics(deviceID string, since time.Time, limit int) []MetricSample {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.metrics[deviceID]
	i := sort.Search(len(list), func(i int) bool { return !list[i].At.Before(since) })
	list = list[i:]
	if limit > 0 && len(list) > limit {
		list = list[len(list)-limit:]
	}
	return append([]MetricSample(nil), list...)
}

// ---- audit -----------------------------------------------------------------

func (s *FileStore) AppendAudit(e AuditEvent) error {
	if e.ID == "" {
		e.ID = NewID("aud_")
	}
	if e.Time.IsZero() {
		e.Time = s.now().UTC()
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.auditF.Write(append(line, '\n')); err != nil {
		return err
	}
	s.audit = append(s.audit, e)
	if len(s.audit) > maxAuditInMemory {
		s.audit = s.audit[len(s.audit)-maxAuditInMemory:]
	}
	return nil
}

func (s *FileStore) ListAudit(limit int) []AuditEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := len(s.audit)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]AuditEvent, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, s.audit[i])
	}
	return out
}

// ---- maintenance -----------------------------------------------------------

// Cleanup applies retention: it drops expired metric samples (rewriting the
// metrics file), expired sessions, and long-expired enrollment tokens.
func (s *FileStore) Cleanup(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	cutoff := now.Add(-s.retention)
	pruned := false
	for id, list := range s.metrics {
		i := sort.Search(len(list), func(i int) bool { return !list[i].At.Before(cutoff) })
		if i > 0 {
			pruned = true
			list = append([]MetricSample(nil), list[i:]...)
		}
		if len(list) == 0 {
			delete(s.metrics, id)
		} else {
			s.metrics[id] = list
		}
	}
	changed := false
	for h, sess := range s.st.Sessions {
		if !now.Before(sess.ExpiresAt) || !now.Before(sess.IdleUntil) {
			delete(s.st.Sessions, h)
			changed = true
		}
	}
	for id, t := range s.st.Tokens {
		if t.UsedAt == nil && now.After(t.ExpiresAt.Add(tokenKeepAfterExpiry)) {
			delete(s.st.Tokens, id)
			changed = true
		}
	}
	if changed {
		if err := s.saveLocked(); err != nil {
			return err
		}
	}
	if pruned {
		return s.rewriteMetricsLocked()
	}
	return nil
}

func (s *FileStore) rewriteMetricsLocked() error {
	path := filepath.Join(s.dir, metricsFile)
	var buf []byte
	ids := make([]string, 0, len(s.metrics))
	for id := range s.metrics {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, m := range s.metrics[id] {
			line, err := json.Marshal(m)
			if err != nil {
				return err
			}
			buf = append(append(buf, line...), '\n')
		}
	}
	if err := fsutil.WriteFileAtomic(path, buf, 0o600); err != nil {
		return err
	}
	_ = s.metricsF.Close()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.metricsF = f
	return nil
}

// ensure protocol import is used by exported types
var _ = protocol.Version
