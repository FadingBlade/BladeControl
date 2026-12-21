// Package server implements the Blade Control portal: web API, enrollment,
// the agent connection endpoint and static web UI delivery.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/FadingBlade/BladeControl/internal/auth"
	"github.com/FadingBlade/BladeControl/internal/fsutil"
	"github.com/FadingBlade/BladeControl/internal/pki"
	"github.com/FadingBlade/BladeControl/internal/protocol"
	"github.com/FadingBlade/BladeControl/internal/store"
)

// Config configures a portal instance.
type Config struct {
	DataDir           string
	Listen            string
	Hosts             []string // names/IPs placed in the portal certificate
	MetricsRetention  time.Duration
	HeartbeatInterval time.Duration
	DeviceCertTTL     time.Duration
	SessionTTL        time.Duration // absolute session lifetime
	SessionIdle       time.Duration // idle timeout
	Version           string
	Logger            *slog.Logger
	Now               func() time.Time
}

func (c *Config) defaults() {
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.MetricsRetention <= 0 {
		c.MetricsRetention = 24 * time.Hour
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = protocol.DefaultHeartbeatSeconds * time.Second
	}
	if c.DeviceCertTTL <= 0 {
		c.DeviceCertTTL = 365 * 24 * time.Hour
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = 24 * time.Hour
	}
	if c.SessionIdle <= 0 {
		c.SessionIdle = 2 * time.Hour
	}
	if c.Version == "" {
		c.Version = "dev"
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// Server is a Blade Control portal.
type Server struct {
	cfg   Config
	log   *slog.Logger
	st    store.Store
	ca    *pki.CA
	cert  tls.Certificate
	hub   *Hub
	owned bool // whether we opened (and must close) the store

	loginIP   *auth.Limiter
	loginUser *auth.Limiter
	enrollIP  *auth.Limiter
	setupIP   *auth.Limiter

	setupMu    sync.Mutex
	setupToken string // empty once setup is complete

	auditThrottleMu sync.Mutex
	auditThrottle   map[string]time.Time
}

// New initialises the portal: identity (CA + server certificate), storage and
// first-run setup token. It does not start listening.
func New(cfg Config) (*Server, error) {
	cfg.defaults()
	if cfg.DataDir == "" {
		return nil, errors.New("data directory is required")
	}
	if err := fsutil.EnsureDir(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	now := cfg.Now()
	ca, created, err := pki.LoadOrCreateCA(filepath.Join(cfg.DataDir, "pki"), now)
	if err != nil {
		return nil, fmt.Errorf("portal identity: %w", err)
	}
	cert, err := ca.EnsureServerCert(filepath.Join(cfg.DataDir, "pki"), cfg.Hosts, now)
	if err != nil {
		return nil, fmt.Errorf("portal certificate: %w", err)
	}
	st, err := store.OpenFile(filepath.Join(cfg.DataDir, "db"), store.Options{MetricsRetention: cfg.MetricsRetention, Now: cfg.Now})
	if err != nil {
		return nil, fmt.Errorf("open storage: %w", err)
	}
	s := &Server{
		cfg: cfg, log: cfg.Logger, st: st, ca: ca, cert: cert, hub: newHub(), owned: true,
		loginIP:       auth.NewLimiter(20, 15*time.Minute, cfg.Now),
		loginUser:     auth.NewLimiter(5, 15*time.Minute, cfg.Now),
		enrollIP:      auth.NewLimiter(10, 10*time.Minute, cfg.Now),
		setupIP:       auth.NewLimiter(5, 10*time.Minute, cfg.Now),
		auditThrottle: map[string]time.Time{},
	}
	if created {
		s.log.Info("created new portal identity", "ca_fingerprint", pki.Fingerprint(ca.Cert))
		_ = s.st.AppendAudit(store.AuditEvent{Actor: "system", Action: "portal.identity_created", Outcome: "success",
			Detail: pki.Fingerprint(ca.Cert)})
	}
	if err := s.initSetupToken(); err != nil {
		_ = st.Close()
		return nil, err
	}
	return s, nil
}

// CAFingerprint returns the portal identity fingerprint.
func (s *Server) CAFingerprint() string { return pki.Fingerprint(s.ca.Cert) }

// CAPEM returns the portal CA certificate in PEM form.
func (s *Server) CAPEM() []byte { return s.ca.CertPEM }

// SetupToken returns the pending first-run token (empty when setup is done).
func (s *Server) SetupToken() string {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	return s.setupToken
}

func (s *Server) setupTokenPath() string { return filepath.Join(s.cfg.DataDir, "setup-token") }

func (s *Server) initSetupToken() error {
	if s.st.CountUsers() > 0 {
		_ = os.Remove(s.setupTokenPath())
		return nil
	}
	if b, err := os.ReadFile(s.setupTokenPath()); err == nil && len(strings.TrimSpace(string(b))) >= 20 {
		s.setupToken = strings.TrimSpace(string(b))
		return nil
	}
	tok := auth.RandomToken("setup_")
	if err := fsutil.WriteFileAtomic(s.setupTokenPath(), []byte(tok+"\n"), 0o600); err != nil {
		return fmt.Errorf("write setup token: %w", err)
	}
	s.setupToken = tok
	return nil
}

func (s *Server) clearSetupToken() {
	s.setupMu.Lock()
	s.setupToken = ""
	s.setupMu.Unlock()
	_ = os.Remove(s.setupTokenPath())
}

// TLSConfig returns the portal's TLS configuration. Client certificates are
// verified against the portal CA when presented; the agent endpoints require
// one, the browser endpoints do not use it.
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{s.cert},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    s.ca.ClientPool(),
		NextProtos:   []string{"h2", "http/1.1"},
	}
}

// Serve accepts connections on ln until ctx is cancelled, then shuts down
// gracefully and closes the store.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         s.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	s.log.Info("portal listening", "addr", ln.Addr().String(), "version", s.cfg.Version,
		"ca_fingerprint", s.CAFingerprint())
	if t := s.SetupToken(); t != "" {
		s.log.Warn("FIRST-RUN SETUP REQUIRED: open the portal in a browser and enter this one-time setup token. "+
			"It is also stored in "+s.setupTokenPath()+" and is deleted once setup completes.", "setup_token", t)
	}
	var err error
	select {
	case err = <-errc:
	case <-ctx.Done():
		s.hub.CloseAll(protocol.ReasonStop, "portal is shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(sctx)
		cancel()
		_ = srv.Close()
		err = nil
	}
	if cerr := s.Close(); err == nil {
		err = cerr
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// Close releases storage.
func (s *Server) Close() error {
	if s.owned {
		s.owned = false
		return s.st.Close()
	}
	return nil
}

// ---- audit helpers ---------------------------------------------------------

func (s *Server) audit(r *http.Request, actor, action, target, outcome, detail string) {
	ev := store.AuditEvent{
		Time: s.cfg.Now().UTC(), Actor: actor, Action: action, Target: target, Outcome: outcome, Detail: detail,
	}
	if r != nil {
		ev.CorrelationID = requestID(r)
		ev.IP = clientIP(r)
	}
	if err := s.st.AppendAudit(ev); err != nil {
		s.log.Error("failed to write audit event", "action", action, "error", err)
	}
}

// auditThrottled writes an audit event at most once per minute per key, to
// stop a misbehaving device from flooding the audit log.
func (s *Server) auditThrottled(key string, r *http.Request, actor, action, target, outcome, detail string) {
	now := s.cfg.Now()
	s.auditThrottleMu.Lock()
	if last, ok := s.auditThrottle[key]; ok && now.Sub(last) < time.Minute {
		s.auditThrottleMu.Unlock()
		return
	}
	s.auditThrottle[key] = now
	if len(s.auditThrottle) > 10000 {
		s.auditThrottle = map[string]time.Time{key: now}
	}
	s.auditThrottleMu.Unlock()
	s.audit(r, actor, action, target, outcome, detail)
}
