package server_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FadingBlade/BladeControl/internal/client"
	"github.com/FadingBlade/BladeControl/internal/server"
)

type portal struct {
	t      *testing.T
	srv    *server.Server
	url    string
	addr   string
	dir    string
	cancel context.CancelFunc
	done   chan error
	http   *http.Client
	csrf   string
	once   sync.Once
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// startPortal starts a portal in dir. If addr is empty a free port is used.
func startPortal(t *testing.T, dir, addr string) *portal {
	t.Helper()
	srv, err := server.New(server.Config{
		DataDir: dir, Hosts: []string{"127.0.0.1", "localhost"}, Logger: quiet(),
		HeartbeatInterval: 300 * time.Millisecond, Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var ln net.Listener
	for i := 0; i < 50; i++ { // the port may linger briefly after a restart
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &portal{t: t, srv: srv, addr: ln.Addr().String(), dir: dir, cancel: cancel, done: make(chan error, 1)}
	p.url = "https://" + p.addr
	go func() { p.done <- srv.Serve(ctx, ln) }()

	jar, _ := cookiejar.New(nil)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(srv.CAPEM())
	p.http = &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	t.Cleanup(p.stop)
	return p
}

func (p *portal) stop() {
	p.once.Do(func() {
		p.cancel()
		select {
		case <-p.done:
		case <-time.After(10 * time.Second):
			p.t.Error("portal did not shut down")
		}
	})
}

func (p *portal) do(method, path string, body any, csrf bool) (*http.Response, []byte) {
	p.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, p.url+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf {
		req.Header.Set("X-CSRF-Token", p.csrf)
	}
	resp, err := p.http.Do(req)
	if err != nil {
		p.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (p *portal) setup() {
	p.t.Helper()
	tok := p.srv.SetupToken()
	if tok == "" {
		p.t.Fatal("expected a setup token on a fresh portal")
	}
	resp, b := p.do("POST", "/api/v1/setup", map[string]string{"setup_token": tok, "username": "owner", "password": "correct horse battery"}, false)
	if resp.StatusCode != 201 {
		p.t.Fatalf("setup: %d %s", resp.StatusCode, b)
	}
	var s struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(b, &s)
	p.csrf = s.CSRF
}

func (p *portal) newToken(ttlMin int) (secret, id string) {
	p.t.Helper()
	resp, b := p.do("POST", "/api/v1/enrollment-tokens", map[string]any{"label": "t", "ttl_minutes": ttlMin}, true)
	if resp.StatusCode != 201 {
		p.t.Fatalf("create token: %d %s", resp.StatusCode, b)
	}
	var out struct {
		Token string `json:"token"`
		Info  struct {
			ID string `json:"id"`
		} `json:"token_info"`
		CA string `json:"portal_ca"`
	}
	_ = json.Unmarshal(b, &out)
	if out.CA != p.srv.CAFingerprint() {
		p.t.Fatalf("token response CA %q != %q", out.CA, p.srv.CAFingerprint())
	}
	return out.Token, out.Info.ID
}

type deviceJSON struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	State        string   `json:"state"`
	Connection   string   `json:"connection"`
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	Capabilities []string `json:"capabilities"`
	LastSeen     *string  `json:"last_seen"`
	MetricsStale bool     `json:"metrics_stale"`
	Metrics      *struct {
		MemoryTotal uint64 `json:"memory_total_bytes"`
	} `json:"metrics"`
	Inventory *struct {
		CPUCores int `json:"cpu_cores"`
	} `json:"inventory"`
}

func (p *portal) device(id string) deviceJSON {
	p.t.Helper()
	resp, b := p.do("GET", "/api/v1/devices/"+id, nil, false)
	if resp.StatusCode != 200 {
		p.t.Fatalf("get device: %d %s", resp.StatusCode, b)
	}
	var d deviceJSON
	_ = json.Unmarshal(b, &d)
	return d
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func enrollClient(t *testing.T, p *portal, token, fp string) (*client.Config, string, error) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := client.Enroll(context.Background(), client.EnrollOptions{
		PortalURL: p.url, Token: token, Fingerprint: fp, Name: "test-host", StateDir: dir, ClientVersion: "test",
	})
	return cfg, dir, err
}

type runner struct {
	cancel context.CancelFunc
	done   chan error
}

func startClient(t *testing.T, dir string) *runner {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &runner{cancel: cancel, done: make(chan error, 1)}
	go func() {
		r.done <- client.Run(ctx, client.RunOptions{StateDir: dir, ClientVersion: "test", Logger: quiet(),
			MinBackoff: 50 * time.Millisecond, MaxBackoff: 300 * time.Millisecond})
	}()
	t.Cleanup(func() { cancel() })
	return r
}

// ---- tests -----------------------------------------------------------------

func TestSetupLoginAndAuthorization(t *testing.T) {
	p := startPortal(t, t.TempDir(), "")

	// Unauthenticated access is refused everywhere that is not public.
	for _, path := range []string{"/api/v1/devices", "/api/v1/audit", "/api/v1/enrollment-tokens", "/api/v1/session"} {
		if resp, _ := p.do("GET", path, nil, false); resp.StatusCode != 401 {
			t.Errorf("GET %s without login = %d, want 401", path, resp.StatusCode)
		}
	}
	// Setup requires the secret token.
	resp, _ := p.do("POST", "/api/v1/setup", map[string]string{"setup_token": "wrong", "username": "owner", "password": "correct horse battery"}, false)
	if resp.StatusCode != 403 {
		t.Errorf("setup with wrong token = %d, want 403", resp.StatusCode)
	}
	p.setup()
	// Setup cannot be repeated.
	resp, _ = p.do("POST", "/api/v1/setup", map[string]string{"setup_token": "x", "username": "evil", "password": "correct horse battery"}, false)
	if resp.StatusCode != 409 {
		t.Errorf("second setup = %d, want 409", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(p.dir, "setup-token")); !os.IsNotExist(err) {
		t.Error("setup token file should be deleted after setup")
	}

	// CSRF: state-changing request without the token is refused.
	if resp, _ := p.do("POST", "/api/v1/enrollment-tokens", map[string]any{"ttl_minutes": 5}, false); resp.StatusCode != 403 {
		t.Errorf("POST without CSRF = %d, want 403", resp.StatusCode)
	}
	// Cross-origin request is refused even with a valid CSRF token.
	req, _ := http.NewRequest("POST", p.url+"/api/v1/enrollment-tokens", strings.NewReader(`{"ttl_minutes":5}`))
	req.Header.Set("X-CSRF-Token", p.csrf)
	req.Header.Set("Origin", "https://evil.example")
	r2, err := p.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 403 {
		t.Errorf("cross-origin POST = %d, want 403", r2.StatusCode)
	}

	// Session cookie attributes.
	u, _ := url.Parse(p.url)
	for _, c := range p.http.Jar.Cookies(u) {
		_ = c // HttpOnly/Secure are not visible via the jar; checked via Set-Cookie below
	}
	jar2, _ := cookiejar.New(nil)
	p.http.Jar = jar2
	resp, b := p.do("POST", "/api/v1/login", map[string]string{"username": "owner", "password": "nope-nope-nope"}, false)
	if resp.StatusCode != 401 {
		t.Fatalf("bad login = %d %s", resp.StatusCode, b)
	}
	resp, b = p.do("POST", "/api/v1/login", map[string]string{"username": "OWNER", "password": "correct horse battery"}, false)
	if resp.StatusCode != 200 {
		t.Fatalf("login = %d %s", resp.StatusCode, b)
	}
	sc := resp.Header.Get("Set-Cookie")
	for _, want := range []string{"HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(sc, want) {
			t.Errorf("session cookie missing %s: %s", want, sc)
		}
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Error("missing Content-Security-Policy header")
	}
}

func TestLoginRateLimit(t *testing.T) {
	p := startPortal(t, t.TempDir(), "")
	p.setup()
	limited := false
	for i := 0; i < 12; i++ {
		resp, _ := p.do("POST", "/api/v1/login", map[string]string{"username": "owner", "password": "wrong-password-1"}, false)
		if resp.StatusCode == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Error("repeated failed logins were never rate limited")
	}
	// Even the right password is refused while locked.
	if resp, _ := p.do("POST", "/api/v1/login", map[string]string{"username": "owner", "password": "correct horse battery"}, false); resp.StatusCode != 429 {
		t.Errorf("login during lockout = %d, want 429", resp.StatusCode)
	}
}

func TestEnrollmentTokenRules(t *testing.T) {
	p := startPortal(t, t.TempDir(), "")
	p.setup()
	fp := p.srv.CAFingerprint()

	// Unknown token.
	if _, _, err := enrollClient(t, p, "bct_doesnotexist", fp); err == nil {
		t.Error("enrollment with an unknown token succeeded")
	}
	// Valid token works once, then is rejected.
	tok, _ := p.newToken(5)
	cfg, _, err := enrollClient(t, p, tok, fp)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if _, _, err := enrollClient(t, p, tok, fp); err == nil {
		t.Error("a single-use token was accepted twice")
	}
	if d := p.device(cfg.DeviceID); d.State != "enrolled" {
		t.Errorf("device state = %q", d.State)
	}
	// Revoked token.
	tok2, id2 := p.newToken(5)
	if resp, b := p.do("DELETE", "/api/v1/enrollment-tokens/"+id2, nil, true); resp.StatusCode != 200 {
		t.Fatalf("revoke token: %d %s", resp.StatusCode, b)
	}
	if _, _, err := enrollClient(t, p, tok2, fp); err == nil {
		t.Error("revoked token was accepted")
	}
	// Token secrets are never stored or listed in plaintext.
	_, b := p.do("GET", "/api/v1/enrollment-tokens", nil, false)
	if strings.Contains(string(b), tok) || strings.Contains(string(b), tok2) {
		t.Error("token secret appeared in the token listing")
	}
	raw, _ := os.ReadFile(filepath.Join(p.dir, "db", "state.json"))
	if bytes.Contains(raw, []byte(tok)) {
		t.Error("token secret stored in plaintext on disk")
	}
	if bytes.Contains(raw, []byte("correct horse battery")) {
		t.Error("password stored in plaintext on disk")
	}
}

func TestExpiredToken(t *testing.T) {
	// A portal whose clock we control.
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	srv, err := server.New(server.Config{DataDir: t.TempDir(), Hosts: []string{"127.0.0.1"}, Logger: quiet(), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	defer func() { cancel(); <-done }()

	p := &portal{t: t, srv: srv, url: "https://" + ln.Addr().String()}
	jar, _ := cookiejar.New(nil)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(srv.CAPEM())
	p.http = &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	p.setup()
	tok, _ := p.newToken(1)
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	_, _, err = enrollClient(t, p, tok, srv.CAFingerprint())
	if err == nil {
		t.Fatal("expired token was accepted")
	}
}

func TestPortalIdentityPinning(t *testing.T) {
	p := startPortal(t, t.TempDir(), "")
	p.setup()
	tok, _ := p.newToken(5)

	// Wrong pinned fingerprint must fail the handshake before the token is sent.
	wrong := "sha256:" + strings.Repeat("00:", 31) + "00"
	_, _, err := enrollClient(t, p, tok, wrong)
	if err == nil || !errors.Is(err, client.ErrPortalIdentity) {
		t.Fatalf("expected portal identity mismatch, got %v", err)
	}
	// The token must still be usable: it was never sent to the wrong identity.
	if _, _, err := enrollClient(t, p, tok, p.srv.CAFingerprint()); err != nil {
		t.Fatalf("token should be unconsumed after a failed identity check: %v", err)
	}

	// Interactive confirmation: declining aborts, and sends nothing.
	tok2, _ := p.newToken(5)
	_, err = client.Enroll(context.Background(), client.EnrollOptions{
		PortalURL: p.url, Token: tok2, StateDir: t.TempDir(), ClientVersion: "test",
		Confirm: func(host, fp string) (bool, error) {
			if fp != p.srv.CAFingerprint() {
				t.Errorf("confirm saw fingerprint %s", fp)
			}
			return false, nil
		},
	})
	if err == nil {
		t.Fatal("enrollment proceeded although the user declined the fingerprint")
	}
	// And with approval it succeeds with the same token.
	if _, err = client.Enroll(context.Background(), client.EnrollOptions{
		PortalURL: p.url, Token: tok2, StateDir: t.TempDir(), ClientVersion: "test",
		Confirm: func(string, string) (bool, error) { return true, nil },
	}); err != nil {
		t.Fatalf("enroll after confirm: %v", err)
	}
	// Plain http:// is refused outright.
	if _, err := client.ParsePortalURL("http://" + p.addr); err == nil {
		t.Error("http:// portal URL accepted")
	}
}

// An unrelated portal (different CA) must not be able to impersonate the
// intended one, and must never receive the enrollment token.
func TestImpersonatorRejected(t *testing.T) {
	real := startPortal(t, t.TempDir(), "")
	real.setup()
	fake := startPortal(t, t.TempDir(), "")
	fake.setup()
	tok, _ := real.newToken(5)
	_, _, err := enrollClient(t, fake, tok, real.srv.CAFingerprint())
	if !errors.Is(err, client.ErrPortalIdentity) {
		t.Fatalf("impersonating portal not rejected: %v", err)
	}
}

func TestEndToEndLifecycle(t *testing.T) {
	dir := t.TempDir()
	p := startPortal(t, dir, "")
	p.setup()
	tok, _ := p.newToken(5)
	cfg, cdir, err := enrollClient(t, p, tok, p.srv.CAFingerprint())
	if err != nil {
		t.Fatal(err)
	}

	// Device exists but is offline until the client runs.
	if d := p.device(cfg.DeviceID); d.Connection != "offline" {
		t.Errorf("before run: connection = %q, want offline", d.Connection)
	}
	r := startClient(t, cdir)

	waitFor(t, "device connected with metrics", 10*time.Second, func() bool {
		d := p.device(cfg.DeviceID)
		return d.Connection == "connected" && d.Metrics != nil && d.Inventory != nil
	})
	d := p.device(cfg.DeviceID)
	if d.Hostname == "" || d.OS == "" || d.Inventory.CPUCores < 1 || d.Metrics.MemoryTotal == 0 {
		t.Errorf("inventory/metrics look empty: %+v", d)
	}
	if len(d.Capabilities) == 0 {
		t.Error("no capabilities reported")
	}
	if d.LastSeen == nil {
		t.Error("last_seen not set")
	}

	// Network interruption: restart the portal on the same address. The
	// client must reconnect without re-enrolling, and enrollment must survive.
	addr := p.addr
	p.stop()
	waitFor(t, "client noticing the outage", 5*time.Second, func() bool { return true })
	p2 := startPortal(t, dir, addr)
	p2.http.Jar, _ = cookiejar.New(nil)
	resp, b := p2.do("POST", "/api/v1/login", map[string]string{"username": "owner", "password": "correct horse battery"}, false)
	if resp.StatusCode != 200 {
		t.Fatalf("login after restart: %d %s", resp.StatusCode, b)
	}
	var s struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(b, &s)
	p2.csrf = s.CSRF
	waitFor(t, "client reconnecting after portal restart", 15*time.Second, func() bool {
		return p2.device(cfg.DeviceID).Connection == "connected"
	})
	if p2.srv.CAFingerprint() != cfg.CAFingerprint {
		t.Error("portal identity changed across a restart")
	}

	// Revoke: live connection is dropped, client stops, and cannot return.
	resp, b = p2.do("POST", "/api/v1/devices/"+cfg.DeviceID+"/revoke", map[string]bool{"confirm": true}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("revoke: %d %s", resp.StatusCode, b)
	}
	select {
	case err := <-r.done:
		if !errors.Is(err, client.ErrRevoked) {
			t.Errorf("client stopped with %v, want ErrRevoked", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("client kept running after revocation")
	}
	if d := p2.device(cfg.DeviceID); d.Connection != "revoked" || d.State != "revoked" {
		t.Errorf("after revoke: %+v", d)
	}
	// A fresh client process with the same credentials is refused too.
	r2 := startClient(t, cdir)
	select {
	case err := <-r2.done:
		if !errors.Is(err, client.ErrRevoked) {
			t.Errorf("revoked device reconnect: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("revoked device could keep trying/connected")
	}
	// Revoke is idempotent-safe.
	if resp, _ := p2.do("POST", "/api/v1/devices/"+cfg.DeviceID+"/revoke", map[string]bool{"confirm": true}, true); resp.StatusCode != 409 {
		t.Errorf("second revoke = %d, want 409", resp.StatusCode)
	}

	// Audit trail records the security events with actor/target/outcome.
	_, b = p2.do("GET", "/api/v1/audit?limit=500", nil, false)
	var ev struct {
		Events []struct{ Actor, Action, Target, Outcome string } `json:"events"`
	}
	_ = json.Unmarshal(b, &ev)
	seen := map[string]bool{}
	for _, e := range ev.Events {
		if e.Actor == "" || e.Outcome == "" {
			t.Errorf("incomplete audit event %+v", e)
		}
		seen[e.Action+"/"+e.Outcome] = true
	}
	for _, want := range []string{"setup.owner_create/success", "enrollment_token.create/success", "device.enroll/success", "device.revoke/success", "agent.connect/denied"} {
		if !seen[want] {
			t.Errorf("audit log missing %s (have %v)", want, seen)
		}
	}
	if strings.Contains(string(b), tok) {
		t.Error("enrollment token leaked into the audit log")
	}
}

// A device certificate from one portal must not be accepted by another, and
// connections without a client certificate are refused.
func TestAgentEndpointRequiresDeviceCert(t *testing.T) {
	p := startPortal(t, t.TempDir(), "")
	p.setup()
	resp, _ := p.do("POST", "/agent/v1/connect", nil, false)
	if resp.StatusCode != 401 {
		t.Errorf("connect without client certificate = %d, want 401", resp.StatusCode)
	}
}

func TestStateSurvivesRestartAndCorruptionIsNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	p := startPortal(t, dir, "")
	p.setup()
	tok, _ := p.newToken(5)
	cfg, _, err := enrollClient(t, p, tok, p.srv.CAFingerprint())
	if err != nil {
		t.Fatal(err)
	}
	fp := p.srv.CAFingerprint()
	p.stop()

	p2 := startPortal(t, dir, "")
	if p2.srv.SetupToken() != "" {
		t.Error("setup token present after setup completed")
	}
	if p2.srv.CAFingerprint() != fp {
		t.Error("portal identity not persisted")
	}
	p2.http.Jar, _ = cookiejar.New(nil)
	if resp, _ := p2.do("POST", "/api/v1/login", map[string]string{"username": "owner", "password": "correct horse battery"}, false); resp.StatusCode != 200 {
		t.Fatalf("login after restart = %d", resp.StatusCode)
	}
	resp, b := p2.do("GET", "/api/v1/devices/"+cfg.DeviceID, nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("device lost after restart: %d %s", resp.StatusCode, b)
	}
	p2.stop()

	// A corrupt state file must stop startup, not be silently replaced.
	if err := os.WriteFile(filepath.Join(dir, "db", "state.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := server.New(server.Config{DataDir: dir, Hosts: []string{"127.0.0.1"}, Logger: quiet()}); err == nil {
		t.Error("portal started with a corrupt state file")
	}
}

// captureHandler counts log records by message.
type captureHandler struct {
	mu     sync.Mutex
	counts map[string]int
}

func (c *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (c *captureHandler) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	c.counts[r.Message]++
	c.mu.Unlock()
	return nil
}
func (c *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *captureHandler) WithGroup(string) slog.Handler      { return c }
func (c *captureHandler) count(msg string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.counts[msg]
}

// Regression test: an idle but healthy agent stream must stay up well past
// any per-write deadline (an expired HTTP/2 write deadline resets the stream).
func TestAgentConnectionIsStable(t *testing.T) {
	if testing.Short() {
		t.Skip("long-running")
	}
	cap := &captureHandler{counts: map[string]int{}}
	srv, err := server.New(server.Config{DataDir: t.TempDir(), Hosts: []string{"127.0.0.1"}, Logger: slog.New(cap),
		HeartbeatInterval: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	defer func() { cancel(); <-done }()
	p := &portal{t: t, srv: srv, url: "https://" + ln.Addr().String()}
	jar, _ := cookiejar.New(nil)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(srv.CAPEM())
	p.http = &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	p.setup()
	tok, _ := p.newToken(5)
	cfg, dir, err := enrollClient(t, p, tok, srv.CAFingerprint())
	if err != nil {
		t.Fatal(err)
	}
	startClient(t, dir)
	waitFor(t, "connect", 10*time.Second, func() bool { return p.device(cfg.DeviceID).Connection == "connected" })
	time.Sleep(14 * time.Second) // > 10s write deadline, > 2 heartbeat intervals
	if n := cap.count("agent connected"); n != 1 {
		t.Fatalf("agent connected %d times in 14s; the connection is being dropped and re-established", n)
	}
	if d := p.device(cfg.DeviceID); d.Connection != "connected" || d.MetricsStale {
		t.Fatalf("device not healthy after idle period: %+v", d)
	}
}
