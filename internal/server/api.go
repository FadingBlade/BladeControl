package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/FadingBlade/BladeControl/internal/auth"
	"github.com/FadingBlade/BladeControl/internal/protocol"
	"github.com/FadingBlade/BladeControl/internal/store"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"product":          "Blade Control",
		"version":          s.cfg.Version,
		"protocol_version": protocol.Version,
		"setup_required":   s.st.CountUsers() == 0,
		"ca_fingerprint":   s.CAFingerprint(),
		"server_time":      s.cfg.Now().UTC(),
	})
}

type sessionResp struct {
	User struct {
		ID       string `json:"id"`
		Username string `json:"username"`
		Role     string `json:"role"`
	} `json:"user"`
	CSRFToken string `json:"csrf_token"`
}

func sessionJSON(user *store.User, sess *store.Session) sessionResp {
	var out sessionResp
	out.User.ID, out.User.Username, out.User.Role = user.ID, user.Username, user.Role
	out.CSRFToken = sess.CSRF
	return out
}

// ---- first-run setup -------------------------------------------------------

type setupReq struct {
	SetupToken string `json:"setup_token"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if blocked, wait := s.setupIP.Blocked(ip); blocked {
		tooMany(w, wait)
		return
	}
	var req setupReq
	if !decodeJSON(w, r, &req) {
		return
	}
	expected := s.SetupToken()
	if expected == "" {
		writeErr(w, http.StatusConflict, "setup_done", "initial setup has already been completed")
		return
	}
	if !auth.ConstantTimeEqual(strings.TrimSpace(req.SetupToken), expected) {
		s.setupIP.Record(ip)
		s.audit(r, "anonymous", "setup.owner_create", "", "denied", "invalid setup token")
		writeErr(w, http.StatusForbidden, "bad_setup_token", "the setup token is incorrect")
		return
	}
	if err := auth.ValidateUsername(req.Username); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_username", err.Error())
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_password", err.Error())
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not hash password")
		return
	}
	user := &store.User{ID: store.NewID("usr_"), Username: req.Username, PassHash: hash,
		Role: store.RoleOwner, CreatedAt: s.cfg.Now().UTC()}
	if err := s.st.CreateOwner(user); err != nil {
		if errors.Is(err, store.ErrSetupDone) {
			writeErr(w, http.StatusConflict, "setup_done", "initial setup has already been completed")
			return
		}
		s.log.Error("create owner failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not create the owner account")
		return
	}
	s.clearSetupToken()
	s.audit(r, "user:"+user.Username, "setup.owner_create", user.ID, "success", "")
	sess, err := s.newSession(w, r, user)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not create session")
		return
	}
	writeJSON(w, http.StatusCreated, sessionJSON(user, sess))
}

func tooMany(w http.ResponseWriter, wait time.Duration) {
	secs := int(wait.Seconds()) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many attempts; try again in "+strconv.Itoa(secs)+" seconds")
}

// ---- login / logout --------------------------------------------------------

type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	var req loginReq
	if !decodeJSON(w, r, &req) {
		return
	}
	userKey := strings.ToLower(req.Username)
	if blocked, wait := s.loginIP.Blocked(ip); blocked {
		tooMany(w, wait)
		return
	}
	if blocked, wait := s.loginUser.Blocked(userKey); blocked {
		s.audit(r, "anonymous", "auth.login", truncate(req.Username, 64), "denied", "account temporarily locked")
		tooMany(w, wait)
		return
	}
	user, ok := s.st.UserByName(req.Username)
	valid := false
	if ok {
		valid = auth.VerifyPassword(req.Password, user.PassHash)
	} else {
		auth.VerifyDummy(req.Password)
	}
	if !valid {
		s.loginIP.Record(ip)
		s.loginUser.Record(userKey)
		s.audit(r, "anonymous", "auth.login", truncate(req.Username, 64), "failure", "invalid credentials")
		writeErr(w, http.StatusUnauthorized, "invalid_credentials", "incorrect username or password")
		return
	}
	s.loginUser.Reset(userKey)
	sess, err := s.newSession(w, r, user)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not create session")
		return
	}
	s.audit(r, "user:"+user.Username, "auth.login", user.ID, "success", "")
	writeJSON(w, http.StatusOK, sessionJSON(user, sess))
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	writeJSON(w, http.StatusOK, sessionJSON(user, sess))
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User) {
	_ = s.st.DeleteSession(sess.IDHash)
	clearCookie(w)
	s.audit(r, "user:"+user.Username, "auth.logout", user.ID, "success", "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- enrollment tokens -----------------------------------------------------

type tokenView struct {
	ID        string     `json:"id"`
	Label     string     `json:"label"`
	Scope     string     `json:"scope"`
	Status    string     `json:"status"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	DeviceID  string     `json:"device_id,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

func (s *Server) viewToken(t *store.EnrollmentToken) tokenView {
	return tokenView{ID: t.ID, Label: t.Label, Scope: t.Scope, Status: t.Status(s.cfg.Now()),
		CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, UsedAt: t.UsedAt, DeviceID: t.DeviceID, RevokedAt: t.RevokedAt}
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	toks := s.st.ListTokens()
	out := make([]tokenView, 0, len(toks))
	for i := range toks {
		out = append(out, s.viewToken(&toks[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

type createTokenReq struct {
	Label      string `json:"label"`
	TTLMinutes int    `json:"ttl_minutes"`
}

const maxTokenTTLMinutes = 24 * 60

func cleanText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = strings.ToValidUTF8(s[:max], "")
	}
	return s
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	var req createTokenReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.TTLMinutes == 0 {
		req.TTLMinutes = 60
	}
	if req.TTLMinutes < 1 || req.TTLMinutes > maxTokenTTLMinutes {
		writeErr(w, http.StatusBadRequest, "invalid_ttl", "ttl_minutes must be between 1 and 1440")
		return
	}
	secret := auth.RandomToken("bct_")
	now := s.cfg.Now().UTC()
	tok := &store.EnrollmentToken{
		ID: store.NewID("tok_"), Hash: auth.HashSecret(secret), Label: cleanText(req.Label, 100), Scope: "device",
		CreatedBy: user.ID, CreatedAt: now, ExpiresAt: now.Add(time.Duration(req.TTLMinutes) * time.Minute),
	}
	if err := s.st.CreateToken(tok); err != nil {
		s.log.Error("create token failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not create token")
		return
	}
	s.audit(r, "user:"+user.Username, "enrollment_token.create", tok.ID, "success", "ttl_minutes="+strconv.Itoa(req.TTLMinutes))
	v := s.viewToken(tok)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":          secret, // shown exactly once
		"token_info":     v,
		"portal_ca":      s.CAFingerprint(),
		"portal_ca_note": "Pass this fingerprint to the client with --fingerprint to pin the portal identity.",
	})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	id := r.PathValue("id")
	t, err := s.st.RevokeToken(id, s.cfg.Now().UTC())
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "no such enrollment token")
	case errors.Is(err, store.ErrTokenUsed):
		writeErr(w, http.StatusConflict, "token_used", "this token was already used to enroll a device; revoke the device instead")
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "internal", "could not revoke token")
	default:
		s.audit(r, "user:"+user.Username, "enrollment_token.revoke", id, "success", "")
		writeJSON(w, http.StatusOK, s.viewToken(t))
	}
}

// ---- devices ---------------------------------------------------------------

type deviceView struct {
	ID              string              `json:"id"`
	Name            string              `json:"name"`
	Integration     string              `json:"integration"`
	State           string              `json:"state"`      // enrolled | revoked
	Connection      string              `json:"connection"` // connected | offline | revoked
	Hostname        string              `json:"hostname,omitempty"`
	OS              string              `json:"os,omitempty"`
	Platform        string              `json:"platform,omitempty"`
	Arch            string              `json:"arch,omitempty"`
	ClientVersion   string              `json:"client_version,omitempty"`
	EnrolledAt      time.Time           `json:"enrolled_at"`
	RevokedAt       *time.Time          `json:"revoked_at,omitempty"`
	LastSeen        *time.Time          `json:"last_seen,omitempty"`
	CertExpiresAt   time.Time           `json:"cert_expires_at"`
	CertFingerprint string              `json:"cert_fingerprint"`
	Capabilities    []string            `json:"capabilities"`
	Inventory       *protocol.Inventory `json:"inventory,omitempty"`
	Metrics         *protocol.Metrics   `json:"metrics,omitempty"`
	MetricsAt       *time.Time          `json:"metrics_at,omitempty"`
	MetricsAgeSecs  *int64              `json:"metrics_age_seconds,omitempty"`
	MetricsStale    bool                `json:"metrics_stale"`
}

func (s *Server) viewDevice(d *store.Device, detail bool) deviceView {
	now := s.cfg.Now()
	v := deviceView{
		ID: d.ID, Name: d.Name, Integration: d.Integration, State: d.State, ClientVersion: d.ClientVersion,
		EnrolledAt: d.EnrolledAt, RevokedAt: d.RevokedAt, LastSeen: d.LastSeen, CertExpiresAt: d.CertExpiresAt,
		CertFingerprint: d.CertFingerprint, Capabilities: d.Capabilities, Metrics: d.LastMetrics, MetricsAt: d.MetricsAt,
	}
	if v.Capabilities == nil {
		v.Capabilities = []string{}
	}
	switch {
	case d.State == store.StateRevoked:
		v.Connection = "revoked"
	case s.hub.Connected(d.ID):
		v.Connection = "connected"
	default:
		v.Connection = "offline"
	}
	if d.Inventory != nil {
		v.Hostname, v.OS, v.Platform, v.Arch = d.Inventory.Hostname, d.Inventory.OS, d.Inventory.Platform, d.Inventory.Arch
		if detail {
			v.Inventory = d.Inventory
		}
	}
	// Metrics are only "current" while the device is connected and reporting.
	v.MetricsStale = true
	if d.MetricsAt != nil {
		age := int64(now.Sub(*d.MetricsAt).Seconds())
		if age < 0 {
			age = 0
		}
		v.MetricsAgeSecs = &age
		v.MetricsStale = v.Connection != "connected" || time.Duration(age)*time.Second > 3*s.cfg.HeartbeatInterval
	}
	return v
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	devs := s.st.ListDevices()
	out := make([]deviceView, 0, len(devs))
	for i := range devs {
		out = append(out, s.viewDevice(&devs[i], false))
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out, "heartbeat_interval_seconds": int(s.cfg.HeartbeatInterval.Seconds())})
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	d, ok := s.st.GetDevice(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "no such device")
		return
	}
	writeJSON(w, http.StatusOK, s.viewDevice(d, true))
}

type metricPoint struct {
	At               time.Time `json:"at"`
	CPUPercent       *float64  `json:"cpu_percent,omitempty"`
	MemoryTotalBytes uint64    `json:"memory_total_bytes"`
	MemoryUsedBytes  uint64    `json:"memory_used_bytes"`
	Load1            *float64  `json:"load_1,omitempty"`
}

func (s *Server) handleDeviceMetrics(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	id := r.PathValue("id")
	if _, ok := s.st.GetDevice(id); !ok {
		writeErr(w, http.StatusNotFound, "not_found", "no such device")
		return
	}
	minutes := 60
	if v := r.URL.Query().Get("minutes"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 24*60 {
			writeErr(w, http.StatusBadRequest, "bad_request", "minutes must be between 1 and 1440")
			return
		}
		minutes = n
	}
	samples := s.st.Metrics(id, s.cfg.Now().Add(-time.Duration(minutes)*time.Minute), 720)
	pts := make([]metricPoint, 0, len(samples))
	for _, m := range samples {
		pts = append(pts, metricPoint{At: m.At, CPUPercent: m.Metrics.CPUPercent, MemoryTotalBytes: m.Metrics.MemoryTotalBytes,
			MemoryUsedBytes: m.Metrics.MemoryUsedBytes, Load1: m.Metrics.Load1})
	}
	writeJSON(w, http.StatusOK, map[string]any{"device_id": id, "points": pts})
}

type revokeReq struct {
	Confirm bool `json:"confirm"`
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request, _ *store.Session, user *store.User) {
	var req revokeReq
	if !decodeJSON(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeErr(w, http.StatusBadRequest, "confirmation_required", "revoking a device requires confirm=true")
		return
	}
	id := r.PathValue("id")
	d, err := s.st.RevokeDevice(id, user.ID, s.cfg.Now().UTC())
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "no such device")
		return
	case errors.Is(err, store.ErrDeviceRevoked):
		writeErr(w, http.StatusConflict, "already_revoked", "device is already revoked")
		return
	case err != nil:
		s.log.Error("revoke device failed", "device", id, "error", err)
		writeErr(w, http.StatusInternalServerError, "internal", "could not revoke device")
		return
	}
	// Terminate any live connection immediately.
	s.hub.Disconnect(id, protocol.ReasonRevoked, "this device was revoked by an administrator")
	s.audit(r, "user:"+user.Username, "device.revoke", id, "success", d.Name)
	writeJSON(w, http.StatusOK, s.viewDevice(d, true))
}

// ---- audit -----------------------------------------------------------------

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, _ *store.Session, _ *store.User) {
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeErr(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 1000")
			return
		}
		limit = n
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": s.st.ListAudit(limit)})
}
