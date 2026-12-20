package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"github.com/FadingBlade/BladeControl/internal/auth"
	"github.com/FadingBlade/BladeControl/internal/store"
	"github.com/FadingBlade/BladeControl/internal/web"
)

type ctxKey int

const ctxRequestID ctxKey = 1

func requestID(r *http.Request) string {
	if v, ok := r.Context().Value(ctxRequestID).(string); ok {
		return v
	}
	return ""
}

// clientIP returns the TCP peer address. Proxy headers are deliberately not
// trusted: the portal is designed to be reached directly (agents use mutual
// TLS and cannot traverse a TLS-terminating proxy).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Handler returns the portal's HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public.
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	mux.HandleFunc("POST /api/v1/setup", s.handleSetup)
	mux.HandleFunc("POST /api/v1/login", s.handleLogin)

	// Session-authenticated (deny by default: every route below goes through
	// s.authed, which enforces login, CSRF and Origin checks).
	mux.HandleFunc("GET /api/v1/session", s.authed(s.handleSession))
	mux.HandleFunc("POST /api/v1/logout", s.authed(s.handleLogout))
	mux.HandleFunc("GET /api/v1/enrollment-tokens", s.authed(s.handleListTokens))
	mux.HandleFunc("POST /api/v1/enrollment-tokens", s.authed(s.handleCreateToken))
	mux.HandleFunc("DELETE /api/v1/enrollment-tokens/{id}", s.authed(s.handleRevokeToken))
	mux.HandleFunc("GET /api/v1/devices", s.authed(s.handleListDevices))
	mux.HandleFunc("GET /api/v1/devices/{id}", s.authed(s.handleGetDevice))
	mux.HandleFunc("GET /api/v1/devices/{id}/metrics", s.authed(s.handleDeviceMetrics))
	mux.HandleFunc("POST /api/v1/devices/{id}/revoke", s.authed(s.handleRevokeDevice))
	mux.HandleFunc("GET /api/v1/audit", s.authed(s.handleAudit))

	// Agent endpoints (token- or certificate-authenticated, not session based).
	mux.HandleFunc("POST /agent/v1/enroll", s.handleAgentEnroll)
	mux.HandleFunc("POST /agent/v1/connect", s.handleAgentConnect)

	// Unknown API paths are JSON 404s rather than the UI.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "unknown API endpoint")
	})
	mux.HandleFunc("/agent/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "unknown agent endpoint")
	})
	mux.Handle("/", web.Handler())

	return s.middleware(mux)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := "req_" + store.NewID("")[:16]
		r = r.WithContext(context.WithValue(r.Context(), ctxRequestID, id))
		h := w.Header()
		h.Set("X-Request-ID", id)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Strict-Transport-Security", "max-age=86400")
		h.Set("Content-Security-Policy",
			"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "+
				"font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/agent/") {
			h.Set("Cache-Control", "no-store")
		}
		// Long-lived agent streams manage their own deadlines.
		if r.URL.Path != "/agent/v1/connect" {
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(time.Now().Add(30 * time.Second))
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
		}
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic in handler", "path", r.URL.Path, "panic", rec, "stack", string(debug.Stack()))
				writeErr(w, http.StatusInternalServerError, "internal", "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// ---- JSON helpers ----------------------------------------------------------

type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	var b errorBody
	b.Error.Code, b.Error.Message = code, msg
	writeJSON(w, status, b)
}

// decodeJSON reads a size-limited, strictly validated JSON body.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON request body")
		}
		return false
	}
	if dec.More() {
		writeErr(w, http.StatusBadRequest, "bad_request", "unexpected data after JSON body")
		return false
	}
	return true
}

// ---- session authentication ------------------------------------------------

const cookieName = "bc_session"

type authedHandler func(w http.ResponseWriter, r *http.Request, sess *store.Session, user *store.User)

// authed wraps a handler so it only runs for a logged-in user. For
// state-changing methods it also requires the per-session CSRF token and a
// same-origin Origin header (when the browser sends one).
func (s *Server) authed(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil || c.Value == "" {
			writeErr(w, http.StatusUnauthorized, "unauthenticated", "login required")
			return
		}
		sess, ok := s.st.SessionByHash(auth.HashSecret(c.Value), s.cfg.Now(), s.cfg.SessionIdle)
		if !ok {
			clearCookie(w)
			writeErr(w, http.StatusUnauthorized, "unauthenticated", "session expired, please log in again")
			return
		}
		user, ok := s.st.UserByID(sess.UserID)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "unauthenticated", "account no longer exists")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					s.audit(r, "user:"+user.Username, "security.csrf_blocked", r.URL.Path, "denied", "origin mismatch")
					writeErr(w, http.StatusForbidden, "forbidden", "cross-origin request blocked")
					return
				}
			}
			if !auth.ConstantTimeEqual(r.Header.Get("X-CSRF-Token"), sess.CSRF) {
				s.audit(r, "user:"+user.Username, "security.csrf_blocked", r.URL.Path, "denied", "missing or invalid CSRF token")
				writeErr(w, http.StatusForbidden, "csrf", "missing or invalid CSRF token")
				return
			}
		}
		next(w, r, sess, user)
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: value, Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(s.cfg.SessionTTL.Seconds()),
	})
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, Secure: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// newSession creates a session for user and sets the cookie.
func (s *Server) newSession(w http.ResponseWriter, r *http.Request, user *store.User) (*store.Session, error) {
	secret := auth.RandomToken("")
	now := s.cfg.Now()
	sess := &store.Session{
		IDHash: auth.HashSecret(secret), UserID: user.ID, CSRF: auth.RandomToken(""),
		CreatedAt: now, ExpiresAt: now.Add(s.cfg.SessionTTL), IdleUntil: now.Add(s.cfg.SessionIdle),
		IP: clientIP(r), UserAgent: truncate(r.UserAgent(), 200),
	}
	if err := s.st.CreateSession(sess); err != nil {
		return nil, err
	}
	s.setSessionCookie(w, secret)
	return sess, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
