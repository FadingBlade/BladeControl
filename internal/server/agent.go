package server

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/FadingBlade/BladeControl/internal/auth"
	"github.com/FadingBlade/BladeControl/internal/pki"
	"github.com/FadingBlade/BladeControl/internal/protocol"
	"github.com/FadingBlade/BladeControl/internal/store"
)

// ---- connection hub --------------------------------------------------------

type agentConn struct {
	deviceID string
	cancel   context.CancelFunc
	since    time.Time

	mu     sync.Mutex
	reason string
	msg    string
}

func (c *agentConn) close(reason, msg string) {
	c.mu.Lock()
	if c.reason == "" {
		c.reason, c.msg = reason, msg
	}
	c.mu.Unlock()
	c.cancel()
}

func (c *agentConn) byeInfo() (string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reason, c.msg
}

// Hub tracks live agent connections. At most one connection per device is
// active; a newer connection replaces the older one.
type Hub struct {
	mu    sync.Mutex
	conns map[string]*agentConn
}

func newHub() *Hub { return &Hub{conns: map[string]*agentConn{}} }

func (h *Hub) register(c *agentConn) (old *agentConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	old = h.conns[c.deviceID]
	h.conns[c.deviceID] = c
	return old
}

func (h *Hub) unregister(c *agentConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns[c.deviceID] == c {
		delete(h.conns, c.deviceID)
	}
}

// Connected reports whether a device currently has a live connection.
func (h *Hub) Connected(deviceID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.conns[deviceID]
	return ok
}

// Disconnect terminates a device's connection, if any.
func (h *Hub) Disconnect(deviceID, reason, msg string) bool {
	h.mu.Lock()
	c := h.conns[deviceID]
	h.mu.Unlock()
	if c == nil {
		return false
	}
	c.close(reason, msg)
	return true
}

// CloseAll terminates every connection.
func (h *Hub) CloseAll(reason, msg string) {
	h.mu.Lock()
	list := make([]*agentConn, 0, len(h.conns))
	for _, c := range h.conns {
		list = append(list, c)
	}
	h.mu.Unlock()
	for _, c := range list {
		c.close(reason, msg)
	}
}

// ---- enrollment ------------------------------------------------------------

type enrollReq struct {
	Token            string `json:"token"`
	CSR              string `json:"csr"` // base64 (standard) DER PKCS#10
	Name             string `json:"name"`
	Hostname         string `json:"hostname"`
	OS               string `json:"os"`
	Arch             string `json:"arch"`
	ClientVersion    string `json:"client_version"`
	ProtocolVersions []int  `json:"protocol_versions"`
}

type enrollResp struct {
	DeviceID                 string    `json:"device_id"`
	CertificatePEM           string    `json:"certificate_pem"`
	CAPEM                    string    `json:"ca_pem"`
	CertificateExpiresAt     time.Time `json:"certificate_expires_at"`
	ProtocolVersion          int       `json:"protocol_version"`
	HeartbeatIntervalSeconds int       `json:"heartbeat_interval_seconds"`
}

const enrollDeniedMsg = "the enrollment token is invalid, expired, revoked, or has already been used"

func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if blocked, wait := s.enrollIP.Blocked(ip); blocked {
		tooMany(w, wait)
		return
	}
	var req enrollReq
	if !decodeJSON(w, r, &req) {
		return
	}
	deny := func(reason string, tokID string) {
		s.enrollIP.Record(ip)
		s.audit(r, "anonymous", "device.enroll", tokID, "denied", reason)
		writeErr(w, http.StatusUnauthorized, "enrollment_denied", enrollDeniedMsg)
	}
	if req.Token == "" || len(req.Token) > 200 {
		deny("missing or malformed token", "")
		return
	}
	supported := false
	for _, v := range req.ProtocolVersions {
		if v == protocol.Version {
			supported = true
		}
	}
	if !supported {
		writeErr(w, http.StatusBadRequest, "unsupported_version", "this portal speaks protocol version 1; update the client")
		return
	}
	csr, err := base64.StdEncoding.DecodeString(req.CSR)
	if err != nil || len(csr) == 0 || len(csr) > 8192 {
		writeErr(w, http.StatusBadRequest, "bad_csr", "csr must be a base64-encoded DER certificate request")
		return
	}
	hostname := cleanText(req.Hostname, 253)
	name := cleanText(req.Name, 100)
	if name == "" {
		name = hostname
	}
	if name == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "a device name or hostname is required")
		return
	}

	now := s.cfg.Now().UTC()
	var signed *pki.SignedDevice
	dev, tok, err := s.st.EnrollDevice(auth.HashSecret(req.Token), now, func(tok *store.EnrollmentToken) (*store.Device, error) {
		id := store.NewID("dev_")
		sd, err := s.ca.SignDeviceCSR(csr, id, s.cfg.DeviceCertTTL, now)
		if err != nil {
			return nil, &badCSRError{err}
		}
		signed = sd
		return &store.Device{
			SchemaVersion: 1, ID: id, Name: name, Integration: "agent", State: store.StateEnrolled,
			EnrolledAt: now, EnrolledBy: tok.ID, CertSerial: sd.Serial, CertFingerprint: sd.Fingerprt,
			CertExpiresAt: sd.NotAfter, ClientVersion: cleanText(req.ClientVersion, 64),
			Inventory: &protocol.Inventory{Hostname: hostname, OS: cleanText(req.OS, 32), Arch: cleanText(req.Arch, 32)},
		}, nil
	})
	tokID := ""
	if tok != nil {
		tokID = tok.ID
	}
	var bad *badCSRError
	switch {
	case errors.As(err, &bad):
		writeErr(w, http.StatusBadRequest, "bad_csr", bad.Error())
		return
	case errors.Is(err, store.ErrTokenInvalid):
		deny("unknown token", tokID)
		return
	case errors.Is(err, store.ErrTokenExpired):
		deny("token expired", tokID)
		return
	case errors.Is(err, store.ErrTokenUsed):
		deny("token already used", tokID)
		return
	case errors.Is(err, store.ErrTokenRevoked):
		deny("token revoked", tokID)
		return
	case err != nil:
		s.log.Error("enrollment failed", "error", err)
		writeErr(w, http.StatusInternalServerError, "internal", "enrollment failed")
		return
	}
	s.audit(r, "token:"+tok.ID, "device.enroll", dev.ID, "success", name)
	s.log.Info("device enrolled", "device", dev.ID, "name", name)
	writeJSON(w, http.StatusCreated, enrollResp{
		DeviceID: dev.ID, CertificatePEM: string(signed.CertPEM), CAPEM: string(s.ca.CertPEM),
		CertificateExpiresAt: signed.NotAfter, ProtocolVersion: protocol.Version,
		HeartbeatIntervalSeconds: int(s.cfg.HeartbeatInterval.Seconds()),
	})
}

type badCSRError struct{ err error }

func (e *badCSRError) Error() string { return e.err.Error() }

// ---- agent connection ------------------------------------------------------

// authenticateAgent validates the mutual-TLS client certificate and the
// device's current standing. It writes the error response itself.
func (s *Server) authenticateAgent(w http.ResponseWriter, r *http.Request) (*store.Device, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		writeErr(w, http.StatusUnauthorized, "client_certificate_required", "a valid device certificate is required")
		return nil, false
	}
	cert := r.TLS.PeerCertificates[0]
	id := cert.Subject.CommonName
	dev, ok := s.st.GetDevice(id)
	if !ok {
		s.auditThrottled("unknown:"+id, r, "device:"+truncate(id, 64), "agent.connect", "", "denied", "unknown device")
		writeErr(w, http.StatusForbidden, "unknown_device", "this device is not known to the portal")
		return nil, false
	}
	if dev.State != store.StateEnrolled {
		s.auditThrottled("revoked:"+id, r, "device:"+id, "agent.connect", id, "denied", "device revoked")
		writeErr(w, http.StatusForbidden, "device_revoked", "this device has been revoked; re-enroll it with a new token")
		return nil, false
	}
	if cert.SerialNumber.Text(16) != dev.CertSerial {
		s.auditThrottled("serial:"+id, r, "device:"+id, "agent.connect", id, "denied", "certificate superseded")
		writeErr(w, http.StatusForbidden, "certificate_superseded", "this device certificate is no longer current")
		return nil, false
	}
	return dev, true
}

type inbound struct {
	env *protocol.Envelope
	err error
}

func (s *Server) handleAgentConnect(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.authenticateAgent(w, r)
	if !ok {
		return
	}
	if r.ProtoMajor < 2 {
		writeErr(w, http.StatusUpgradeRequired, "http2_required", "the agent stream requires HTTP/2")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	conn := &agentConn{deviceID: dev.ID, cancel: cancel, since: s.cfg.Now()}
	if old := s.hub.register(conn); old != nil {
		old.close(protocol.ReasonReplace, "a newer connection from this device replaced this one")
	}
	defer s.hub.unregister(conn)
	// Close the revoke race: a revocation that landed between authentication
	// and registration would find no connection to drop. Re-check now that we
	// are registered; any later revocation will find and close this connection.
	if cur, ok := s.st.GetDevice(dev.ID); !ok || cur.State != store.StateEnrolled {
		s.auditThrottled("revoked:"+dev.ID, r, "device:"+dev.ID, "agent.connect", dev.ID, "denied", "device revoked")
		writeErr(w, http.StatusForbidden, "device_revoked", "this device has been revoked; re-enroll it with a new token")
		return
	}
	defer func() { _ = s.st.TouchDevice(dev.ID, s.cfg.Now().UTC(), nil) }()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil {
		return
	}

	in := make(chan inbound, 8)
	go func() {
		rd := protocol.NewReader(r.Body)
		for {
			env, err := rd.Read()
			select {
			case in <- inbound{env, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	send := func(typ string, payload any) error {
		b, err := protocol.Encode(typ, "", payload)
		if err != nil {
			return err
		}
		// The deadline bounds only this write. It MUST be cleared afterwards:
		// on HTTP/2 an expired write deadline resets the whole stream, which
		// would drop an otherwise healthy, idle connection.
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
		if _, err := w.Write(b); err != nil {
			return err
		}
		return rc.Flush()
	}
	bye := func(reason, msg string) { _ = send(protocol.TypeBye, protocol.Bye{Reason: reason, Message: msg}) }
	log := s.log.With("device", dev.ID, "remote", clientIP(r))

	// 1. Hello.
	var hello protocol.Hello
	select {
	case <-ctx.Done():
		reason, msg := conn.byeInfo()
		bye(reason, msg)
		return
	case <-time.After(10 * time.Second):
		bye(protocol.ReasonTimeout, "no hello received")
		return
	case m := <-in:
		if m.err != nil || m.env.Type != protocol.TypeHello || protocol.Decode(m.env, &hello) != nil || hello.Validate() != nil {
			log.Warn("invalid hello", "error", m.err)
			bye(protocol.ReasonProto, "first message must be a valid hello")
			return
		}
	}
	if !hello.Supports(protocol.Version) {
		bye(protocol.ReasonVersion, "this portal requires protocol version 1")
		return
	}
	now := s.cfg.Now().UTC()
	inv := hello.Inventory
	_ = s.st.UpdateDevice(dev.ID, func(d *store.Device) {
		d.Inventory = &inv
		d.Capabilities = append([]string(nil), hello.Capabilities...)
		d.ClientVersion = hello.ClientVersion
		d.LastSeen = &now
	})
	if err := send(protocol.TypeHelloAck, protocol.HelloAck{
		ProtocolVersion: protocol.Version, ServerTime: now, DeviceID: dev.ID,
		HeartbeatIntervalSeconds: int(s.cfg.HeartbeatInterval.Seconds()),
	}); err != nil {
		return
	}
	log.Info("agent connected", "client_version", hello.ClientVersion)

	// 2. Heartbeat loop.
	deadline := 3 * s.cfg.HeartbeatInterval
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	var lastSeq uint64
	windowStart, windowCount := time.Now(), 0
	for {
		select {
		case <-ctx.Done():
			reason, msg := conn.byeInfo()
			if reason == "" {
				return // client went away
			}
			bye(reason, msg)
			log.Info("agent disconnected by portal", "reason", reason)
			return
		case <-timer.C:
			bye(protocol.ReasonTimeout, "no heartbeat received")
			log.Warn("agent heartbeat timeout")
			return
		case m := <-in:
			if m.err != nil {
				if !errors.Is(m.err, io.EOF) && !errors.Is(m.err, context.Canceled) {
					log.Info("agent stream ended", "error", m.err)
					if strings.Contains(m.err.Error(), "invalid") || errors.Is(m.err, protocol.ErrTooLarge) {
						bye(protocol.ReasonProto, m.err.Error())
					}
				}
				return
			}
			if time.Since(windowStart) > time.Second {
				windowStart, windowCount = time.Now(), 0
			}
			if windowCount++; windowCount > 10 {
				bye(protocol.ReasonRate, "too many messages")
				return
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(deadline)
			switch m.env.Type {
			case protocol.TypeHeartbeat:
				var hb protocol.Heartbeat
				if protocol.Decode(m.env, &hb) != nil || hb.Validate() != nil {
					bye(protocol.ReasonProto, "invalid heartbeat")
					return
				}
				if hb.Seq <= lastSeq && lastSeq != 0 {
					continue // duplicate or replayed message
				}
				lastSeq = hb.Seq
				at := s.cfg.Now().UTC()
				_ = s.st.AddMetric(store.MetricSample{DeviceID: dev.ID, At: at, Metrics: hb.Metrics})
				_ = s.st.TouchDevice(dev.ID, at, &hb.Metrics)
			case protocol.TypeError, protocol.TypeBye:
				return
			default:
				_ = send(protocol.TypeError, protocol.ErrorMsg{Code: "unknown_type", Message: "unsupported message type"})
			}
		}
	}
}
