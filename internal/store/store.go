// Package store defines the Blade Control persistence interface and entity
// types. The business logic depends only on the Store interface so that the
// storage engine can be replaced (a SQLite/PostgreSQL implementation is
// planned; see docs/ROADMAP.md). The current implementation is FileStore.
package store

import (
	"errors"
	"time"

	"github.com/FadingBlade/BladeControl/internal/protocol"
)

// Sentinel errors.
var (
	ErrNotFound      = errors.New("not found")
	ErrExists        = errors.New("already exists")
	ErrSetupDone     = errors.New("initial setup already completed")
	ErrTokenInvalid  = errors.New("enrollment token is invalid")
	ErrTokenExpired  = errors.New("enrollment token has expired")
	ErrTokenUsed     = errors.New("enrollment token has already been used")
	ErrTokenRevoked  = errors.New("enrollment token has been revoked")
	ErrDeviceRevoked = errors.New("device is revoked")
)

// Roles. Only the owner role exists in this milestone; see docs/PERMISSIONS.md.
const RoleOwner = "owner"

// Device enrollment states.
const (
	StateEnrolled = "enrolled"
	StateRevoked  = "revoked"
)

// User is a portal account.
type User struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	PassHash  string    `json:"pass_hash"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

// Session is a browser session. Only the SHA-256 of the cookie token is stored.
type Session struct {
	IDHash    string    `json:"id_hash"`
	UserID    string    `json:"user_id"`
	CSRF      string    `json:"csrf"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"` // absolute
	IdleUntil time.Time `json:"idle_until"` // sliding
	IP        string    `json:"ip,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
}

// EnrollmentToken authorises exactly one device enrollment. Only the SHA-256
// of the secret is stored.
type EnrollmentToken struct {
	ID        string     `json:"id"`
	Hash      string     `json:"hash"`
	Label     string     `json:"label"`
	Scope     string     `json:"scope"` // "device"
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	DeviceID  string     `json:"device_id,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// Status derives a display status at time now.
func (t *EnrollmentToken) Status(now time.Time) string {
	switch {
	case t.RevokedAt != nil:
		return "revoked"
	case t.UsedAt != nil:
		return "used"
	case !now.Before(t.ExpiresAt):
		return "expired"
	default:
		return "active"
	}
}

// Device is a managed device in the universal device model (schema v1).
// Credential material is never stored here: only the certificate serial and
// fingerprint of the credential issued by the portal.
type Device struct {
	SchemaVersion int    `json:"schema_version"`
	ID            string `json:"id"`
	Name          string `json:"name"`
	// Integration identifies how the device is managed. "agent" is the only
	// integration implemented in this milestone.
	Integration string `json:"integration"`

	State      string     `json:"state"` // enrolled | revoked
	EnrolledAt time.Time  `json:"enrolled_at"`
	EnrolledBy string     `json:"enrolled_by"` // enrollment token ID
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	RevokedBy  string     `json:"revoked_by,omitempty"`

	CertSerial      string    `json:"cert_serial"`
	CertFingerprint string    `json:"cert_fingerprint"`
	CertExpiresAt   time.Time `json:"cert_expires_at"`

	ClientVersion string              `json:"client_version,omitempty"`
	Inventory     *protocol.Inventory `json:"inventory,omitempty"`
	Capabilities  []string            `json:"capabilities,omitempty"`

	LastSeen    *time.Time        `json:"last_seen,omitempty"`
	LastMetrics *protocol.Metrics `json:"last_metrics,omitempty"`
	MetricsAt   *time.Time        `json:"metrics_at,omitempty"` // client-reported collection time (portal clock when received)
}

// MetricSample is one stored heartbeat sample.
type MetricSample struct {
	DeviceID string           `json:"device_id"`
	At       time.Time        `json:"at"` // portal receive time
	Metrics  protocol.Metrics `json:"metrics"`
}

// AuditEvent is an immutable security-relevant record.
type AuditEvent struct {
	ID            string    `json:"id"`
	Time          time.Time `json:"time"`
	Actor         string    `json:"actor"`  // "user:<name>", "token:<id>", "device:<id>", "system", "anonymous"
	Action        string    `json:"action"` // e.g. "auth.login"
	Target        string    `json:"target,omitempty"`
	Outcome       string    `json:"outcome"` // "success" | "failure" | "denied"
	CorrelationID string    `json:"correlation_id,omitempty"`
	Detail        string    `json:"detail,omitempty"`
	IP            string    `json:"ip,omitempty"`
}

// Store is the persistence interface used by the portal.
type Store interface {
	// Users and sessions.
	CountUsers() int
	// CreateOwner creates the first user. It fails with ErrSetupDone if any
	// user already exists; the check and the insert are atomic.
	CreateOwner(u *User) error
	UserByName(username string) (*User, bool)
	UserByID(id string) (*User, bool)
	// ResetUsers removes all users and sessions (recovery procedure).
	ResetUsers() error
	CreateSession(s *Session) error
	// SessionByHash returns a valid session and slides its idle timeout.
	SessionByHash(hash string, now time.Time, idle time.Duration) (*Session, bool)
	DeleteSession(hash string) error

	// Enrollment tokens.
	CreateToken(t *EnrollmentToken) error
	ListTokens() []EnrollmentToken
	RevokeToken(id string, now time.Time) (*EnrollmentToken, error)
	// EnrollDevice atomically validates and consumes the token identified by
	// tokenHash, calls build to create the device, and persists both. If
	// build fails the token is not consumed.
	EnrollDevice(tokenHash string, now time.Time, build func(tok *EnrollmentToken) (*Device, error)) (*Device, *EnrollmentToken, error)

	// Devices.
	GetDevice(id string) (*Device, bool)
	ListDevices() []Device
	// UpdateDevice mutates a device under lock and persists the change
	// immediately (use for configuration and inventory changes).
	UpdateDevice(id string, fn func(d *Device)) error
	// TouchDevice records runtime state (last seen, latest metrics) without
	// an immediate disk write; it is flushed periodically and on Close.
	TouchDevice(id string, seen time.Time, m *protocol.Metrics) error
	RevokeDevice(id, by string, now time.Time) (*Device, error)

	// Metrics.
	AddMetric(s MetricSample) error
	Metrics(deviceID string, since time.Time, limit int) []MetricSample

	// Audit.
	AppendAudit(e AuditEvent) error
	ListAudit(limit int) []AuditEvent

	// Maintenance.
	Cleanup(now time.Time) error
	Close() error
}
