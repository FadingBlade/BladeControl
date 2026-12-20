// Package client implements the Blade Control agent: portal trust
// verification, enrollment, local identity storage and the persistent
// outbound connection to the portal.
package client

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/FadingBlade/BladeControl/internal/fsutil"
	"github.com/FadingBlade/BladeControl/internal/pki"
)

const (
	configFile = "config.json"
	caFile     = "ca.pem"
	certFile   = "device.crt"
	keyFile    = "device.key"
)

// Config is the non-secret enrollment record stored on the device.
type Config struct {
	PortalURL     string    `json:"portal_url"`
	CAFingerprint string    `json:"ca_fingerprint"`
	DeviceID      string    `json:"device_id"`
	EnrolledAt    time.Time `json:"enrolled_at"`
	CertExpiresAt time.Time `json:"cert_expires_at"`
}

// ErrNotEnrolled is returned when no enrollment exists in the state dir.
var ErrNotEnrolled = errors.New("this device is not enrolled")

// DefaultStateDir returns the platform default location for client state.
func DefaultStateDir() string {
	if v := os.Getenv("BLADE_CLIENT_DIR"); v != "" {
		return v
	}
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "BladeControl", "Client")
	}
	if os.Geteuid() == 0 {
		return "/var/lib/blade-control-client"
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "blade-control-client")
	}
	return "./blade-control-client"
}

// Identity is a loaded, validated device identity.
type Identity struct {
	Config Config
	CA     *x509.Certificate
	Pool   *x509.CertPool
	Pair   tls.Certificate
}

// LoadConfig reads the enrollment record.
func LoadConfig(dir string) (*Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, configFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", configFile, err)
	}
	return &c, nil
}

// LoadIdentity loads and cross-checks all identity files: the stored CA must
// match the pinned fingerprint and the device certificate must chain to it
// and match the private key.
func LoadIdentity(dir string) (*Identity, error) {
	cfg, err := LoadConfig(dir)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, caFile))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", caFile, err)
	}
	ca, err := pki.ParseCertPEM(caPEM)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", caFile, err)
	}
	if !pki.FingerprintsEqual(pki.Fingerprint(ca), cfg.CAFingerprint) {
		return nil, errors.New("stored portal CA does not match the pinned fingerprint; refusing to continue (identity files were modified)")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, certFile), filepath.Join(dir, keyFile))
	if err != nil {
		return nil, fmt.Errorf("load device certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime: leaf.NotBefore.Add(time.Minute)}); err != nil {
		return nil, fmt.Errorf("device certificate does not chain to the pinned portal CA: %w", err)
	}
	if leaf.Subject.CommonName != cfg.DeviceID {
		return nil, errors.New("device certificate does not belong to the enrolled device ID")
	}
	pair.Leaf = leaf
	return &Identity{Config: *cfg, CA: ca, Pool: pool, Pair: pair}, nil
}

func saveIdentity(dir string, cfg *Config, caPEM, certPEM []byte, key *ecdsa.PrivateKey) error {
	if err := fsutil.EnsureDir(dir, 0o700); err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cfgJSON, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	// Private key first; the config file (which marks the device enrolled)
	// is written last so a partial save never looks like a valid enrollment.
	for _, f := range []struct {
		name string
		data []byte
		perm os.FileMode
	}{
		{keyFile, keyPEM, 0o600},
		{caFile, caPEM, 0o644},
		{certFile, certPEM, 0o644},
		{configFile, cfgJSON, 0o644},
	} {
		if err := fsutil.WriteFileAtomic(filepath.Join(dir, f.name), f.data, f.perm); err != nil {
			return err
		}
	}
	return nil
}

// Forget deletes all local identity material. It does not contact the
// portal: revoke the device in the portal as well.
func Forget(dir string) error {
	var firstErr error
	for _, n := range []string{configFile, keyFile, certFile, caFile} {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
