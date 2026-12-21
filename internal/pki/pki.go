// Package pki implements the Blade Control portal certificate authority,
// server certificate issuance, device certificate signing and the
// fingerprint-based portal identity verification used by clients.
//
// Only the Go standard library crypto packages are used. No custom
// cryptography is implemented.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/FadingBlade/BladeControl/internal/fsutil"
)

const (
	caFile        = "ca.crt"
	caKeyFile     = "ca.key"
	serverFile    = "server.crt"
	serverKeyFile = "server.key"

	caLifetime     = 10 * 365 * 24 * time.Hour
	serverLifetime = 365 * 24 * time.Hour
	renewBefore    = 30 * 24 * time.Hour
	clockSkew      = 5 * time.Minute
)

// CA is the portal's private certificate authority. Its certificate
// fingerprint is the portal identity that clients pin.
type CA struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
}

func randSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// LoadOrCreateCA loads the CA from dir, creating it on first run.
// created reports whether a new CA was generated.
func LoadOrCreateCA(dir string, now time.Time) (ca *CA, created bool, err error) {
	if err := fsutil.EnsureDir(dir, 0o700); err != nil {
		return nil, false, err
	}
	certPath, keyPath := filepath.Join(dir, caFile), filepath.Join(dir, caKeyFile)
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		ca, err := parseCA(certPEM, keyPEM)
		return ca, false, err
	case os.IsNotExist(certErr) && os.IsNotExist(keyErr):
		// fall through to create
	default:
		return nil, false, fmt.Errorf("portal CA is incomplete or unreadable (cert: %v, key: %v); refusing to overwrite", certErr, keyErr)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, false, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, false, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Blade Control Portal CA", Organization: []string{"Blade Control"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, false, fmt.Errorf("create CA certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, false, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	// Write the key first so we never have a certificate without its key.
	if err := fsutil.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, false, err
	}
	if err := fsutil.WriteFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, false, err
	}
	ca, err = parseCA(certPEM, keyPEM)
	return ca, true, err
}

func parseCA(certPEM, keyPEM []byte) (*CA, error) {
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	blk, _ := pem.Decode(keyPEM)
	if blk == nil {
		return nil, errors.New("parse CA key: no PEM data")
	}
	key, err := x509.ParseECPrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("CA certificate does not match CA key")
	}
	return &CA{Cert: cert, Key: key, CertPEM: certPEM}, nil
}

// Fingerprint returns the canonical portal-identity fingerprint of a
// certificate: "sha256:" followed by colon-separated lowercase hex of the
// SHA-256 of the DER encoding.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return "sha256:" + strings.Join(parts, ":")
}

// NormalizeFingerprint validates a user-supplied fingerprint and returns it
// in canonical form. It accepts an optional "sha256:" prefix and optional
// colons/spaces, in any letter case.
func NormalizeFingerprint(s string) (string, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != sha256.Size {
		return "", errors.New("fingerprint must be a SHA-256 value (64 hex characters)")
	}
	parts := make([]string, len(raw))
	for i, b := range raw {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return "sha256:" + strings.Join(parts, ":"), nil
}

// FingerprintsEqual compares two canonical fingerprints in constant time.
func FingerprintsEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ParseCertPEM parses a single PEM certificate.
func ParseCertPEM(data []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("no CERTIFICATE PEM block found")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// SplitHosts splits host entries into DNS names and IP addresses.
func SplitHosts(hosts []string) (dns []string, ips []net.IP) {
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, h)
		}
	}
	return dns, ips
}

func sanSet(c *x509.Certificate) []string {
	var out []string
	out = append(out, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out
}

func wantedSANs(hosts []string) []string {
	dns, ips := SplitHosts(hosts)
	out := append([]string{}, dns...)
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// EnsureServerCert returns the portal's TLS certificate for the given hosts,
// issuing a new one (signed by the CA) when none exists, the host set has
// changed, or it is close to expiry. The returned chain contains the leaf
// followed by the CA certificate so clients can pin the CA.
func (ca *CA) EnsureServerCert(dir string, hosts []string, now time.Time) (tls.Certificate, error) {
	dns, ips := SplitHosts(hosts)
	if len(dns)+len(ips) == 0 {
		return tls.Certificate{}, errors.New("at least one host name or IP address is required for the portal certificate")
	}
	certPath, keyPath := filepath.Join(dir, serverFile), filepath.Join(dir, serverKeyFile)
	if certPEM, err := os.ReadFile(certPath); err == nil {
		if keyPEM, err := os.ReadFile(keyPath); err == nil {
			if leaf, err := ParseCertPEM(certPEM); err == nil &&
				equalStrings(sanSet(leaf), wantedSANs(hosts)) &&
				leaf.NotAfter.Sub(now) > renewBefore &&
				leaf.CheckSignatureFrom(ca.Cert) == nil {
				if pair, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
					pair.Certificate = append(pair.Certificate, ca.Cert.Raw)
					return pair, nil
				}
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := randSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Blade Control Portal", Organization: []string{"Blade Control"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(serverLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("issue server certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := fsutil.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := fsutil.WriteFileAtomic(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	pair.Certificate = append(pair.Certificate, ca.Cert.Raw)
	return pair, nil
}

// SignedDevice describes a certificate issued to a device.
type SignedDevice struct {
	CertPEM   []byte
	Cert      *x509.Certificate
	Serial    string
	NotAfter  time.Time
	Fingerprt string
}

// SignDeviceCSR issues a client-authentication certificate for a device.
// The subject in the CSR is ignored: the Common Name is always the portal
// assigned device ID. Only ECDSA P-256/P-384 public keys are accepted.
// The device's private key never leaves the device.
func (ca *CA) SignDeviceCSR(csrDER []byte, deviceID string, ttl time.Duration, now time.Time) (*SignedDevice, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature invalid: %w", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || (pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384()) {
		return nil, errors.New("CSR must contain an ECDSA P-256 or P-384 public key")
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: deviceID, Organization: []string{"Blade Control Device"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("issue device certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &SignedDevice{
		CertPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Cert:      cert,
		Serial:    cert.SerialNumber.Text(16),
		NotAfter:  cert.NotAfter,
		Fingerprt: Fingerprint(cert),
	}, nil
}

// ClientPool returns an x509 pool containing only this CA, for verifying
// device client certificates.
func (ca *CA) ClientPool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// NewDeviceKeyAndCSR generates a device key pair and a CSR (client side).
func NewDeviceKeyAndCSR() (key *ecdsa.PrivateKey, csrDER []byte, err error) {
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csrDER, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "pending-enrollment"},
	}, key)
	return key, csrDER, err
}

// VerifyPortalChain validates the certificate chain presented by a portal
// during a handshake in which the client does not yet hold a trusted CA.
// The chain must contain a self-signed CA certificate and a leaf signed by
// it, valid for host. It returns the CA certificate, whose fingerprint is
// the portal identity. Callers must compare that fingerprint with a pinned
// or user-confirmed value; this function alone proves only internal
// consistency, not trustworthiness.
func VerifyPortalChain(rawCerts [][]byte, host string, now time.Time) (*x509.Certificate, error) {
	if len(rawCerts) < 2 {
		return nil, errors.New("portal did not present its CA certificate")
	}
	certs := make([]*x509.Certificate, 0, len(rawCerts))
	for _, raw := range rawCerts {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, fmt.Errorf("parse portal certificate: %w", err)
		}
		certs = append(certs, c)
	}
	leaf := certs[0]
	var root *x509.Certificate
	for _, c := range certs[1:] {
		if c.IsCA && c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil {
			root = c
			break
		}
	}
	if root == nil {
		return nil, errors.New("portal chain contains no self-signed CA certificate")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		DNSName:     host,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return nil, fmt.Errorf("portal certificate is not valid for %q: %w", host, err)
	}
	return root, nil
}
