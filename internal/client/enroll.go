package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/FadingBlade/BladeControl/internal/metrics"
	"github.com/FadingBlade/BladeControl/internal/pki"
	"github.com/FadingBlade/BladeControl/internal/protocol"
)

// ErrPortalIdentity is returned when the portal's identity does not match
// the fingerprint the user pinned or confirmed.
var ErrPortalIdentity = errors.New("PORTAL IDENTITY MISMATCH")

// ParsePortalURL validates a portal URL. Only https is accepted.
func ParsePortalURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid portal URL %q (expected https://host:port)", raw)
	}
	if u.Scheme != "https" {
		return nil, errors.New("the portal URL must use https://")
	}
	if u.Path != "" && u.Path != "/" {
		return nil, errors.New("the portal URL must not contain a path")
	}
	return &url.URL{Scheme: "https", Host: u.Host}, nil
}

// Probe connects to the portal and returns its CA certificate, whose
// fingerprint is the portal identity. If pin is non-empty the CA fingerprint
// must equal it or the handshake fails (before any application data, and in
// particular before any enrollment token, is sent).
//
// The connection deliberately skips the platform trust store: a private
// portal CA is not in it. All verification happens in VerifyPeerCertificate.
func Probe(ctx context.Context, portal *url.URL, pin string) (*x509.Certificate, error) {
	host := portal.Hostname()
	var root *x509.Certificate
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: host,
		//nolint:gosec // chain and identity are verified in VerifyPeerCertificate below.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			ca, err := pki.VerifyPortalChain(raw, host, time.Now())
			if err != nil {
				return err
			}
			if pin != "" && !pki.FingerprintsEqual(pki.Fingerprint(ca), pin) {
				return fmt.Errorf("%w: the portal presented CA %s but %s was pinned", ErrPortalIdentity, pki.Fingerprint(ca), pin)
			}
			root = ca
			return nil
		},
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", portal.Host)
	if err != nil {
		return nil, fmt.Errorf("connect to portal: %w", err)
	}
	_ = conn.Close()
	if root == nil {
		return nil, errors.New("portal identity could not be determined")
	}
	return root, nil
}

// pinnedHTTPClient returns an HTTP client that trusts only ca.
func pinnedHTTPClient(ca *x509.Certificate, host string, extra func(*tls.Config)) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: host}
	if extra != nil {
		extra(cfg)
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     cfg,
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: 10 * time.Second,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		},
	}
}

// EnrollOptions configures Enroll.
type EnrollOptions struct {
	PortalURL     string
	Token         string
	Fingerprint   string // optional pinned portal fingerprint
	Name          string // optional display name (defaults to hostname)
	StateDir      string
	ClientVersion string
	// Confirm is called when no fingerprint was pinned. It must show the
	// fingerprint to a human and return true only on explicit approval.
	Confirm func(host, fingerprint string) (bool, error)
}

type apiErr struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// Enroll performs the full enrollment: verify the portal identity, generate
// a device key locally, exchange the one-time token for a device
// certificate, and store the identity.
func Enroll(ctx context.Context, o EnrollOptions) (*Config, error) {
	if o.StateDir == "" {
		o.StateDir = DefaultStateDir()
	}
	if o.Token == "" {
		return nil, errors.New("an enrollment token is required")
	}
	if _, err := LoadConfig(o.StateDir); err == nil {
		return nil, fmt.Errorf("this device is already enrolled (state in %s); run 'forget' first to enroll again", o.StateDir)
	} else if !errors.Is(err, ErrNotEnrolled) {
		return nil, err
	}
	portal, err := ParsePortalURL(o.PortalURL)
	if err != nil {
		return nil, err
	}
	pin := ""
	if o.Fingerprint != "" {
		if pin, err = pki.NormalizeFingerprint(o.Fingerprint); err != nil {
			return nil, err
		}
	}

	ca, err := Probe(ctx, portal, pin)
	if err != nil {
		return nil, err
	}
	fp := pki.Fingerprint(ca)
	if pin == "" {
		if o.Confirm == nil {
			return nil, errors.New("no portal fingerprint was provided and there is no way to confirm it interactively; pass --fingerprint")
		}
		ok, err := o.Confirm(portal.Host, fp)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("portal identity was not confirmed; enrollment cancelled (the token was not sent)")
		}
	}

	key, csrDER, err := pki.NewDeviceKeyAndCSR()
	if err != nil {
		return nil, err
	}
	col := metrics.New()
	inv := col.Inventory()
	body, _ := json.Marshal(map[string]any{
		"token": o.Token, "csr": base64.StdEncoding.EncodeToString(csrDER), "name": o.Name,
		"hostname": inv.Hostname, "os": runtime.GOOS, "arch": runtime.GOARCH,
		"client_version": o.ClientVersion, "protocol_versions": []int{protocol.Version},
	})
	hc := pinnedHTTPClient(ca, portal.Hostname(), nil)
	defer hc.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, portal.String()+"/agent/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("enrollment request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		var e apiErr
		if json.Unmarshal(raw, &e) == nil && e.Error.Message != "" {
			return nil, fmt.Errorf("portal refused enrollment (%d %s): %s", resp.StatusCode, e.Error.Code, e.Error.Message)
		}
		return nil, fmt.Errorf("portal refused enrollment: HTTP %d", resp.StatusCode)
	}
	var out struct {
		DeviceID       string    `json:"device_id"`
		CertificatePEM string    `json:"certificate_pem"`
		CAPEM          string    `json:"ca_pem"`
		ExpiresAt      time.Time `json:"certificate_expires_at"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("invalid enrollment response: %w", err)
	}
	if err := verifyIssued(out.CertificatePEM, out.CAPEM, out.DeviceID, fp, key); err != nil {
		return nil, fmt.Errorf("the portal returned an invalid identity: %w", err)
	}
	cfg := &Config{PortalURL: portal.String(), CAFingerprint: fp, DeviceID: out.DeviceID,
		EnrolledAt: time.Now().UTC(), CertExpiresAt: out.ExpiresAt}
	if err := saveIdentity(o.StateDir, cfg, []byte(out.CAPEM), []byte(out.CertificatePEM), key); err != nil {
		return nil, fmt.Errorf("save identity: %w", err)
	}
	// Prove that what we saved is loadable and consistent.
	if _, err := LoadIdentity(o.StateDir); err != nil {
		_ = Forget(o.StateDir)
		return nil, fmt.Errorf("saved identity failed validation: %w", err)
	}
	return cfg, nil
}

func verifyIssued(certPEM, caPEM, deviceID, wantCAFP string, key *ecdsa.PrivateKey) error {
	ca, err := pki.ParseCertPEM([]byte(caPEM))
	if err != nil {
		return fmt.Errorf("CA: %w", err)
	}
	if !pki.FingerprintsEqual(pki.Fingerprint(ca), wantCAFP) {
		return fmt.Errorf("%w: enrollment response contains a different CA", ErrPortalIdentity)
	}
	cert, err := pki.ParseCertPEM([]byte(certPEM))
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("certificate does not chain to the portal CA: %w", err)
	}
	if cert.Subject.CommonName != deviceID || deviceID == "" {
		return errors.New("certificate subject does not match the device ID")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return errors.New("certificate does not match the locally generated key")
	}
	return nil
}

// Status summarises local enrollment state for the 'status' command.
func Status(dir string) (string, error) {
	id, err := LoadIdentity(dir)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("device:      %s\nportal:      %s\nportal CA:   %s\ncertificate: expires %s\nstate dir:   %s",
		id.Config.DeviceID, id.Config.PortalURL, id.Config.CAFingerprint,
		id.Pair.Leaf.NotAfter.Format(time.RFC3339), filepath.Clean(dir)), nil
}

// ensure os is referenced on all platforms
var _ = os.Getenv
