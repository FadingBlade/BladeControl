package pki

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestCAPersistsAndFingerprintStable(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	ca1, created, err := LoadOrCreateCA(dir, now)
	if err != nil || !created {
		t.Fatalf("create: %v created=%v", err, created)
	}
	ca2, created, err := LoadOrCreateCA(dir, now)
	if err != nil || created {
		t.Fatalf("reload: %v created=%v", err, created)
	}
	if Fingerprint(ca1.Cert) != Fingerprint(ca2.Cert) {
		t.Fatal("fingerprint changed across reload")
	}
}

func TestIncompleteCARefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := LoadOrCreateCA(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	removeFile(t, dir+"/ca.key")
	if _, _, err := LoadOrCreateCA(dir, time.Now()); err == nil {
		t.Fatal("regenerated a CA although the key was missing")
	}
}

func TestDeviceCertSigning(t *testing.T) {
	now := time.Now()
	ca, _, _ := LoadOrCreateCA(t.TempDir(), now)
	_, csr, err := NewDeviceKeyAndCSR()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := ca.SignDeviceCSR(csr, "dev_123", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if sd.Cert.Subject.CommonName != "dev_123" {
		t.Errorf("CN = %q (CSR subject must be ignored)", sd.Cert.Subject.CommonName)
	}
	if _, err := sd.Cert.Verify(x509.VerifyOptions{Roots: ca.ClientPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("issued cert does not verify: %v", err)
	}
	// Must not be usable as a server certificate or a CA.
	if sd.Cert.IsCA {
		t.Error("device cert is a CA")
	}
	if _, err := ca.SignDeviceCSR([]byte("garbage"), "dev_x", time.Hour, now); err == nil {
		t.Error("garbage CSR accepted")
	}
}

func TestServerCertReissuedWhenHostsChange(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	ca, _, _ := LoadOrCreateCA(dir, now)
	a, err := ca.EnsureServerCert(dir, []string{"a.example", "10.0.0.1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ca.EnsureServerCert(dir, []string{"10.0.0.1", "a.example"}, now)
	if string(a.Certificate[0]) != string(b.Certificate[0]) {
		t.Error("certificate reissued although hosts are unchanged")
	}
	c, _ := ca.EnsureServerCert(dir, []string{"b.example"}, now)
	if string(a.Certificate[0]) == string(c.Certificate[0]) {
		t.Error("certificate not reissued for new host set")
	}
	if _, err := ca.EnsureServerCert(dir, nil, now); err == nil {
		t.Error("no hosts accepted")
	}
}

func TestVerifyPortalChain(t *testing.T) {
	now := time.Now()
	ca, _, _ := LoadOrCreateCA(t.TempDir(), now)
	pair, _ := ca.EnsureServerCert(t.TempDir(), []string{"portal.example", "127.0.0.1"}, now)
	root, err := VerifyPortalChain(pair.Certificate, "portal.example", now)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(root) != Fingerprint(ca.Cert) {
		t.Error("wrong root returned")
	}
	if _, err := VerifyPortalChain(pair.Certificate, "other.example", now); err == nil {
		t.Error("accepted certificate for the wrong host name")
	}
	if _, err := VerifyPortalChain(pair.Certificate[:1], "portal.example", now); err == nil {
		t.Error("accepted a chain without the CA")
	}
	if _, err := VerifyPortalChain(pair.Certificate, "portal.example", now.Add(10*365*24*time.Hour)); err == nil {
		t.Error("accepted an expired certificate")
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	good := strings.Repeat("ab", 32)
	for _, in := range []string{good, "sha256:" + good, strings.ToUpper(good), "SHA256:" + strings.Repeat("AB:", 31) + "AB"} {
		out, err := NormalizeFingerprint(in)
		if err != nil || !strings.HasPrefix(out, "sha256:ab:ab") {
			t.Errorf("%q -> %q, %v", in, out, err)
		}
	}
	for _, in := range []string{"", "abc", good + "00", "zz" + good[2:]} {
		if _, err := NormalizeFingerprint(in); err == nil {
			t.Errorf("accepted bad fingerprint %q", in)
		}
	}
}
