package server

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/FadingBlade/BladeControl/internal/fsutil"
	"github.com/FadingBlade/BladeControl/internal/pki"
)

// FingerprintFromDir reads the portal CA in dataDir and returns its
// fingerprint without starting the portal.
func FingerprintFromDir(dataDir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dataDir, "pki", "ca.crt"))
	if err != nil {
		return "", fmt.Errorf("no portal identity found in %s (start the portal once to create it): %w", dataDir, err)
	}
	c, err := pki.ParseCertPEM(b)
	if err != nil {
		return "", err
	}
	return pki.Fingerprint(c), nil
}

// WriteSetupToken stores a first-run setup token for the next start.
func WriteSetupToken(dataDir, token string) error {
	return fsutil.WriteFileAtomic(filepath.Join(dataDir, "setup-token"), []byte(token+"\n"), 0o600)
}
