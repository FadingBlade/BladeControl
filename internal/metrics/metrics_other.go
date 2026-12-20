//go:build !linux && !windows

package metrics

import (
	"os"

	"github.com/FadingBlade/BladeControl/internal/protocol"
)

// Unsupported platforms report only the basic inventory the Go runtime
// provides and advertise no metrics capabilities.
type otherPlatform struct{}

func newPlatform() platform { return otherPlatform{} }

func hostnameFallback() string { h, _ := os.Hostname(); return h }

func (otherPlatform) capabilities() []string { return nil }

func (otherPlatform) inventory(inv *protocol.Inventory) { inv.Hostname, _ = os.Hostname() }

func (otherPlatform) sample(*protocol.Metrics) {}
