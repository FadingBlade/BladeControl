// Package metrics collects real inventory and metrics from the local
// machine. Platform specific code lives in metrics_<os>.go files. Anything
// a platform cannot measure is omitted (never reported as zero) and the
// corresponding capability is not advertised.
package metrics

import (
	"net"
	"runtime"
	"sort"
	"time"

	"github.com/FadingBlade/BladeControl/internal/protocol"
)

// minCPUInterval is the shortest interval over which a CPU utilisation delta
// is considered meaningful.
const minCPUInterval = time.Second

// Collector gathers inventory and samples for the local device.
type Collector struct {
	p platform
}

// platform is implemented per operating system.
type platform interface {
	inventory(inv *protocol.Inventory)
	sample(m *protocol.Metrics)
	capabilities() []string
}

// New returns a collector and primes any delta-based counters.
func New() *Collector {
	c := &Collector{p: newPlatform()}
	return c
}

// Capabilities lists the capabilities this build can really provide on this OS.
func (c *Collector) Capabilities() []string {
	caps := append([]string{protocol.CapInventoryBasic}, c.p.capabilities()...)
	sort.Strings(caps)
	return caps
}

// Inventory reports static-ish system information.
func (c *Collector) Inventory() protocol.Inventory {
	inv := protocol.Inventory{
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		CPUCores: runtime.NumCPU(),
	}
	c.p.inventory(&inv)
	if inv.Hostname == "" {
		inv.Hostname = hostnameFallback()
	}
	inv.Interfaces = interfaces()
	return inv
}

// Sample collects one metrics sample.
func (c *Collector) Sample() protocol.Metrics {
	var m protocol.Metrics
	c.p.sample(&m)
	return m
}

func interfaces() []protocol.Interface {
	nics, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []protocol.Interface
	for _, n := range nics {
		if len(out) >= 64 {
			break
		}
		pi := protocol.Interface{Name: n.Name, MTU: n.MTU, Addresses: []string{}}
		if len(n.HardwareAddr) > 0 {
			pi.MAC = n.HardwareAddr.String()
		}
		if addrs, err := n.Addrs(); err == nil {
			for _, a := range addrs {
				if len(pi.Addresses) >= 32 {
					break
				}
				pi.Addresses = append(pi.Addresses, a.String())
			}
		}
		out = append(out, pi)
	}
	return out
}
