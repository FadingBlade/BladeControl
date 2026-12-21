package metrics

import (
	"runtime"
	"testing"
	"time"

	"github.com/FadingBlade/BladeControl/internal/protocol"
)

func TestInventoryAndSampleAreReal(t *testing.T) {
	c := New()
	inv := c.Inventory()
	if inv.Hostname == "" || inv.OS != runtime.GOOS || inv.Arch != runtime.GOARCH || inv.CPUCores < 1 {
		t.Fatalf("inventory: %+v", inv)
	}
	if err := inv.Validate(); err != nil {
		t.Fatalf("inventory fails protocol validation: %v", err)
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return
	}
	// The first sample right after priming must not invent a CPU figure.
	if m := c.Sample(); m.CPUPercent != nil {
		t.Errorf("CPU reported over a sub-second interval: %v", *m.CPUPercent)
	}
	time.Sleep(1100 * time.Millisecond)
	m := c.Sample()
	if m.CPUPercent == nil || *m.CPUPercent < 0 || *m.CPUPercent > 100 {
		t.Errorf("cpu_percent after 1s = %v", m.CPUPercent)
	}
	if m.MemoryTotalBytes == 0 || m.MemoryUsedBytes == 0 || m.MemoryUsedBytes > m.MemoryTotalBytes || m.UptimeSeconds == 0 {
		t.Errorf("memory/uptime: %+v", m)
	}
	hb := protocol.Heartbeat{Metrics: m}
	if err := hb.Validate(); err != nil {
		t.Errorf("sample fails protocol validation: %v", err)
	}
	// Capabilities advertised must correspond to data actually produced.
	caps := map[string]bool{}
	for _, cp := range c.Capabilities() {
		caps[cp] = true
	}
	if caps[protocol.CapMetricsDisk] && len(m.Disks) == 0 {
		t.Error("advertises disk metrics but returned none")
	}
	if caps[protocol.CapMetricsCPU] && m.CPUPercent == nil {
		t.Error("advertises CPU metrics but returned none")
	}
}
