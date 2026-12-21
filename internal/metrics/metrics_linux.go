//go:build linux

package metrics

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/FadingBlade/BladeControl/internal/protocol"
)

type linuxPlatform struct {
	mu        sync.Mutex
	lastTotal uint64
	lastIdle  uint64
	lastAt    time.Time
	haveLast  bool
}

func newPlatform() platform {
	p := &linuxPlatform{}
	p.cpuPercent() // prime the delta counters
	return p
}

func hostnameFallback() string {
	h, _ := os.Hostname()
	return h
}

func (p *linuxPlatform) capabilities() []string {
	return []string{
		protocol.CapMetricsCPU, protocol.CapMetricsMemory, protocol.CapMetricsDisk,
		protocol.CapMetricsUptime, protocol.CapMetricsLoad, protocol.CapMetricsNetwork,
	}
}

func readFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (p *linuxPlatform) inventory(inv *protocol.Inventory) {
	inv.Hostname, _ = os.Hostname()
	inv.KernelVersion = readFile("/proc/sys/kernel/osrelease")

	// /etc/os-release
	if f, err := os.Open("/etc/os-release"); err == nil {
		defer f.Close()
		kv := map[string]string{}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), "="); ok {
				kv[k] = strings.Trim(v, `"'`)
			}
		}
		inv.Platform = kv["PRETTY_NAME"]
		if inv.Platform == "" {
			inv.Platform = kv["NAME"]
		}
		inv.PlatformVersion = kv["VERSION_ID"]
	}

	// CPU model
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "model name") || strings.HasPrefix(line, "Model") || strings.HasPrefix(line, "Hardware") {
				if _, v, ok := strings.Cut(line, ":"); ok {
					inv.CPUModel = strings.TrimSpace(v)
					break
				}
			}
		}
	}

	if mt, _ := memInfo(); mt > 0 {
		inv.MemoryTotal = mt
	}
	if up := uptimeSeconds(); up > 0 {
		bt := time.Now().Add(-time.Duration(up) * time.Second).UTC().Truncate(time.Second)
		inv.BootTime = &bt
	}
}

func memInfo() (total, used uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	vals := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 {
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				vals[strings.TrimSuffix(fields[0], ":")] = v * 1024 // kB -> bytes
			}
		}
	}
	total = vals["MemTotal"]
	avail, ok := vals["MemAvailable"]
	if !ok {
		avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	if total == 0 || avail > total {
		return total, 0
	}
	return total, total - avail
}

func uptimeSeconds() uint64 {
	fields := strings.Fields(readFile("/proc/uptime"))
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || f < 0 {
		return 0
	}
	return uint64(f)
}

// cpuPercent returns utilisation since the previous call, or nil if there is
// no previous reading to compare with.
func (p *linuxPlatform) cpuPercent() *float64 {
	line := ""
	if f, err := os.Open("/proc/stat"); err == nil {
		sc := bufio.NewScanner(f)
		if sc.Scan() {
			line = sc.Text()
		}
		f.Close()
	}
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return nil
	}
	var total, idle uint64
	for i, f := range fields[1:] {
		v, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			return nil
		}
		if i >= 8 { // guest columns are already included in user/nice
			break
		}
		total += v
		if i == 3 || i == 4 { // idle + iowait
			idle += v
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	// A delta over a very short interval is noise (it can read 0% or 100%),
	// so report "not available" until at least a second has elapsed.
	if p.haveLast && now.Sub(p.lastAt) < minCPUInterval {
		return nil
	}
	prevTotal, prevIdle, had := p.lastTotal, p.lastIdle, p.haveLast
	p.lastTotal, p.lastIdle, p.lastAt, p.haveLast = total, idle, now, true
	if !had || total <= prevTotal {
		return nil
	}
	dt, di := float64(total-prevTotal), float64(idle-prevIdle)
	pct := (1 - di/dt) * 100
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return &pct
}

var realFS = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"f2fs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "fuseblk": true,
	"jfs": true, "reiserfs": true, "overlay": true,
}

func disks() []protocol.Disk {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return nil
	}
	defer f.Close()
	seen := map[string]bool{}
	var out []protocol.Disk
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || !realFS[fields[2]] || seen[fields[0]+fields[1]] {
			continue
		}
		mount := strings.ReplaceAll(fields[1], `\040`, " ")
		var st syscall.Statfs_t
		if err := syscall.Statfs(mount, &st); err != nil || st.Blocks == 0 {
			continue
		}
		seen[fields[0]+fields[1]] = true
		bs := uint64(st.Bsize)
		total := st.Blocks * bs
		used := (st.Blocks - st.Bfree) * bs
		if len(out) < 64 {
			out = append(out, protocol.Disk{Mount: mount, Filesystem: fields[2], TotalBytes: total, UsedBytes: used})
		}
	}
	return out
}

func netIO() []protocol.NetIO {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []protocol.NetIO
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil || len(out) >= 64 {
			continue
		}
		out = append(out, protocol.NetIO{Name: strings.TrimSpace(name), RxBytes: rx, TxBytes: tx})
	}
	return out
}

func (p *linuxPlatform) sample(m *protocol.Metrics) {
	m.CPUPercent = p.cpuPercent()
	m.MemoryTotalBytes, m.MemoryUsedBytes = memInfo()
	m.UptimeSeconds = uptimeSeconds()
	if fields := strings.Fields(readFile("/proc/loadavg")); len(fields) >= 3 {
		parse := func(s string) *float64 {
			v, err := strconv.ParseFloat(s, 64)
			if err != nil {
				return nil
			}
			return &v
		}
		m.Load1, m.Load5, m.Load15 = parse(fields[0]), parse(fields[1]), parse(fields[2])
	}
	m.Disks = disks()
	m.Network = netIO()
}
