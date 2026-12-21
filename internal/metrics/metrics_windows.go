//go:build windows

package metrics

import (
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/FadingBlade/BladeControl/internal/protocol"
)

// NOTE: This implementation uses only the Go standard library (syscall)
// and has been cross-compiled and vetted but NOT yet run on a real Windows
// machine in the project's test environment. See docs/ROADMAP.md.

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	ntdll                 = syscall.NewLazyDLL("ntdll.dll")
	procGetSystemTimes    = kernel32.NewProc("GetSystemTimes")
	procGlobalMemoryEx    = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64    = kernel32.NewProc("GetTickCount64")
	procGetLogicalDrives  = kernel32.NewProc("GetLogicalDrives")
	procGetDriveTypeW     = kernel32.NewProc("GetDriveTypeW")
	procGetDiskFreeSpaceW = kernel32.NewProc("GetDiskFreeSpaceExW")
	procRtlGetVersion     = ntdll.NewProc("RtlGetVersion")
)

const driveFixed = 3

type windowsPlatform struct {
	mu        sync.Mutex
	lastTotal uint64
	lastIdle  uint64
	lastAt    time.Time
	haveLast  bool
}

func newPlatform() platform {
	p := &windowsPlatform{}
	p.cpuPercent()
	return p
}

func hostnameFallback() string {
	h, _ := os.Hostname()
	return h
}

func (p *windowsPlatform) capabilities() []string {
	return []string{
		protocol.CapMetricsCPU, protocol.CapMetricsMemory, protocol.CapMetricsDisk, protocol.CapMetricsUptime,
	}
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func memInfo() (total, used uint64) {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	r, _, _ := procGlobalMemoryEx.Call(uintptr(unsafe.Pointer(&ms)))
	if r == 0 || ms.TotalPhys == 0 || ms.AvailPhys > ms.TotalPhys {
		return 0, 0
	}
	return ms.TotalPhys, ms.TotalPhys - ms.AvailPhys
}

func uptimeSeconds() uint64 {
	r, _, _ := procGetTickCount64.Call()
	return uint64(r) / 1000
}

func ft(f syscall.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }

func (p *windowsPlatform) cpuPercent() *float64 {
	var idle, kernel, user syscall.Filetime
	r, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return nil
	}
	// kernel time already includes idle time.
	total := ft(kernel) + ft(user)
	idleT := ft(idle)
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.haveLast && now.Sub(p.lastAt) < minCPUInterval {
		return nil // too short an interval to be meaningful
	}
	prevTotal, prevIdle, had := p.lastTotal, p.lastIdle, p.haveLast
	p.lastTotal, p.lastIdle, p.lastAt, p.haveLast = total, idleT, now, true
	if !had || total <= prevTotal {
		return nil
	}
	pct := (1 - float64(idleT-prevIdle)/float64(total-prevTotal)) * 100
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return &pct
}

func disks() []protocol.Disk {
	mask, _, _ := procGetLogicalDrives.Call()
	var out []protocol.Disk
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := fmt.Sprintf("%c:\\", 'A'+i)
		rootP, err := syscall.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		if t, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(rootP))); t != driveFixed {
			continue
		}
		var freeAvail, total, totalFree uint64
		r, _, _ := procGetDiskFreeSpaceW.Call(uintptr(unsafe.Pointer(rootP)),
			uintptr(unsafe.Pointer(&freeAvail)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&totalFree)))
		if r == 0 || total == 0 || totalFree > total {
			continue
		}
		out = append(out, protocol.Disk{Mount: root, Filesystem: "", TotalBytes: total, UsedBytes: total - totalFree})
	}
	return out
}

type osVersionInfoEx struct {
	Size         uint32
	Major, Minor uint32
	Build        uint32
	PlatformID   uint32
	CSDVersion   [128]uint16
	SPMajor      uint16
	SPMinor      uint16
	SuiteMask    uint16
	ProductType  byte
	Reserved     byte
}

func cpuModel() string {
	var h syscall.Handle
	key, _ := syscall.UTF16PtrFromString(`HARDWARE\DESCRIPTION\System\CentralProcessor\0`)
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, key, 0, syscall.KEY_READ, &h); err != nil {
		return ""
	}
	defer syscall.RegCloseKey(h)
	name, _ := syscall.UTF16PtrFromString("ProcessorNameString")
	var buf [256]uint16
	n := uint32(len(buf) * 2)
	var typ uint32
	if err := syscall.RegQueryValueEx(h, name, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &n); err != nil {
		return ""
	}
	return syscall.UTF16ToString(buf[:])
}

func (p *windowsPlatform) inventory(inv *protocol.Inventory) {
	inv.Hostname, _ = os.Hostname()
	var v osVersionInfoEx
	v.Size = uint32(unsafe.Sizeof(v))
	if r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&v))); r == 0 {
		name := "Windows"
		if v.Major == 10 && v.Build >= 22000 {
			name = "Windows 11"
		} else if v.Major == 10 {
			name = "Windows 10"
		}
		inv.Platform = name
		inv.PlatformVersion = fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Build)
		inv.KernelVersion = inv.PlatformVersion
	}
	inv.CPUModel = cpuModel()
	if t, _ := memInfo(); t > 0 {
		inv.MemoryTotal = t
	}
	if up := uptimeSeconds(); up > 0 {
		bt := time.Now().Add(-time.Duration(up) * time.Second).UTC().Truncate(time.Second)
		inv.BootTime = &bt
	}
}

func (p *windowsPlatform) sample(m *protocol.Metrics) {
	m.CPUPercent = p.cpuPercent()
	m.MemoryTotalBytes, m.MemoryUsedBytes = memInfo()
	m.UptimeSeconds = uptimeSeconds()
	m.Disks = disks()
}
