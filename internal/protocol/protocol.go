// Package protocol defines the Blade Control agent <-> portal wire protocol,
// version 1. See docs/PROTOCOL.md for the full description.
//
// Transport: a single long-lived HTTP/2 stream (POST /agent/v1/connect) over
// mutually authenticated TLS 1.3. Both directions carry newline-delimited
// JSON envelopes.
package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

const (
	// Version is the protocol version implemented by this build.
	Version = 1

	// MaxMessageBytes is the maximum size of one encoded message (including
	// the trailing newline). Larger messages terminate the connection.
	MaxMessageBytes = 256 << 10

	// DefaultHeartbeatSeconds is the heartbeat interval requested by the portal.
	DefaultHeartbeatSeconds = 15
)

// Message types.
const (
	TypeHello     = "hello"     // client -> server
	TypeHelloAck  = "hello_ack" // server -> client
	TypeHeartbeat = "heartbeat" // client -> server
	TypeError     = "error"     // either direction
	TypeBye       = "bye"       // server -> client, connection is about to close
	ReasonRevoked = "revoked"   // Bye.Reason
	ReasonReplace = "replaced"  // Bye.Reason: a newer connection for this device took over
	ReasonVersion = "unsupported_version"
	ReasonProto   = "protocol_error"
	ReasonTimeout = "heartbeat_timeout"
	ReasonRate    = "rate_limited"
	ReasonStop    = "server_shutdown"
)

// Capability identifiers advertised by clients. The portal only offers UI
// for capabilities that a device reports.
const (
	CapInventoryBasic = "inventory.basic"
	CapMetricsCPU     = "metrics.cpu"
	CapMetricsMemory  = "metrics.memory"
	CapMetricsDisk    = "metrics.disk"
	CapMetricsUptime  = "metrics.uptime"
	CapMetricsLoad    = "metrics.load"
	CapMetricsNetwork = "metrics.network"
)

// Envelope is the framing of every message.
type Envelope struct {
	V       int             `json:"v"`
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	TS      time.Time       `json:"ts"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Hello is the first message a client sends after the stream opens.
type Hello struct {
	ClientVersion    string    `json:"client_version"`
	ProtocolVersions []int     `json:"protocol_versions"`
	Inventory        Inventory `json:"inventory"`
	Capabilities     []string  `json:"capabilities"`
}

// HelloAck is the portal's reply to a valid Hello.
type HelloAck struct {
	ProtocolVersion          int       `json:"protocol_version"`
	ServerTime               time.Time `json:"server_time"`
	HeartbeatIntervalSeconds int       `json:"heartbeat_interval_seconds"`
	DeviceID                 string    `json:"device_id"`
}

// Inventory describes a device. All values are reported by the client.
type Inventory struct {
	Hostname        string      `json:"hostname"`
	OS              string      `json:"os"`               // "linux", "windows"
	Platform        string      `json:"platform"`         // distribution / edition, e.g. "Ubuntu 24.04.1 LTS"
	PlatformVersion string      `json:"platform_version"` // free-form
	KernelVersion   string      `json:"kernel_version"`
	Arch            string      `json:"arch"`
	CPUModel        string      `json:"cpu_model"`
	CPUCores        int         `json:"cpu_cores"`
	MemoryTotal     uint64      `json:"memory_total_bytes"`
	BootTime        *time.Time  `json:"boot_time,omitempty"`
	Interfaces      []Interface `json:"interfaces"`
}

// Interface is a network interface.
type Interface struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac,omitempty"`
	MTU       int      `json:"mtu,omitempty"`
	Addresses []string `json:"addresses"`
}

// Heartbeat carries a metrics sample.
type Heartbeat struct {
	Seq         uint64    `json:"seq"`
	CollectedAt time.Time `json:"collected_at"`
	Metrics     Metrics   `json:"metrics"`
}

// Metrics is one sample. Pointer/omitted fields mean "not supported or not
// available on this device"; they are never reported as zero.
type Metrics struct {
	CPUPercent       *float64 `json:"cpu_percent,omitempty"`
	MemoryTotalBytes uint64   `json:"memory_total_bytes,omitempty"`
	MemoryUsedBytes  uint64   `json:"memory_used_bytes,omitempty"`
	Load1            *float64 `json:"load_1,omitempty"`
	Load5            *float64 `json:"load_5,omitempty"`
	Load15           *float64 `json:"load_15,omitempty"`
	UptimeSeconds    uint64   `json:"uptime_seconds,omitempty"`
	Disks            []Disk   `json:"disks,omitempty"`
	Network          []NetIO  `json:"network,omitempty"`
}

// Disk is a mounted filesystem.
type Disk struct {
	Mount      string `json:"mount"`
	Filesystem string `json:"filesystem,omitempty"`
	TotalBytes uint64 `json:"total_bytes"`
	UsedBytes  uint64 `json:"used_bytes"`
}

// NetIO holds cumulative interface counters (since boot).
type NetIO struct {
	Name    string `json:"name"`
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// Bye announces that the sender is closing the connection.
type Bye struct {
	Reason  string `json:"reason"`
	Message string `json:"message,omitempty"`
}

// ErrorMsg reports a protocol-level problem.
type ErrorMsg struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Encode marshals a message and appends the newline delimiter.
func Encode(msgType, id string, payload any) ([]byte, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	b, err := json.Marshal(Envelope{V: Version, Type: msgType, ID: id, TS: time.Now().UTC(), Payload: raw})
	if err != nil {
		return nil, err
	}
	if len(b)+1 > MaxMessageBytes {
		return nil, errors.New("message exceeds maximum size")
	}
	return append(b, '\n'), nil
}

// ErrTooLarge is returned by Reader.Read for an over-long line.
var ErrTooLarge = errors.New("protocol message exceeds maximum size")

// Reader reads newline-delimited envelopes with a hard size limit.
type Reader struct{ br *bufio.Reader }

// NewReader wraps r.
func NewReader(r io.Reader) *Reader {
	return &Reader{br: bufio.NewReaderSize(r, MaxMessageBytes+1)}
}

// Read returns the next envelope. io.EOF means the peer closed cleanly.
func (r *Reader) Read() (*Envelope, error) {
	for {
		line, err := r.br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return nil, ErrTooLarge
		}
		if err != nil {
			if err == io.EOF && len(bytes.TrimSpace(line)) > 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue // tolerate blank keep-alive lines
		}
		var env Envelope
		if err := json.Unmarshal(line, &env); err != nil {
			return nil, fmt.Errorf("invalid JSON envelope: %w", err)
		}
		if env.V != Version {
			return nil, fmt.Errorf("unsupported envelope version %d", env.V)
		}
		if env.Type == "" || len(env.Type) > 32 {
			return nil, errors.New("envelope has no valid type")
		}
		return &env, nil
	}
}

// Decode unmarshals an envelope payload into v.
func Decode(env *Envelope, v any) error {
	if len(env.Payload) == 0 {
		return errors.New("message has no payload")
	}
	return json.Unmarshal(env.Payload, v)
}

// ---- validation ----------------------------------------------------------

func checkStr(name string, s string, max int) error {
	if len(s) > max {
		return fmt.Errorf("%s too long (max %d bytes)", name, max)
	}
	return nil
}

func checkFinite(name string, f *float64, lo, hi float64) error {
	if f == nil {
		return nil
	}
	if math.IsNaN(*f) || math.IsInf(*f, 0) || *f < lo || *f > hi {
		return fmt.Errorf("%s out of range", name)
	}
	return nil
}

// Validate checks bounds on all client-supplied values.
func (h *Hello) Validate() error {
	if h.ClientVersion == "" {
		return errors.New("client_version is required")
	}
	if err := checkStr("client_version", h.ClientVersion, 64); err != nil {
		return err
	}
	if len(h.ProtocolVersions) == 0 || len(h.ProtocolVersions) > 16 {
		return errors.New("protocol_versions must list 1-16 versions")
	}
	if len(h.Capabilities) > 64 {
		return errors.New("too many capabilities")
	}
	for _, c := range h.Capabilities {
		if err := checkStr("capability", c, 64); err != nil {
			return err
		}
	}
	return h.Inventory.Validate()
}

// Supports reports whether the client supports protocol version v.
func (h *Hello) Supports(v int) bool {
	for _, x := range h.ProtocolVersions {
		if x == v {
			return true
		}
	}
	return false
}

// Validate checks bounds on inventory values.
func (i *Inventory) Validate() error {
	if i.Hostname == "" {
		return errors.New("inventory.hostname is required")
	}
	for name, s := range map[string]string{
		"hostname": i.Hostname, "os": i.OS, "platform": i.Platform,
		"platform_version": i.PlatformVersion, "kernel_version": i.KernelVersion,
		"arch": i.Arch, "cpu_model": i.CPUModel,
	} {
		if err := checkStr("inventory."+name, s, 253); err != nil {
			return err
		}
	}
	if i.CPUCores < 0 || i.CPUCores > 4096 {
		return errors.New("inventory.cpu_cores out of range")
	}
	if len(i.Interfaces) > 64 {
		return errors.New("too many interfaces")
	}
	for _, n := range i.Interfaces {
		if err := checkStr("interface name", n.Name, 64); err != nil {
			return err
		}
		if len(n.Addresses) > 32 {
			return errors.New("too many addresses on interface")
		}
		for _, a := range n.Addresses {
			if err := checkStr("interface address", a, 64); err != nil {
				return err
			}
		}
	}
	return nil
}

// Validate checks bounds on a heartbeat.
func (h *Heartbeat) Validate() error {
	m := &h.Metrics
	if err := checkFinite("cpu_percent", m.CPUPercent, 0, 100); err != nil {
		return err
	}
	for n, f := range map[string]*float64{"load_1": m.Load1, "load_5": m.Load5, "load_15": m.Load15} {
		if err := checkFinite(n, f, 0, 1e6); err != nil {
			return err
		}
	}
	if m.MemoryUsedBytes > m.MemoryTotalBytes {
		return errors.New("memory_used_bytes exceeds memory_total_bytes")
	}
	if len(m.Disks) > 64 || len(m.Network) > 64 {
		return errors.New("too many disk or network entries")
	}
	for _, d := range m.Disks {
		if err := checkStr("disk mount", d.Mount, 256); err != nil {
			return err
		}
		if err := checkStr("disk filesystem", d.Filesystem, 32); err != nil {
			return err
		}
		if d.UsedBytes > d.TotalBytes {
			return errors.New("disk used_bytes exceeds total_bytes")
		}
	}
	for _, n := range m.Network {
		if err := checkStr("network name", n.Name, 64); err != nil {
			return err
		}
	}
	return nil
}
