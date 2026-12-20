package protocol

import (
	"bytes"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	cpu := 12.5
	b, err := Encode(TypeHeartbeat, "", Heartbeat{Seq: 7, Metrics: Metrics{CPUPercent: &cpu, MemoryTotalBytes: 10, MemoryUsedBytes: 5}})
	if err != nil {
		t.Fatal(err)
	}
	env, err := NewReader(bytes.NewReader(b)).Read()
	if err != nil || env.Type != TypeHeartbeat || env.V != Version {
		t.Fatalf("%v %+v", err, env)
	}
	var hb Heartbeat
	if err := Decode(env, &hb); err != nil || hb.Seq != 7 || *hb.Metrics.CPUPercent != 12.5 {
		t.Fatalf("%v %+v", err, hb)
	}
}

func TestReaderLimitsAndErrors(t *testing.T) {
	big := strings.Repeat("a", MaxMessageBytes+10) + "\n"
	if _, err := NewReader(strings.NewReader(big)).Read(); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversize: %v", err)
	}
	for _, in := range []string{"not json\n", `{"v":2,"type":"x"}` + "\n", `{"v":1,"type":""}` + "\n"} {
		if _, err := NewReader(strings.NewReader(in)).Read(); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
	if _, err := NewReader(strings.NewReader("")).Read(); err != io.EOF {
		t.Errorf("empty: %v", err)
	}
	if _, err := NewReader(strings.NewReader(`{"v":1,"type":"x"}`)).Read(); err != io.ErrUnexpectedEOF {
		t.Errorf("truncated: %v", err)
	}
	// Blank lines are skipped.
	env, err := NewReader(strings.NewReader("\n\n" + `{"v":1,"type":"bye"}` + "\n")).Read()
	if err != nil || env.Type != "bye" {
		t.Errorf("blank lines: %v", err)
	}
}

func TestValidation(t *testing.T) {
	h := Hello{ClientVersion: "1", ProtocolVersions: []int{1}, Inventory: Inventory{Hostname: "h"}}
	if err := h.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := h
	bad.Inventory.Hostname = ""
	if bad.Validate() == nil {
		t.Error("empty hostname accepted")
	}
	bad = h
	bad.ProtocolVersions = nil
	if bad.Validate() == nil {
		t.Error("no versions accepted")
	}
	if !h.Supports(1) || h.Supports(2) {
		t.Error("Supports")
	}
	nan, over := math.NaN(), 101.0
	for _, m := range []Metrics{{CPUPercent: &nan}, {CPUPercent: &over}, {MemoryTotalBytes: 1, MemoryUsedBytes: 2},
		{Disks: []Disk{{Mount: "/", TotalBytes: 1, UsedBytes: 2}}}} {
		hb := Heartbeat{Metrics: m}
		if hb.Validate() == nil {
			t.Errorf("accepted invalid metrics %+v", m)
		}
	}
}
