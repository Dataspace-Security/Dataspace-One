//go:build linux

package verdict

import (
	"log/slog"
	"testing"
)

// Regression for H1: StartLocalEnforcer once constructed localEnforcer with
// a zero-value sysfsWritableProbe (nil readRO/resolveBlock), so the first
// gated open on a removable non-ro mount dereferenced a nil func and
// panicked, was recovered, and answered ALLOW — the write-detect feature
// could never fire. newLocalEnforcer must wire the production probe.
func TestNewLocalEnforcerWiresSysfsProbe(t *testing.T) {
	e := newLocalEnforcer(nil, 0, slog.Default(), map[string]string{})

	probe, ok := e.writable.(sysfsWritableProbe)
	if !ok {
		t.Fatalf("writable is %T, want sysfsWritableProbe", e.writable)
	}
	if probe.readRO == nil {
		t.Error("writable.readRO is nil: zero-value probe, write-detect is dead")
	}
	if probe.resolveBlock == nil {
		t.Error("writable.resolveBlock is nil: zero-value probe, write-detect is dead")
	}

	// Must not panic on any host layout.
	_ = probe.Writable("8:17", "/dev/sdb1")

	// A device no host has: the probe must degrade to "not writable",
	// not crash.
	if got := probe.Writable("250:250", "/dev/definitely_absent1"); got {
		t.Errorf("unknown device: Writable = %v, want false", got)
	}
}
