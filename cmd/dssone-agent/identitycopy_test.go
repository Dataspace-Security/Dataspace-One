package main

import (
	"io"
	"log/slog"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/agent/config"
)

func TestIdentityCopiedOnlyOnAnotherMachine(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	current, err := collectors.MachineID()
	if err != nil {
		t.Skip("no machine id here")
	}
	dir := t.TempDir()
	for name, stored := range map[string]string{"unrecorded": "", "current": current} {
		id := config.Identity{DeviceID: "d1", MachineID: stored}
		if checkIdentityMachine(dir, nil, &id, log) || id.MachineID != current {
			t.Fatalf("%s: flagged or not adopted: %+v", name, id)
		}
	}
	for _, legacy := range collectors.LegacyMachineIDs() {
		id := config.Identity{DeviceID: "d1", MachineID: legacy}
		if checkIdentityMachine(dir, nil, &id, log) || id.MachineID != current {
			t.Fatal("an id from an earlier agent on this machine was taken for a copy")
		}
	}
	other := config.Identity{DeviceID: "d1", MachineID: "0000aaaa"}
	if !checkIdentityMachine(dir, nil, &other, log) {
		t.Fatal("an identity from another machine was not reported")
	}
}
