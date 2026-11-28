package agent

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

// The tamper guard's settings floor and pin are written through the agent's
// own identity, so the next renewal or patch-key rotation, which writes a.id,
// carries them rather than putting older ones back.
func TestTheSettingsFloorIsWrittenThroughTheAgentsIdentity(t *testing.T) {
	dir := t.TempDir()
	id := config.Identity{DeviceID: "5b0c3d0e-1111-4222-8333-944455556666",
		CertificatePEM: []byte("cert"), KeyPEM: []byte("key"), PatchKeySeq: 2}
	if err := config.SaveIdentity(dir, id); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: config.Config{DataDir: dir}, id: id}

	pin := config.SettingsPin{TamperProtection: true, ServerURL: "https://cp.example", Mode: config.ModeEnforce}
	if err := a.saveSettingsFloor(7, pin); err != nil {
		t.Fatal(err)
	}
	if err := a.saveSettingsFloor(5, config.SettingsPin{Mode: config.ModeMonitor}); err != nil {
		t.Fatal(err)
	}
	disk, err := config.LoadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if disk.SettingsSeq != 7 || a.id.SettingsSeq != 7 {
		t.Fatalf("floor on disk %d, in memory %d; want 7 in both, never lowered", disk.SettingsSeq, a.id.SettingsSeq)
	}
	if disk.SettingsPin == nil || *disk.SettingsPin != pin || a.id.SettingsPin == nil || *a.id.SettingsPin != pin {
		t.Fatalf("pin on disk %+v, in memory %+v; want %+v, written with its floor", disk.SettingsPin, a.id.SettingsPin, pin)
	}
	if disk.PatchKeySeq != 2 {
		t.Fatalf("writing the floor changed the patch key seq to %d", disk.PatchKeySeq)
	}
}
