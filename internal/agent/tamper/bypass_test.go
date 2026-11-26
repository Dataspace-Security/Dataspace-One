package tamper

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// The two-step bypass: delete the document, turn protection off locally,
// then weaken mode or move server_url. "Off" can only be said in config.json
// with an older signed document (config.json has no switch of its own; a
// hand-added key is ignored), and that is below the floor. Everything stays
// pinned, uninstall stays refused, and both edits are reported in the same
// detection.
func TestTurningProtectionOffLocallyDoesNotUnpinAnything(t *testing.T) {
	d := newDevice(t)
	off := d.settings(3, false)
	g := d.open()
	if err := g.Apply(off); err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(d.settings(7, true)); err != nil {
		t.Fatal(err)
	}

	// Delete, then protection off, then mode (and server_url).
	d.write(nil)
	d.write(&off)
	raw, err := os.ReadFile(config.ConfigPath(d.dir))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["tamper_protection"], doc["mode"], doc["server_url"] = false, "monitor", "https://elsewhere.example"
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.ConfigPath(d.dir), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	g, cfg := d.start()
	if cfg.Mode != config.ModeEnforce || cfg.ServerURL != pinnedURL {
		t.Fatalf("ran with mode %q server %q, want enforce against %s", cfg.Mode, cfg.ServerURL, pinnedURL)
	}
	if heldSeq(g) != 0 {
		t.Fatalf("the protection-off document was taken (seq %d)", heldSeq(g))
	}
	var h protocol.Health
	g.Health(&h)
	if !h.TamperDetected || h.TamperKind != protocol.TamperConfigChanged ||
		!strings.Contains(h.TamperReason, "older than settings this device already held") ||
		!strings.Contains(h.TamperReason, "mode") || !strings.Contains(h.TamperReason, "server_url") {
		t.Fatalf("report %v %q %q, want config_tampered naming the protection-off document, mode and server_url",
			h.TamperDetected, h.TamperKind, h.TamperReason)
	}
	if err := g.CheckCode(""); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("CheckCode with protection turned off locally = %v, want ErrUnverifiable", err)
	}
	if _, err := CheckUninstall(d.dir, ""); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("offline uninstall = %v, want ErrUnverifiable", err)
	}
	disk := d.onDisk()
	if disk.Mode != config.ModeEnforce || disk.ServerURL != pinnedURL || disk.SignedSettings != nil {
		t.Fatalf("config.json after the start: mode %q server %q signed %v; want the pin written back and "+
			"the older document gone", disk.Mode, disk.ServerURL, disk.SignedSettings != nil)
	}
	if p := d.pinOnDisk(); p == nil || !p.TamperProtection || d.floorOnDisk() != 7 {
		t.Fatalf("identity.json floor %d pin %+v, want 7 with protection on", d.floorOnDisk(), p)
	}

	// The periodic check, if mode is weakened again while running.
	g.Acknowledge(g.Health(&h))
	d.edit(config.ModeMonitor, pinnedURL)
	g.Check()
	if g.Health(&h); !h.TamperDetected || !strings.Contains(h.TamperReason, "mode") ||
		d.onDisk().Mode != config.ModeEnforce {
		t.Fatalf("a weaker mode while running: %q, disk %q", h.TamperReason, d.onDisk().Mode)
	}

	// Only a verified document turns it off.
	if err := g.Apply(d.settingsPinning(8, false,
		protocol.PinnedSettings{ServerURL: pinnedURL, Mode: string(config.ModeEnforce)})); err != nil {
		t.Fatal(err)
	}
	if err := g.CheckCode(""); err != nil {
		t.Fatalf("after a verified protection-off document, CheckCode = %v", err)
	}
	d.edit(config.ModeMonitor, "https://elsewhere.example")
	if _, cfg = d.start(); cfg.Mode != config.ModeMonitor || cfg.ServerURL != "https://elsewhere.example" {
		t.Fatalf("protection off by a verified document, yet ran with mode %q server %q", cfg.Mode, cfg.ServerURL)
	}
}

// Reasons found before a heartbeat reported them are joined, not replaced,
// and stay within what the control plane stores.
func TestDetectionsBeforeAHeartbeatAreJoined(t *testing.T) {
	g := &Guard{}
	g.detect(protocol.TamperConfigChanged, "first")
	g.detect(protocol.TamperConfigChanged, "second")
	g.detect(protocol.TamperConfigChanged, "first")
	var h protocol.Health
	events := g.Health(&h)
	if h.TamperReason != "first; second" || events != 3 {
		t.Fatalf("reason %q events %d", h.TamperReason, events)
	}
	g.Acknowledge(events)
	g.detect(protocol.TamperConfigChanged, "third")
	for i := 0; i < 100; i++ {
		g.detect(protocol.TamperConfigChanged, strings.Repeat("x", 20)+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	g.Health(&h)
	if !strings.HasPrefix(h.TamperReason, "third; ") || len(h.TamperReason) > maxReason {
		t.Fatalf("reason after acknowledgement starts %q (%d bytes)", h.TamperReason[:10], len(h.TamperReason))
	}
}
