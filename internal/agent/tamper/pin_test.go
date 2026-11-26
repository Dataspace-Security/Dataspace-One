package tamper

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// edit changes config.json's mode and server_url, and drops signed_settings.
func (d *device) edit(mode config.Mode, serverURL string) {
	d.t.Helper()
	cfg := d.onDisk()
	cfg.SignedSettings, cfg.Mode, cfg.ServerURL = nil, mode, serverURL
	if err := config.Save(d.dir, cfg); err != nil {
		d.t.Fatal(err)
	}
}

func (d *device) pinOnDisk() *config.SettingsPin {
	d.t.Helper()
	id, err := config.LoadIdentity(d.dir)
	if err != nil {
		d.t.Fatal(err)
	}
	return id.SettingsPin
}

func (d *device) onDisk() config.Config {
	d.t.Helper()
	cfg, err := config.LoadFromDataDir(d.dir)
	if err != nil {
		d.t.Fatal(err)
	}
	return cfg
}

// With signed_settings deleted the pinned fields used to be anyone's: a
// weaker mode or another server_url written beside the deletion was taken at
// the next start. The last verified values hold until the control plane
// sends the document back.
func TestWithSettingsDeletedTheLastVerifiedModeAndServerHold(t *testing.T) {
	d := newDevice(t)
	g := d.open()
	if err := g.Apply(d.settings(7, true)); err != nil {
		t.Fatal(err)
	}
	want := config.SettingsPin{TamperProtection: true, ServerURL: pinnedURL, Mode: config.ModeEnforce}
	if p := d.pinOnDisk(); p == nil || *p != want || d.floorOnDisk() != 7 {
		t.Fatalf("identity.json floor %d pin %+v, want 7 and %+v", d.floorOnDisk(), p, want)
	}

	d.edit(config.ModeMonitor, "https://elsewhere.example")
	g, cfg := d.start()
	if cfg.Mode != config.ModeEnforce || cfg.ServerURL != pinnedURL {
		t.Fatalf("ran with mode %q server %q, want enforce and the pinned %s", cfg.Mode, cfg.ServerURL, pinnedURL)
	}
	var h protocol.Health
	g.Health(&h)
	if !h.TamperDetected || h.TamperKind != protocol.TamperConfigChanged ||
		!strings.Contains(h.TamperReason, "server_url") || !strings.Contains(h.TamperReason, "mode") {
		t.Fatalf("tamper report %v %q %q, want config_tampered naming server_url and mode",
			h.TamperDetected, h.TamperKind, h.TamperReason)
	}
	if disk := d.onDisk(); disk.Mode != config.ModeEnforce || disk.ServerURL != pinnedURL {
		t.Fatalf("config.json left at mode %q server %q", disk.Mode, disk.ServerURL)
	}
	// The heartbeat reports the pinned values, to the pinned server.
	if st := g.State(); st.Seq != 0 || st.Pinned.ServerURL != pinnedURL || st.Pinned.Mode != string(config.ModeEnforce) {
		t.Fatalf("heartbeat settings state %+v", st)
	}

	// Edited again while running: the periodic check puts it back.
	g.Acknowledge(g.Health(&h))
	d.edit(config.ModeMonitor, pinnedURL)
	g.Check()
	g.Health(&h)
	if !h.TamperDetected || !strings.Contains(h.TamperReason, "mode") || d.onDisk().Mode != config.ModeEnforce {
		t.Fatalf("a weaker mode written while behind was not refused: %q, disk %q", h.TamperReason, d.onDisk().Mode)
	}

	// The control plane's document comes back and wins.
	if err := g.Apply(d.settings(7, true)); err != nil {
		t.Fatal(err)
	}
	if disk := d.onDisk(); disk.SignedSettings == nil || disk.Mode != config.ModeEnforce || disk.ServerURL != pinnedURL {
		t.Fatalf("config.json after the document came back: %+v", disk)
	}
}

// A stricter local mode is not a weakening: it stands while behind.
func TestWithSettingsDeletedAStricterLocalModeStands(t *testing.T) {
	d := newDevice(t)
	g := d.open()
	if err := g.Apply(d.settingsPinning(4, true,
		protocol.PinnedSettings{ServerURL: pinnedURL, Mode: string(config.ModeMonitor)})); err != nil {
		t.Fatal(err)
	}
	d.edit(config.ModeEnforce, pinnedURL)
	g, cfg := d.start()
	if cfg.Mode != config.ModeEnforce {
		t.Fatalf("ran with mode %q, want the stricter local enforce", cfg.Mode)
	}
	var h protocol.Health
	g.Health(&h)
	if strings.Contains(h.TamperReason, "mode") {
		t.Fatalf("a stricter local mode was reported as tampering: %q", h.TamperReason)
	}
	if d.onDisk().Mode != config.ModeEnforce {
		t.Fatalf("config.json mode put back to %q", d.onDisk().Mode)
	}
}

// A signed document that changes the pinned values is applied, and the pin
// follows it: identity.json, config.json, and what the next start holds to.
func TestASignedDocumentMovesThePin(t *testing.T) {
	d := newDevice(t)
	g := d.open()
	if err := g.Apply(d.settings(7, true)); err != nil {
		t.Fatal(err)
	}
	const moved = "https://cp2.example"
	if err := g.Apply(d.settingsPinning(8, true,
		protocol.PinnedSettings{ServerURL: moved, Mode: string(config.ModeMonitor)})); err != nil {
		t.Fatalf("a document moving the pinned values was refused: %v", err)
	}
	want := config.SettingsPin{TamperProtection: true, ServerURL: moved, Mode: config.ModeMonitor}
	if p := d.pinOnDisk(); p == nil || *p != want || d.floorOnDisk() != 8 {
		t.Fatalf("identity.json floor %d pin %+v, want 8 and %+v", d.floorOnDisk(), p, want)
	}
	if disk := d.onDisk(); disk.ServerURL != moved || disk.Mode != config.ModeMonitor {
		t.Fatalf("config.json mode %q server %q, want the document's", disk.Mode, disk.ServerURL)
	}
	if st := g.State(); st.Pinned.ServerURL != moved || st.Pinned.Mode != string(config.ModeMonitor) {
		t.Fatalf("heartbeat reports %+v, want the document's pinned values", st.Pinned)
	}
	// The periodic check does not fight the document it just applied.
	var h protocol.Health
	g.Acknowledge(g.Health(&h))
	g.Check()
	if g.Health(&h); h.TamperDetected {
		t.Fatalf("the applied document's own values were reported as tampering: %q", h.TamperReason)
	}

	_, cfg := d.start()
	if cfg.ServerURL != moved || cfg.Mode != config.ModeMonitor {
		t.Fatalf("restart ran with mode %q server %q, want the document's", cfg.Mode, cfg.ServerURL)
	}
	d.edit(config.ModeMonitor, pinnedURL)
	if _, cfg = d.start(); cfg.ServerURL != moved {
		t.Fatalf("with the document deleted, ran against %q, want the moved pin %q", cfg.ServerURL, moved)
	}
}

// An identity written before the pin existed holds a floor and nothing else:
// with the document deleted it behaves as before -- the floor is kept, the
// fields are not held -- until the first verified document records a pin.
func TestAnIdentityWithoutAPinHoldsNothingUntilAVerifiedDocument(t *testing.T) {
	d := newDevice(t)
	id, err := config.LoadIdentity(d.dir)
	if err != nil {
		t.Fatal(err)
	}
	id.SettingsSeq = 7
	if err := config.SaveIdentity(d.dir, id); err != nil {
		t.Fatal(err)
	}
	d.edit(config.ModeMonitor, "https://elsewhere.example")

	g, cfg := d.start()
	if cfg.Mode != config.ModeMonitor || cfg.ServerURL != "https://elsewhere.example" {
		t.Fatalf("ran with mode %q server %q, want config.json's: there is no pin to hold to", cfg.Mode, cfg.ServerURL)
	}
	if err := g.Apply(d.settings(5, false)); err == nil {
		t.Fatal("the floor was not kept")
	}
	if d.pinOnDisk() != nil {
		t.Fatalf("a pin was recorded with no verified document: %+v", d.pinOnDisk())
	}

	if err := g.Apply(d.settings(7, true)); err != nil {
		t.Fatal(err)
	}
	if p := d.pinOnDisk(); p == nil || p.ServerURL != pinnedURL || p.Mode != config.ModeEnforce {
		t.Fatalf("pin after the first verified document: %+v", p)
	}
	d.edit(config.ModeMonitor, "https://elsewhere.example")
	if _, cfg = d.start(); cfg.Mode != config.ModeEnforce || cfg.ServerURL != pinnedURL {
		t.Fatalf("after a verified document, ran with mode %q server %q, want the pin", cfg.Mode, cfg.ServerURL)
	}
}

// Mode strictness, which HoldPin rests on.
func TestModeStrictness(t *testing.T) {
	for _, c := range []struct {
		m, o config.Mode
		want bool
	}{
		{config.ModeEnforce, config.ModeMonitor, true},
		{config.ModeEnforce, config.ModeEnforce, true},
		{config.ModeMonitor, config.ModeMonitor, true},
		{config.ModeMonitor, config.ModeEnforce, false},
		{"", config.ModeMonitor, false},
		{"bogus", config.ModeEnforce, false},
	} {
		if got := c.m.AtLeast(c.o); got != c.want {
			t.Errorf("%q.AtLeast(%q) = %v, want %v", c.m, c.o, got, c.want)
		}
	}
}
