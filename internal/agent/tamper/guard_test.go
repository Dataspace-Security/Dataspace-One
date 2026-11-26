package tamper

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/uninstallcode"
)

const testDevice = "5b0c3d0e-1111-4222-8333-944455556666"

// device is an enrolled data directory and the tenant key that signs its
// settings.
type device struct {
	t    *testing.T
	dir  string
	priv ed25519.PrivateKey
	code string
}

func newDevice(t *testing.T) *device {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := &device{t: t, dir: t.TempDir(), priv: priv,
		code: uninstallcode.Derive(make([]byte, uninstallcode.KeySize), testDevice, 1)}
	if err := config.SaveIdentity(d.dir, config.Identity{DeviceID: testDevice,
		CertificatePEM: []byte("cert"), KeyPEM: []byte("key"), BundleSigningKey: pub}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.ServerURL, cfg.DataDir = pinnedURL, d.dir
	if err := config.Save(d.dir, cfg); err != nil {
		t.Fatal(err)
	}
	return d
}

const pinnedURL = "https://127.0.0.1:1"

// settings signs document seq; protection on or off, pinning pinnedURL and
// enforce.
func (d *device) settings(seq int64, protection bool) protocol.SignedAgentSettings {
	d.t.Helper()
	return d.settingsPinning(seq, protection, protocol.PinnedSettings{ServerURL: pinnedURL, Mode: string(config.ModeEnforce)})
}

// settingsPinning signs document seq pinning p.
func (d *device) settingsPinning(seq int64, protection bool, p protocol.PinnedSettings) protocol.SignedAgentSettings {
	d.t.Helper()
	v, err := uninstallcode.NewVerifier(testDevice, 1, d.code)
	if err != nil {
		d.t.Fatal(err)
	}
	s, err := protocol.SignAgentSettings(protocol.AgentSettings{TenantID: "t", DeviceID: testDevice, Seq: seq,
		TamperProtection: protection, Uninstall: &v, Pinned: p},
		func(b []byte) []byte { return ed25519.Sign(d.priv, b) })
	if err != nil {
		d.t.Fatal(err)
	}
	return s
}

// write puts s (nil: nothing) into config.json as signed_settings, as
// someone with the file open in an editor would.
func (d *device) write(s *protocol.SignedAgentSettings) {
	d.t.Helper()
	cfg, err := config.LoadFromDataDir(d.dir)
	if err != nil {
		d.t.Fatal(err)
	}
	cfg.SignedSettings = s
	if err := config.Save(d.dir, cfg); err != nil {
		d.t.Fatal(err)
	}
}

// open starts a guard the way the agent does: identity and config from disk.
func (d *device) open() *Guard {
	d.t.Helper()
	g, _ := d.start()
	return g
}

// start is open, also returning the configuration the agent would run with.
func (d *device) start() (*Guard, config.Config) {
	d.t.Helper()
	id, err := config.LoadIdentity(d.dir)
	if err != nil {
		d.t.Fatal(err)
	}
	cfg, err := config.LoadFromDataDir(d.dir)
	if err != nil {
		d.t.Fatal(err)
	}
	return Open(cfg, Options{Identity: id, Log: slog.New(slog.DiscardHandler)})
}

func (d *device) floorOnDisk() int64 {
	d.t.Helper()
	id, err := config.LoadIdentity(d.dir)
	if err != nil {
		d.t.Fatal(err)
	}
	return id.SettingsSeq
}

func heldSeq(g *Guard) int64 {
	if s := g.Settings(); s != nil {
		return s.Seq
	}
	return 0
}

// Deleting signed_settings from config.json used to take the floor with it:
// the restarted agent held nothing, so any older signed document -- one
// that said protection was off -- verified and was taken, from disk or from
// anything answering for the control plane.
func TestDeletedSignedSettingsDoNotLetAnOlderDocumentBack(t *testing.T) {
	d := newDevice(t)
	old := d.settings(3, false)
	g := d.open()
	if err := g.Apply(old); err != nil {
		t.Fatal(err)
	}
	if err := g.Apply(d.settings(7, true)); err != nil {
		t.Fatal(err)
	}
	if got := d.floorOnDisk(); got != 7 {
		t.Fatalf("floor in identity.json = %d, want 7", got)
	}

	// Deleted, and the agent restarted.
	d.write(nil)
	g = d.open()
	var h protocol.Health
	g.Health(&h)
	if !h.TamperDetected {
		t.Fatal("removing signed_settings was not reported")
	}
	if g.State().Seq != 0 {
		t.Fatalf("reported seq %d, want 0 so the control plane sends the current document", g.State().Seq)
	}
	if err := g.Apply(old); err == nil {
		t.Fatal("an older signed document was applied after signed_settings was deleted")
	}
	if heldSeq(g) != 0 || g.Floor() != 7 {
		t.Fatalf("held %d floor %d after refusing the replay, want 0 and 7", heldSeq(g), g.Floor())
	}
	// Behind its floor the guard checks no code: protection-off is not
	// assumed from not knowing.
	if err := g.CheckCode(""); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("CheckCode with settings missing = %v, want ErrUnverifiable", err)
	}
	if err := g.Release(d.code); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("Release with settings missing = %v, want ErrUnverifiable", err)
	}
	if _, err := CheckUninstall(d.dir, ""); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("offline uninstall with settings deleted = %v, want ErrUnverifiable", err)
	}

	// The older document written into config.json instead: ignored at start,
	// and the offline uninstall check does not take it either.
	d.write(&old)
	g = d.open()
	if heldSeq(g) != 0 {
		t.Fatalf("restart took the older document from config.json (seq %d)", heldSeq(g))
	}
	g.Health(&h)
	if !h.TamperDetected {
		t.Fatal("an older document in config.json was not reported")
	}
	if _, err := CheckUninstall(d.dir, ""); !errors.Is(err, ErrUnverifiable) {
		t.Fatalf("offline uninstall against an older document = %v, want ErrUnverifiable", err)
	}
	if d.floorOnDisk() != 7 {
		t.Fatalf("floor in identity.json = %d after the replay, want 7", d.floorOnDisk())
	}
}

func TestANewerSignedSettingsDocumentIsAccepted(t *testing.T) {
	d := newDevice(t)
	seven := d.settings(7, true)
	d.write(&seven)
	g := d.open()
	if heldSeq(g) != 7 || g.Floor() != 7 || d.floorOnDisk() != 7 {
		t.Fatalf("held %d floor %d on disk %d, want 7: the document held seeds a floor of zero",
			heldSeq(g), g.Floor(), d.floorOnDisk())
	}
	if err := g.Apply(seven); err == nil {
		t.Fatal("the document held was applied again")
	}
	if err := g.Apply(d.settings(8, false)); err != nil {
		t.Fatalf("newer document refused: %v", err)
	}
	if heldSeq(g) != 8 || d.floorOnDisk() != 8 {
		t.Fatalf("held %d floor on disk %d, want 8", heldSeq(g), d.floorOnDisk())
	}
	if err := g.CheckCode(""); err != nil {
		t.Fatalf("protection off, CheckCode = %v", err)
	}
	if _, err := CheckUninstall(d.dir, ""); err != nil {
		t.Fatalf("protection off, offline uninstall = %v", err)
	}
}

// After signed_settings is deleted the heartbeat reports holding none, and
// the control plane answers with its current document. That one is at the
// floor and is taken; or above it -- here the identity's floor is zero, as on
// an identity written before the floor existed -- and raises it.
func TestTheFloorIsRestoredFromTheControlPlaneAfterDeletion(t *testing.T) {
	t.Run("current document at the floor", func(t *testing.T) {
		d := newDevice(t)
		seven := d.settings(7, true)
		d.write(&seven)
		d.open()
		d.write(nil)

		g := d.open()
		if err := g.Apply(seven); err != nil {
			t.Fatalf("the control plane's current document was refused: %v", err)
		}
		if heldSeq(g) != 7 || g.Floor() != 7 {
			t.Fatalf("held %d floor %d, want 7", heldSeq(g), g.Floor())
		}
		cfg, _ := config.LoadFromDataDir(d.dir)
		if cfg.SignedSettings == nil {
			t.Fatal("the restored document was not written back to config.json")
		}
		if err := g.CheckCode(""); !errors.Is(err, ErrCodeRequired) {
			t.Fatalf("protection back on, CheckCode with no code = %v, want ErrCodeRequired", err)
		}
		if err := g.CheckCode(d.code); err != nil {
			t.Fatalf("protection back on, CheckCode with the code = %v", err)
		}
	})

	t.Run("floor unknown", func(t *testing.T) {
		d := newDevice(t)
		g := d.open()
		if g.Floor() != 0 {
			t.Fatalf("fresh identity floor = %d", g.Floor())
		}
		if err := g.Apply(d.settings(9, true)); err != nil {
			t.Fatal(err)
		}
		if d.floorOnDisk() != 9 {
			t.Fatalf("floor in identity.json = %d, want 9 from the control plane's document", d.floorOnDisk())
		}
		d.write(nil)
		g = d.open()
		if err := g.Apply(d.settings(5, false)); err == nil {
			t.Fatal("an older document was applied after the floor was learned from the control plane")
		}
	})
}

// A floor that cannot be written applies nothing: acting on a document whose
// floor is not on disk would let deleting config.json undo it.
func TestApplyWritesTheFloorBeforeActing(t *testing.T) {
	d := newDevice(t)
	id, _ := config.LoadIdentity(d.dir)
	cfg, _ := config.LoadFromDataDir(d.dir)
	g, _ := Open(cfg, Options{Identity: id, Log: slog.New(slog.DiscardHandler),
		SaveFloor: func(int64, config.SettingsPin) error { return errors.New("disk full") }})
	if err := g.Apply(d.settings(4, false)); err == nil {
		t.Fatal("applied with the floor unwritten")
	}
	if heldSeq(g) != 0 || g.Floor() != 0 {
		t.Fatalf("held %d floor %d after a failed floor write", heldSeq(g), g.Floor())
	}
	if c, _ := config.LoadFromDataDir(d.dir); c.SignedSettings != nil {
		t.Fatal("config.json was written although the floor was not")
	}
}
