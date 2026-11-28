package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"runtime"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/tamper"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/uninstallcode"
)

// Settings on disk that no longer verify -- damaged, or edited by someone
// who wants the agent gone -- leave nothing on disk to check a code
// against. Only the running agent can, and off Windows there is no channel
// to ask it: so any code at all must be refused, never taken as checked.
func TestAnUnverifiableSettingsFileDoesNotWaveAnyCodeThrough(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("on Windows the running agent is asked; covered by the release path there")
	}
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.SaveIdentity(dir, config.Identity{DeviceID: "5b0c3d0e-1111-4222-8333-944455556666",
		CertificatePEM: []byte("cert"), KeyPEM: []byte("key"), BundleSigningKey: pub}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.ServerURL, cfg.DataDir = "https://127.0.0.1:1", dir
	cfg.SignedSettings = &protocol.SignedAgentSettings{
		Payload: []byte(`{"tamper_protection":false}`), Signature: make([]byte, ed25519.SignatureSize),
	}
	if err := config.Save(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := tamper.CheckUninstall(dir, "ABCD-EFGH-JKMN-PQRS"); !errors.Is(err, tamper.ErrUnverifiable) {
		t.Fatalf("fixture: CheckUninstall = %v, want ErrUnverifiable", err)
	}

	quiet := slog.New(slog.DiscardHandler)
	if _, err := authorizeUninstall(dir, "ABCD-EFGH-JKMN-PQRS", false, false, quiet); err == nil {
		t.Fatal("an uninstall with an unchecked code was authorised because the settings did not verify")
	}
	if _, err := authorizeUninstall(dir, "", false, false, quiet); err == nil {
		t.Fatal("an uninstall with no code was authorised")
	}
}

// protectedDevice is an enrolled data directory whose signed settings turn
// tamper protection on, and that device's uninstall code. The control plane
// it names does not answer.
func protectedDevice(t *testing.T) (dir, code string) {
	t.Helper()
	dir = t.TempDir()
	const deviceID = "5b0c3d0e-1111-4222-8333-944455556666"
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.SaveIdentity(dir, config.Identity{DeviceID: deviceID,
		CertificatePEM: []byte("cert"), KeyPEM: []byte("key"), BundleSigningKey: pub}); err != nil {
		t.Fatal(err)
	}
	code = uninstallcode.Derive(make([]byte, uninstallcode.KeySize), deviceID, 3)
	v, err := uninstallcode.NewVerifier(deviceID, 3, code)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := protocol.SignAgentSettings(protocol.AgentSettings{TenantID: "t", DeviceID: deviceID, Seq: 1,
		TamperProtection: true, Uninstall: &v}, func(b []byte) []byte { return ed25519.Sign(priv, b) })
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.ServerURL, cfg.DataDir, cfg.SignedSettings = "https://127.0.0.1:1", dir, &signed
	if err := config.Save(dir, cfg); err != nil {
		t.Fatal(err)
	}
	return dir, code
}

// An uninstall with the code leaves a tombstone, before anything is removed.
// The control plane could not be reached, so it stays unreported until an
// agent running from the same directory delivers it -- once.
func TestAnAuthorisedUninstallLeavesATombstoneUntilItIsReported(t *testing.T) {
	dir, code := protectedDevice(t)
	quiet := slog.New(slog.DiscardHandler)
	if _, err := authorizeUninstall(dir, code, false, true, quiet); err != nil {
		t.Fatalf("an uninstall with the right code was refused: %v", err)
	}
	ts, ok, err := tamper.ReadTombstone(dir)
	if err != nil || !ok {
		t.Fatalf("no tombstone after an authorised uninstall: %v", err)
	}
	if ts.Reported || ts.Generation != 3 || ts.UninstalledAt.IsZero() {
		t.Fatalf("tombstone = %+v", ts)
	}
	if queued, _ := tamper.PendingReports(dir); len(queued) != 0 {
		t.Errorf("the authorised uninstall was queued as well as tombstoned: %+v", queued)
	}

	var sent []protocol.TamperReport
	send := func(r protocol.TamperReport) error { sent = append(sent, r); return nil }
	if ok, err := tamper.DeliverTombstone(dir, func(protocol.TamperReport) error {
		return errors.New("still offline")
	}); ok || err == nil {
		t.Fatalf("a failed send counted as delivered: %v, %v", ok, err)
	}
	if ok, err := tamper.DeliverTombstone(dir, send); !ok || err != nil {
		t.Fatalf("deliver: %v, %v", ok, err)
	}
	if ok, err := tamper.DeliverTombstone(dir, send); ok || err != nil {
		t.Fatalf("delivered twice: %v, %v", ok, err)
	}
	if len(sent) != 1 || sent[0].Kind != protocol.TamperUninstallAuthorized || sent[0].Generation != 3 ||
		!sent[0].OccurredAt.Equal(ts.UninstalledAt) {
		t.Fatalf("reported %+v", sent)
	}
	if ts, _, _ := tamper.ReadTombstone(dir); !ts.Reported {
		t.Error("the delivered tombstone is not marked reported")
	}
}

// No tombstone for an uninstall that did not happen: a wrong code, or an MSI
// upgrade that keeps the service.
func TestARefusedUninstallOrAnUpgradeLeavesNoTombstone(t *testing.T) {
	dir, code := protectedDevice(t)
	quiet := slog.New(slog.DiscardHandler)
	if _, err := authorizeUninstall(dir, "ABCD-EFGH-JKMN-PQRS", false, true, quiet); err == nil {
		t.Fatal("a wrong code was accepted")
	}
	if keep, err := authorizeUninstall(dir, code, true, true, quiet); err != nil || !keep {
		t.Fatalf("upgrade: keep %v, %v", keep, err)
	}
	if _, ok, _ := tamper.ReadTombstone(dir); ok {
		t.Fatal("a tombstone was written for an uninstall that did not happen")
	}
}
