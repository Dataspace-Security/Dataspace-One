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
