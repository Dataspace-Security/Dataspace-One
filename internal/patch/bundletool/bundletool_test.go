package bundletool

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// writeKeypair mints a keypair with GenerateKeypair (the keygen verb's
// helper) and writes both halves into dir, returning their paths.
func writeKeypair(t *testing.T, dir string) (keyPath, pubPath string) {
	t.Helper()
	pubEnc, privEnc, keyID, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	if !strings.HasPrefix(keyID, "ed25519:") {
		t.Fatalf("key_id %q is not an ed25519 id", keyID)
	}
	keyPath = filepath.Join(dir, "k.key")
	pubPath = filepath.Join(dir, "k.pub")
	if err := os.WriteFile(keyPath, privEnc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pubEnc, 0o644); err != nil {
		t.Fatal(err)
	}
	return keyPath, pubPath
}

func msuPkg(id, payload string) SpecPackage {
	return SpecPackage{Package: manifest.Package{
		PackageID: id, Title: "2026-10 CU", Vendor: "Microsoft", Kind: "msu",
		KB: "KB5127699", Severity: "important",
		Applicability: manifest.Applicability{OS: "windows", Arch: "x64", MinBuild: 26100, MaxBuild: 26100},
	}, Path: payload}
}

// TestKeygenBuildInspectRoundTrip is the sign/verify round-trip that
// cmd/pmctl/bundles_test.go and signer_test.go covered, now over the folded
// internal/patch/bundletool helpers: keygen -> build -> inspect (schema ok,
// signature ok, payload hashes ok).
func TestKeygenBuildInspectRoundTrip(t *testing.T) {
	dir := t.TempDir()
	keyPath, pubPath := writeKeypair(t, dir)

	payload := filepath.Join(dir, "windows11.0-kb5127699-x64.msu")
	if err := os.WriteFile(payload, []byte("cumulative update payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	spec := []SpecPackage{msuPkg("KB5127699-x64", filepath.Base(payload))}
	state := filepath.Join(dir, "seq.json")
	out := filepath.Join(dir, "b.pmb")

	br, err := BuildFromSpec(BuildOpts{Key: keyPath, Out: out, Source: "acq-zone-1", State: state, TTL: time.Hour}, spec, dir)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if br.Packages != 1 {
		t.Fatalf("packages %d, want 1", br.Packages)
	}

	// inspect with the public key: schema + signature + payload must all pass.
	res, err := Inspect(out, pubPath)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if res.SchemaErr != nil {
		t.Fatalf("schema: %v", res.SchemaErr)
	}
	if !res.SigChecked || res.SigErr != nil {
		t.Fatalf("signature: checked=%v err=%v", res.SigChecked, res.SigErr)
	}
	if len(res.Packages) != 1 || res.Packages[0].Status != "ok" {
		t.Fatalf("package status: %+v", res.Packages)
	}
	// vendor_signature is recorded not_checked by the folded build (no
	// acquisition-host re-verification).
	if got := res.Packages[0].VendorSignature.Status; got != "not_checked" {
		t.Fatalf("vendor_signature status %q, want not_checked", got)
	}
}

// TestInspectRejectsWrongKey: a bundle verified against the wrong public key
// reports a signature failure (the inspect verb's negative path).
func TestInspectRejectsWrongKey(t *testing.T) {
	dir := t.TempDir()
	keyPath, _ := writeKeypair(t, dir)
	payload := filepath.Join(dir, "p.msu")
	os.WriteFile(payload, []byte("x"), 0o600)
	out := filepath.Join(dir, "b.pmb")
	if _, err := BuildFromSpec(BuildOpts{Key: keyPath, Out: out, Source: "acq-zone-1",
		State: filepath.Join(dir, "seq.json"), TTL: time.Hour}, []SpecPackage{msuPkg("KB5127699-x64", "p.msu")}, dir); err != nil {
		t.Fatalf("build: %v", err)
	}
	// A different, unrelated public key.
	otherPub, _, _, _ := GenerateKeypair()
	otherPubPath := filepath.Join(dir, "other.pub")
	os.WriteFile(otherPubPath, otherPub, 0o644)

	res, err := Inspect(out, otherPubPath)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if !res.SigChecked || res.SigErr == nil {
		t.Fatalf("expected signature failure against the wrong key, got checked=%v err=%v", res.SigChecked, res.SigErr)
	}
}

// TestSharedPayloadBuild preserves cmd/pmctl/bundles_test.go: two packages
// pointing at the same physical payload ship it once, not a refused build.
func TestSharedPayloadBuild(t *testing.T) {
	dir := t.TempDir()
	keyPath, _ := writeKeypair(t, dir)
	cu := filepath.Join(dir, "dl", "shared-kb5127699-x64.msu")
	os.MkdirAll(filepath.Dir(cu), 0o755)
	os.WriteFile(cu, []byte("shared cumulative update"), 0o600)

	spec := []SpecPackage{
		msuPkg("KB5127699-x64", "dl/"+filepath.Base(cu)),
		msuPkg("KB5127699-x64-server", "dl/"+filepath.Base(cu)),
	}
	out := filepath.Join(dir, "b.pmb")
	br, err := BuildFromSpec(BuildOpts{Key: keyPath, Out: out, Source: "acq-zone-1",
		State: filepath.Join(dir, "seq.json"), TTL: time.Hour}, spec, dir)
	if err != nil {
		t.Fatalf("shared payload build refused: %v", err)
	}
	if br.Packages != 2 {
		t.Fatalf("packages %d, want 2", br.Packages)
	}
	shared := "payload/" + filepath.Base(cu)
	ex, err := manifest.ExtractSafe(br.Path, t.TempDir(), manifest.Limits{MaxFiles: 500})
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if len(ex.Files) != 1 {
		t.Fatalf("bundle ships %d payload file(s), want 1: %v", len(ex.Files), ex.Files)
	}
	if f, ok := ex.Files[shared]; !ok || !strings.EqualFold(f.SHA256, br.PackageSHA256["KB5127699-x64"]) {
		t.Fatalf("shared payload: %+v", ex.Files[shared])
	}
}

// TestReserveSequenceRejectsReplay: a sequence at or below the recorded one
// is refused (the server would treat it as a replay).
func TestReserveSequenceRejectsReplay(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "seq.json")
	if n, err := ReserveSequence(state, "s", 0); err != nil || n != 1 {
		t.Fatalf("first reserve: n=%d err=%v", n, err)
	}
	if n, err := ReserveSequence(state, "s", 0); err != nil || n != 2 {
		t.Fatalf("second reserve: n=%d err=%v", n, err)
	}
	if _, err := ReserveSequence(state, "s", 1); err == nil {
		t.Fatal("explicit -seq below the recorded value was accepted")
	}
}

// TestSplitArgs covers the quoting the exec: signer and command adapter rely
// on (Windows paths with spaces need no backslash escaping).
func TestSplitArgs(t *testing.T) {
	got, err := SplitArgs(`"C:\Program Files\HSM\sign.exe" -k 1`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`C:\Program Files\HSM\sign.exe`, "-k", "1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("arg %d = %q, want %q", i, got[i], want[i])
		}
	}
	if _, err := SplitArgs(`"unterminated`); err == nil {
		t.Fatal("unterminated quote accepted")
	}
}
