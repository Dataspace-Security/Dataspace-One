package bundletool

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

func buildSpec(t *testing.T, o BuildOpts, spec []SpecPackage) *manifest.Manifest {
	t.Helper()
	dir := t.TempDir()
	keyPath, pubPath := writeKeypair(t, dir)
	for _, sp := range spec {
		if err := os.WriteFile(filepath.Join(dir, sp.Path), []byte("payload "+sp.PackageID), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o.Key, o.Out, o.State, o.TTL = keyPath, filepath.Join(dir, "b.pmb"), filepath.Join(dir, "seq.json"), time.Hour
	if _, err := BuildFromSpec(o, spec, dir); err != nil {
		t.Fatalf("build: %v", err)
	}
	res, err := Inspect(o.Out, pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if res.SchemaErr != nil || res.SigErr != nil {
		t.Fatalf("schema %v, signature %v", res.SchemaErr, res.SigErr)
	}
	return res.Manifest
}

// A build signs the patch record into a schema 2 manifest: the source's
// values where the spec has them, the kind's defaults otherwise.
func TestBuildSignsThePatchRecord(t *testing.T) {
	declared := msuPkg("KB5127699-x64", "a.msu")
	declared.CVEs = []string{"CVE-2026-21001"}
	declared.Reboot = manifest.RebootAlways
	plain := msuPkg("KB5127698-x64", "b.msu")
	plain.KB = "KB5127698"

	m := buildSpec(t, BuildOpts{}, []SpecPackage{declared, plain})
	if m.SchemaVersion != manifest.SchemaVersion {
		t.Fatalf("schema %d, want %d", m.SchemaVersion, manifest.SchemaVersion)
	}
	a, b := m.Packages[0], m.Packages[1]
	if a.Reboot != manifest.RebootAlways || len(a.CVEs) != 1 || a.Recovery == nil || a.Recovery.Method != manifest.RecoveryUninstall {
		t.Errorf("declared package: %+v", a)
	}
	if b.Reboot != manifest.RebootUnknown || b.Recovery == nil || b.Recovery.Limitations == "" {
		t.Errorf("defaults not filled: reboot %q recovery %+v", b.Reboot, b.Recovery)
	}
}

// Agents older than schema 2 refuse a schema 2 manifest; an agent upgrade
// they cannot read would strand them. A bundle of agent upgrades only is
// built as schema 1, and -schema 1 forces it for anything.
func TestBuildSchema1ForOldAgents(t *testing.T) {
	agent := SpecPackage{Package: manifest.Package{
		PackageID: "agent-1.4.0", Title: "Agent 1.4.0", Vendor: "Dataspace", Kind: "agent", Version: "1.4.0",
		Severity: "important", Applicability: manifest.Applicability{OS: "windows", Arch: "x64"},
	}, Path: "agent.msi"}
	if m := buildSpec(t, BuildOpts{}, []SpecPackage{agent}); m.SchemaVersion != manifest.SchemaVersionLegacy {
		t.Errorf("agent-only bundle built as schema %d", m.SchemaVersion)
	}

	withRecord := msuPkg("KB5127699-x64", "a.msu")
	withRecord.CVEs = []string{"CVE-2026-21001"}
	withRecord.Reboot = manifest.RebootAlways
	m := buildSpec(t, BuildOpts{Schema: 1}, []SpecPackage{withRecord})
	if m.SchemaVersion != 1 || m.Packages[0].Reboot != "" || m.Packages[0].Recovery != nil || m.Packages[0].CVEs != nil {
		t.Errorf("schema 1 build kept the record: %+v", m.Packages[0])
	}
	if _, err := buildSchema(3, nil); err == nil {
		t.Error("schema 3 accepted")
	}
}
