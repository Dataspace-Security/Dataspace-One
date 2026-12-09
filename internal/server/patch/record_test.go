package patch

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/jackc/pgx/v5"
)

// recordManifest is a small schema 1 or 2 manifest of msu packages.
func recordManifest(schema int, seq int64, bundleID string, pkgs ...manifest.Package) *manifest.Manifest {
	now := time.Now().UTC().Truncate(time.Second)
	return &manifest.Manifest{SchemaVersion: schema, BundleID: bundleID, Source: "acq", Sequence: seq,
		KeyID: "ed25519:0011223344556677", CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour), Packages: pkgs}
}

func recordMSU(id, kb, sha string) manifest.Package {
	return manifest.Package{PackageID: id, Title: "Cumulative update " + kb, Vendor: "Microsoft", Kind: "msu", KB: kb,
		Severity: "important", Supersedes: []string{}, Applicability: manifest.Applicability{OS: "windows", Arch: "x64"},
		File:            manifest.FileRef{Name: "payload/" + id + ".msu", Size: 10, SHA256: strings.Repeat(sha, 64)},
		VendorSignature: manifest.VendorSignature{Status: "not_checked"}}
}

func ingest(t *testing.T, s *Service, tenant store.Tenant, m *manifest.Manifest) {
	t.Helper()
	if err := m.ValidateSchema(time.Now()); err != nil {
		t.Fatalf("test manifest invalid: %v", err)
	}
	raw, _ := json.Marshal(m)
	b, err := s.IngestBundle(context.Background(), tenant.ID, Intake{
		Bundle:   Bundle{BundleID: m.BundleID, Source: m.Source, Sequence: m.Sequence, KeyID: m.KeyID, Filename: m.BundleID + ".pmb", FileSHA256: strings.Repeat("0", 64), FileSize: 1},
		Manifest: m, ManifestBytes: raw, Signature: "sig", QuarantineDir: t.TempDir(),
	})
	if err != nil || b.State != "validated" {
		t.Fatalf("ingest: %v, state %s %s", err, b.State, b.Error)
	}
}

// Intake stores the signed patch record; reads return it, with schema 1
// packages marked as not declared.
func TestIntakeStoresThePatchRecord(t *testing.T) {
	env := storetest.Start(t)
	s := newService(t, env.DB)
	tenant := env.NewTenant(t, "patch-record")
	ctx := context.Background()

	declared := recordMSU("KB5000001-x64", "KB5000001", "a")
	declared.CVEs = []string{"CVE-2026-21001", "CVE-2026-21002"}
	declared.Reboot = manifest.RebootAlways
	declared.Recovery = &manifest.Recovery{Method: manifest.RecoveryNone, Limitations: "The servicing stack part cannot be removed."}
	ingest(t, s, tenant, recordManifest(2, 1, "b-v2", declared))

	legacy := recordMSU("KB5000002-x64", "KB5000002", "b")
	ingest(t, s, tenant, recordManifest(1, 2, "b-v1", legacy))

	p, err := s.GetPackage(ctx, tenant.ID, "KB5000001-x64")
	if err != nil {
		t.Fatal(err)
	}
	if p.Reboot != manifest.RebootAlways || !p.RecoveryDeclared || p.Recovery.Method != manifest.RecoveryNone ||
		p.Recovery.Limitations == "" || len(p.CVEs) != 2 {
		t.Fatalf("declared record not stored: reboot %q declared %v recovery %+v cves %v", p.Reboot, p.RecoveryDeclared, p.Recovery, p.CVEs)
	}
	// Rule 6: declared "none" means no rollback deployment, even though the
	// agent could run wusa /uninstall on an msu.
	if p.RollbackUnsupported == "" || !strings.Contains(p.RollbackUnsupported, "declares recovery none") {
		t.Errorf("rollback_unsupported = %q", p.RollbackUnsupported)
	}
	if m, _ := catalogueMethods(p); m.Recovery != "none" || m.Reboot != manifest.RebootAlways {
		t.Errorf("methods = %+v", m)
	}

	old, err := s.GetPackage(ctx, tenant.ID, "KB5000002-x64")
	if err != nil {
		t.Fatal(err)
	}
	if old.Reboot != manifest.RebootUnknown || old.RecoveryDeclared || old.Recovery.Method != manifest.RecoveryUninstall || len(old.CVEs) != 0 {
		t.Fatalf("schema 1 package: reboot %q declared %v recovery %+v cves %v", old.Reboot, old.RecoveryDeclared, old.Recovery, old.CVEs)
	}

	// The signed CVEs count wherever CVEs count (KEV, compliance, expedite).
	err = env.DB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		got, err := packageCVEs(ctx, tx, []Package{p, old})
		if err != nil {
			return err
		}
		if strings.Join(got["KB5000001-x64"], ",") != "CVE-2026-21001,CVE-2026-21002" {
			t.Errorf("packageCVEs = %v", got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// An operator's CVE edit does not remove the signed ones.
	cves := []string{"CVE-2026-29999"}
	if _, err := s.SetPackageMeta(ctx, tenant.ID, "user:alice", "KB5000001-x64", PackageMeta{CVEs: cves}); err != nil {
		t.Fatal(err)
	}
	p, _ = s.GetPackage(ctx, tenant.ID, "KB5000001-x64")
	if len(p.CVEs) != 2 {
		t.Errorf("signed CVEs changed by an operator edit: %v", p.CVEs)
	}

	// The approval audit records what the approver was shown.
	if _, err := s.SetPackageState(ctx, tenant.ID, "user:alice", "KB5000001-x64", "approve", "reviewed recovery", func(Package) error { return nil }); err != nil {
		t.Fatal(err)
	}
	var details string
	err = env.DB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select detail::text from audit_log where action = 'package.approved' and target_id = 'KB5000001-x64'`).Scan(&details)
	})
	if err != nil {
		t.Fatalf("approval audit: %v", err)
	}
	if !strings.Contains(details, `"recovery": "none"`) && !strings.Contains(details, `"recovery":"none"`) {
		t.Errorf("approval audit does not record the recovery shown: %s", details)
	}
}

func TestRebootWarning(t *testing.T) {
	if rebootWarning(manifest.RebootAlways, "never", "install") == "" {
		t.Error("always + never: no warning")
	}
	if rebootWarning(manifest.RebootMay, "never", "install") == "" {
		t.Error("may + never: no warning")
	}
	for _, c := range [][3]string{
		{manifest.RebootAlways, "in_window", "install"},
		{manifest.RebootAlways, "at_deadline", "install"},
		{manifest.RebootNone, "never", "install"},
		{manifest.RebootUnknown, "never", "install"},
		{manifest.RebootAlways, "never", "rollback"},
	} {
		if w := rebootWarning(c[0], c[1], c[2]); w != "" {
			t.Errorf("%v: unexpected warning %q", c, w)
		}
	}
}
