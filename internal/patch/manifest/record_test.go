package manifest

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func v2Manifest(t *testing.T) *Manifest {
	m := validManifest(t)
	m.SchemaVersion = SchemaVersion
	p := &m.Packages[0]
	p.CVEs = []string{"CVE-2026-21001", "CVE-2026-21002"}
	p.Reboot = RebootAlways
	p.Recovery = &Recovery{Method: RecoveryUninstall, Limitations: "wusa /uninstall; some cumulative updates cannot be removed."}
	return m
}

// A schema 1 manifest (no patch record) still validates and its signature
// still verifies: old bundles keep working.
func TestSchema1StillSignsAndVerifies(t *testing.T) {
	m := validManifest(t)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"cves"`)) || bytes.Contains(raw, []byte(`"reboot"`)) || bytes.Contains(raw, []byte(`"recovery"`)) {
		t.Fatalf("a schema 1 manifest gained new fields when marshalled: %s", raw)
	}
	pub, priv, _ := GenerateKey()
	sig := Sign(priv, raw)
	if err := Verify(pub, raw, sig); err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := parsed.ValidateSchema(time.Now()); err != nil {
		t.Fatalf("schema 1 rejected: %v", err)
	}
	r, declared := parsed.Packages[0].DeclaredRecovery()
	if declared || r.Method != RecoveryUninstall {
		t.Errorf("schema 1 recovery = %+v declared=%v, want derived uninstall", r, declared)
	}

	// A schema 1 manifest written before this change, byte for byte.
	old := []byte(`{"schema_version":1,"bundle_id":"b-1","source":"acq","sequence":1,"key_id":"ed25519:0011223344556677",` +
		`"created_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-02T00:00:00Z","packages":[{"package_id":"KB5000001-x64",` +
		`"title":"t","vendor":"Microsoft","kind":"msu","version":"","kb":"KB5000001","product_code":"","severity":"critical",` +
		`"release_date":"","supersedes":null,"applicability":{"os":"windows","arch":"x64","min_build":0,"max_build":0},` +
		`"file":{"name":"payload/a.msu","size":1,"sha256":"` + strings.Repeat("a", 64) + `"},"source_url":"",` +
		`"vendor_signature":{"status":"not_checked","signer":"","checked_at":""}}]}`)
	oldSig := Sign(priv, old)
	om, err := Parse(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(pub, old, oldSig); err != nil {
		t.Fatal(err)
	}
	if err := om.ValidateSchema(om.CreatedAt); err != nil {
		t.Fatalf("pre-schema-2 manifest rejected: %v", err)
	}
}

// The patch record is covered by the signature: changing the declared
// recovery (or the reboot requirement, or a CVE) breaks verification.
func TestSchema2RecordIsSigned(t *testing.T) {
	m := v2Manifest(t)
	if err := m.ValidateSchema(time.Now()); err != nil {
		t.Fatalf("valid schema 2 rejected: %v", err)
	}
	raw, _ := json.Marshal(m)
	pub, priv, _ := GenerateKey()
	sig := Sign(priv, raw)
	if err := Verify(pub, raw, sig); err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	p := parsed.Packages[0]
	if p.Reboot != RebootAlways || len(p.CVEs) != 2 || p.Recovery == nil || p.Recovery.Method != RecoveryUninstall {
		t.Fatalf("record lost in the round trip: %+v", p)
	}
	for _, tamper := range [][2]string{
		{`"method":"uninstall"`, `"method":"vendor"`},
		{`"reboot":"always"`, `"reboot":"none"`},
		{`CVE-2026-21002`, `CVE-2026-21009`},
	} {
		bad := bytes.Replace(raw, []byte(tamper[0]), []byte(tamper[1]), 1)
		if bytes.Equal(bad, raw) {
			t.Fatalf("tamper %q did not apply", tamper[0])
		}
		if err := Verify(pub, bad, sig); err == nil {
			t.Errorf("signature still verifies after %s -> %s", tamper[0], tamper[1])
		}
	}
}

func TestRecordValidation(t *testing.T) {
	cases := map[string]func(m *Manifest){
		"schema 1 with cves":     func(m *Manifest) { m.SchemaVersion = 1; m.Packages[0].Recovery, m.Packages[0].Reboot = nil, "" },
		"schema 1 with reboot":   func(m *Manifest) { m.SchemaVersion = 1; m.Packages[0].CVEs, m.Packages[0].Recovery = nil, nil },
		"schema 1 with recovery": func(m *Manifest) { m.SchemaVersion = 1; m.Packages[0].CVEs, m.Packages[0].Reboot = nil, "" },
		"schema 3":               func(m *Manifest) { m.SchemaVersion = 3 },
		"no reboot":              func(m *Manifest) { m.Packages[0].Reboot = "" },
		"bad reboot":             func(m *Manifest) { m.Packages[0].Reboot = "sometimes" },
		"no recovery":            func(m *Manifest) { m.Packages[0].Recovery = nil },
		"bad method":             func(m *Manifest) { m.Packages[0].Recovery.Method = "magic" },
		"control chars":          func(m *Manifest) { m.Packages[0].Recovery.Limitations = "a\x1b[31mb" },
		"long limitations":       func(m *Manifest) { m.Packages[0].Recovery.Limitations = strings.Repeat("x", 1001) },
		"lowercase cve":          func(m *Manifest) { m.Packages[0].CVEs = []string{"cve-2026-1234"} },
		"not a cve":              func(m *Manifest) { m.Packages[0].CVEs = []string{"KB5000001"} },
		"duplicate cve":          func(m *Manifest) { m.Packages[0].CVEs = []string{"CVE-2026-1234", "CVE-2026-1234"} },
		// Rule 6: a declared uninstall the agent cannot perform is refused.
		"uninstall of msix": func(m *Manifest) {
			p := &m.Packages[0]
			p.Kind, p.KB = KindMsix, ""
			p.Msix = &Msix{PackageFamilyName: "Contoso.App_8wekyb3d8bbwe", Version: "1.0.0.0"}
		},
	}
	for name, mut := range cases {
		m := v2Manifest(t)
		mut(m)
		if err := m.ValidateSchema(time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The uninstall rule itself, on a per-user EXE that is otherwise valid
	// enough for the message to be checked.
	m := v2Manifest(t)
	p := &m.Packages[0]
	p.Kind, p.KB = KindExe, ""
	p.Exe = &ExeInstall{Scope: ExeScopeUser}
	if err := m.ValidateSchema(time.Now()); err == nil || !strings.Contains(err.Error(), "recovery.method uninstall is declared") {
		t.Errorf("declared uninstall of a per-user exe: %v", err)
	}

	// "none" and "unknown" are honest answers and are accepted.
	for _, method := range []string{RecoveryNone, RecoveryUnknown, RecoveryVendor, RecoveryReimage, RecoveryReinstallPrevious} {
		m := v2Manifest(t)
		m.Packages[0].Recovery = &Recovery{Method: method}
		m.Packages[0].Reboot = RebootUnknown
		m.Packages[0].CVEs = nil
		if err := m.ValidateSchema(time.Now()); err != nil {
			t.Errorf("method %s rejected: %v", method, err)
		}
	}
}

func TestFillRecordDefaults(t *testing.T) {
	p := Package{Kind: "msu", KB: "KB5000001", CVEs: []string{" cve-2026-1111 ", "CVE-2026-1111", "junk"}}
	FillRecord(&p)
	if p.Reboot != RebootUnknown || p.Recovery == nil || p.Recovery.Method != RecoveryUninstall || p.Recovery.Limitations == "" {
		t.Errorf("msu defaults: %+v %+v", p, p.Recovery)
	}
	if len(p.CVEs) != 1 || p.CVEs[0] != "CVE-2026-1111" {
		t.Errorf("cves = %v", p.CVEs)
	}
	feat := Package{Kind: KindFeature}
	FillRecord(&feat)
	if feat.Reboot != RebootAlways || feat.Recovery.Method != RecoveryVendor {
		t.Errorf("feature defaults: %s %+v", feat.Reboot, feat.Recovery)
	}
	userExe := Package{Kind: KindExe, Exe: &ExeInstall{Scope: ExeScopeUser}}
	FillRecord(&userExe)
	if userExe.Recovery.Method != RecoveryNone {
		t.Errorf("per-user exe declared %s; the agent cannot uninstall it", userExe.Recovery.Method)
	}
	// What the source declared is kept.
	declared := Package{Kind: "msu", Reboot: RebootNone, Recovery: &Recovery{Method: RecoveryNone, Limitations: "x"}}
	FillRecord(&declared)
	if declared.Reboot != RebootNone || declared.Recovery.Method != RecoveryNone {
		t.Errorf("declared values overwritten: %+v", declared)
	}
	pkg := Package{Kind: "pkg"}
	FillRecord(&pkg)
	if pkg.Recovery.Method == RecoveryUninstall {
		t.Error("a macOS pkg has no uninstall; the default must not claim one")
	}
	StripRecord(&declared)
	if declared.Reboot != "" || declared.Recovery != nil || declared.CVEs != nil {
		t.Errorf("strip left %+v", declared)
	}
}
