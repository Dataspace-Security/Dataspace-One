package acquire

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// MSRC's RestartRequired becomes the reboot requirement, CVEs come along,
// and both survive ForProduct.
func TestCVRFRebootAndCVEs(t *testing.T) {
	list, err := ParseCVRF(fixture(t, "cvrf-2026-Oct.json"))
	if err != nil {
		t.Fatal(err)
	}
	u := list[0]
	if u.Reboot != manifest.RebootAlways {
		t.Errorf("reboot = %q, want always (RestartRequired Yes)", u.Reboot)
	}
	s, ok := u.ForProduct("Windows 10 Version 22H2", "x64")
	if !ok || s.Reboot != manifest.RebootAlways || len(s.CVEs) != 2 {
		t.Errorf("ForProduct: reboot %q cves %v", s.Reboot, s.CVEs)
	}

	doc := `{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"P x64"}]},
	 "Vulnerability":[
	  {"CVE":"CVE-2026-0001","Threats":[{"Type":3,"Description":{"Value":"Low"},"ProductID":["1"]}],
	   "Remediations":[{"Type":2,"Description":{"Value":"5000001"},"ProductID":["1"],"RestartRequired":{"Value":"No"}},
	                   {"Type":2,"Description":{"Value":"5000002"},"ProductID":["1"],"RestartRequired":{"Value":"Maybe"}},
	                   {"Type":2,"Description":{"Value":"5000003"},"ProductID":["1"]}]},
	  {"CVE":"CVE-2026-0002","Threats":[{"Type":3,"Description":{"Value":"Low"},"ProductID":["1"]}],
	   "Remediations":[{"Type":2,"Description":{"Value":"5000002"},"ProductID":["1"],"RestartRequired":{"Value":"No"}}]}]}`
	list, err = ParseCVRF([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"KB5000001": manifest.RebootNone, "KB5000002": manifest.RebootMay, "KB5000003": ""}
	for _, u := range list {
		if u.Reboot != want[u.KB] {
			t.Errorf("%s: reboot %q, want %q (the strictest remediation wins)", u.KB, u.Reboot, want[u.KB])
		}
	}
}

func TestCatalogDetailsReboot(t *testing.T) {
	base := string(fixture(t, "details-ac395651.html"))
	d, err := ParseDetails([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	// The captured page says "Can request restart".
	if d.Reboot != manifest.RebootMay {
		t.Errorf("captured page: reboot %q, want may", d.Reboot)
	}
	const orig = `<span id="ScopedViewHandler_rebootBehavior">Can request restart</span>`
	if !strings.Contains(base, orig) {
		t.Fatal("fixture changed")
	}
	if d, _ := ParseDetails([]byte(strings.Replace(base, orig, "", 1))); d.Reboot != "" {
		t.Errorf("a page without reboot behaviour gave %q", d.Reboot)
	}
	for text, want := range map[string]string{
		"Required":       manifest.RebootAlways,
		"Never restarts": manifest.RebootNone,
	} {
		page := strings.Replace(base, orig, `<span id="ScopedViewHandler_rebootBehavior">`+text+`</span>`, 1)
		d, err := ParseDetails([]byte(page))
		if err != nil {
			t.Fatal(err)
		}
		if d.Reboot != want {
			t.Errorf("%q: reboot %q, want %q", text, d.Reboot, want)
		}
	}
}

func TestLinuxAndWingetReboot(t *testing.T) {
	for name, want := range map[string]string{
		"linux-image-6.8.0-51-generic": manifest.RebootAlways,
		"kernel-core":                  manifest.RebootAlways,
		"linux":                        manifest.RebootAlways,
		"libc6":                        manifest.RebootMay,
		"glibc":                        manifest.RebootMay,
		"openssl":                      "",
		"linux-tools-common":           "",
	} {
		if got := LinuxReboot(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	in := WingetInstaller{ReturnCodes: []WingetReturnCode{{Code: 5, Response: "installInProgress"}}}
	if in.Reboot() != "" {
		t.Error("no reboot code, but a requirement was claimed")
	}
	in.ReturnCodes = append(in.ReturnCodes, WingetReturnCode{Code: 3010, Response: "rebootRequiredToFinish"})
	if in.Reboot() != manifest.RebootMay {
		t.Error("rebootRequiredToFinish not read as may")
	}
}

// What acquisition writes to the spec passes the manifest's own rules.
func TestValidateEntryWithRecord(t *testing.T) {
	e := SpecEntry{
		PackageID: "KB5126657-x64", Title: "CU", Vendor: "Microsoft", Kind: "msu", KB: "KB5126657",
		Severity: "critical", ReleaseDate: "2026-10-14",
		Applicability: manifest.Applicability{OS: "windows", Arch: "x64"},
		Path:          "a.msu", CVEs: []string{"CVE-2026-100201"}, Reboot: manifest.RebootAlways,
	}
	sha := strings.Repeat("a", 64)
	if err := ValidateEntry(e, 10, sha); err != nil {
		t.Fatal(err)
	}
	e.Recovery = &manifest.Recovery{Method: "rewind time"}
	if err := ValidateEntry(e, 10, sha); err == nil {
		t.Error("an invalid recovery method passed")
	}
	e.Recovery, e.Reboot = nil, "often"
	if err := ValidateEntry(e, 10, sha); err == nil {
		t.Error("an invalid reboot value passed")
	}
}
