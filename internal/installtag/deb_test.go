package installtag

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A real .deb (built with dpkg-deb, gzip) stamped with a code still lists,
// installs its own files and carries the code at DebCodePath, root-only.
func TestADebIsStampedWithTheCode(t *testing.T) {
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		t.Skip("dpkg-deb not installed")
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "DEBIAN"), 0o755)
	os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	os.MkdirAll(filepath.Join(root, "usr/share/dssone-agent"), 0o755)
	os.WriteFile(filepath.Join(root, "DEBIAN/control"), []byte("Package: dssone-agent\nVersion: 0.1.7-1\nArchitecture: amd64\nMaintainer: t <t@example.com>\nDescription: test\n"), 0o644)
	os.WriteFile(filepath.Join(root, "usr/bin/dssone-agent"), []byte("#!/bin/sh\n"), 0o755)
	debPath := filepath.Join(t.TempDir(), "dssone-agent_0.1.7-1_amd64.deb")
	if out, err := exec.Command("dpkg-deb", "-Zgzip", "--root-owner-group", "--build", root, debPath).CombinedOutput(); err != nil {
		t.Fatalf("dpkg-deb: %v %s", err, out)
	}
	deb, _ := os.ReadFile(debPath)
	out, err := StampDeb(deb, code)
	if err != nil {
		t.Fatal(err)
	}
	stamped := filepath.Join(t.TempDir(), "stamped.deb")
	os.WriteFile(stamped, out, 0o644)
	list, err := exec.Command("dpkg-deb", "-c", stamped).CombinedOutput()
	if err != nil {
		t.Fatalf("stamped .deb is not readable: %v %s", err, list)
	}
	if !strings.Contains(string(list), "-rw------- root/root") || !strings.Contains(string(list), "./usr/share/dssone-agent/enrolment-code") ||
		!strings.Contains(string(list), "./usr/bin/dssone-agent") {
		t.Fatalf("contents:\n%s", list)
	}
	fields, err := exec.Command("dpkg-deb", "-f", stamped, "Package").CombinedOutput()
	if err != nil || strings.TrimSpace(string(fields)) != "dssone-agent" {
		t.Fatalf("control: %v %s", err, fields)
	}
	x := t.TempDir()
	if o, err := exec.Command("dpkg-deb", "-x", stamped, x).CombinedOutput(); err != nil {
		t.Fatalf("extract: %v %s", err, o)
	}
	got, _ := os.ReadFile(filepath.Join(x, "usr/share/dssone-agent/enrolment-code"))
	if strings.TrimSpace(string(got)) != code {
		t.Fatalf("code %q", got)
	}
	// Re-stamping replaces the code rather than adding a second.
	again, err := StampDeb(out, "dsone1.c2Vjb25kLWNvZGUtZm9yLWEtdGVzdA")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(stamped, again, 0o644)
	list, _ = exec.Command("dpkg-deb", "-c", stamped).CombinedOutput()
	if strings.Count(string(list), "enrolment-code") != 1 {
		t.Fatalf("two codes:\n%s", list)
	}
}

func TestOnlyDebsAreStamped(t *testing.T) {
	if _, err := StampDeb([]byte("not an archive"), code); err != ErrNotDeb {
		t.Fatal(err)
	}
	if _, err := StampDeb([]byte("!<arch>\n"), "nope"); err != ErrBadTag {
		t.Fatal(err)
	}
}
