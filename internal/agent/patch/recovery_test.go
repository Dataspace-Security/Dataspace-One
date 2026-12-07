package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

func TestFirmwareWithoutAnImageIsRefused(t *testing.T) {
	if _, err := Hold(t.TempDir(), "bios", "firmware", "1.4", ""); err == nil {
		t.Fatal("a firmware write was allowed without an image")
	}
}

func TestACopyIsRolledBackOnlyWhenTheReadMatches(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "now.bin")
	if err := os.WriteFile(src, []byte("firmware-image"), 0o600); err != nil {
		t.Fatal(err)
	}
	art, err := Hold(dir, "bios", "firmware", "1.4", src)
	if err != nil || !art.HasCopy {
		t.Fatalf("hold = %+v %v", art, err)
	}
	dest := filepath.Join(dir, "restored.bin")
	if err := PutBack(art, dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != "firmware-image" {
		t.Fatalf("restored = %q %v", got, err)
	}
	if RolledBack(art.Version, "") || RolledBack(art.Version, "1.5") {
		t.Fatal("a mismatch was called rolled back")
	}
	if !RolledBack(art.Version, "1.4") {
		t.Fatal("a matching read was not rolled back")
	}
	versionOnly, err := Hold(dir, "pkg", "package", "2.0", "")
	if err != nil || versionOnly.HasCopy {
		t.Fatal(err, versionOnly.HasCopy)
	}
	if err := PutBack(versionOnly, filepath.Join(dir, "nope")); err == nil {
		t.Fatal("a version with no file was put back")
	}
}

func TestAFirmwareWriteDoesNotStartWithoutAnImage(t *testing.T) {
	m := &Manager{opt: ManagerOptions{DataDir: t.TempDir(), Platform: &tpPlat{}}}
	res, stop := m.beforeWrite(t.Context(), manifest.Package{
		Kind:      manifest.KindFirmware,
		PackageID: "bios",
		Firmware:  &manifest.Firmware{DetectID: "bios", Args: []string{"/silent"}},
	})
	// P2: a platform with no firmware reader refuses as not applicable.
	if !stop || res.State != "not_applicable" || !strings.Contains(res.Detail, ErrNoFirmwareImage.Error()) {
		t.Fatalf("write was not refused as unsupported: %+v %v", res, stop)
	}
}
