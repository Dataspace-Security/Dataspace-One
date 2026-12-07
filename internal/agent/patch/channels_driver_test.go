package agent

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/protocol"
)

func writeDriverZip(t *testing.T, path string, files map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func TestStageDriverPackageLaysOutTheWholeDriverFolder(t *testing.T) {
	src := filepath.Join(t.TempDir(), "payload")
	writeDriverZip(t, src, map[string]string{
		"NetRtWlan.INF":  "[Version]",
		"rtwlan.sys":     "sys",
		"netrtwlan.cat":  "cat",
		"x64/helper.dll": "dll",
	})
	dir := t.TempDir()
	inf, err := stageDriverPackage(src, dir, "netrtwlan.inf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(filepath.Base(inf), "netrtwlan.inf") {
		t.Fatalf("inf = %s", inf)
	}
	for _, f := range []string{"rtwlan.sys", "netrtwlan.cat", filepath.Join("x64", "helper.dll")} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s not staged beside the inf: %v", f, err)
		}
	}
}

func TestStageDriverPackageCopiesABareINF(t *testing.T) {
	src := filepath.Join(t.TempDir(), "payload")
	os.WriteFile(src, []byte("[Version]"), 0o600)
	dir := t.TempDir()
	inf, err := stageDriverPackage(src, dir, `drivers\Foo.inf`)
	if err != nil {
		t.Fatal(err)
	}
	if inf != filepath.Join(dir, "foo.inf") {
		t.Fatalf("inf = %s", inf)
	}
}

func TestStageDriverPackageRefusesBadArchives(t *testing.T) {
	cases := map[string]map[string]string{
		"escape":  {"../evil.sys": "x", "a.inf": "x"},
		"missing": {"other.inf": "x"},
		"twice":   {"a.inf": "x", "sub/A.INF": "y"},
	}
	for name, files := range cases {
		src := filepath.Join(t.TempDir(), "payload")
		writeDriverZip(t, src, files)
		if _, err := stageDriverPackage(src, t.TempDir(), "a.inf"); err == nil {
			t.Errorf("%s: archive accepted", name)
		}
	}
	if _, err := stageDriverPackage("x", t.TempDir(), "a.sys"); err == nil {
		t.Error("non-inf name accepted")
	}
}

func TestOriginalInfNameFromStoreFileOrFolder(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Windows\System32\DriverStore\FileRepository\netrtwlan.inf_amd64_1b2c\netrtwlan.inf`: "netrtwlan.inf",
		`C:\Windows\System32\DriverStore\FileRepository\NetRtWlan.inf_amd64_1b2c`:               "netrtwlan.inf",
		"usb.inf": "usb.inf",
	} {
		if got := originalInfName(in); got != want {
			t.Errorf("originalInfName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSeenOnMachineNeedsEveryDriverCopyCurrent(t *testing.T) {
	raw := []byte(`{"kind":"driver","version":"2.0","title":"Wlan","driver":{"inf_name":"netrtwlan.inf"}}`)
	tk := protocol.PatchTicket{Package: raw}
	cur := patchtypes.InventoryItem{Kind: "driver", ID: "netrtwlan.inf", Version: "2.0"}
	old := patchtypes.InventoryItem{Kind: "driver", ID: "netrtwlan.inf", Version: "1.0"}
	if !seenOnMachine(tk, []patchtypes.InventoryItem{cur}) {
		t.Fatal("current driver not seen")
	}
	if seenOnMachine(tk, []patchtypes.InventoryItem{cur, old}) {
		t.Fatal("seen while a device still runs the older driver")
	}
}
