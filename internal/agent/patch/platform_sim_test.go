package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// Regression: simID used to read p.Exe.Detect.DisplayName/ProductCode raw,
// bypassing exeDetect's package_name fallback. For a package with no
// product_code and no detect.display_name, this made simID return "" —
// colliding with any other such package in FailKBs/FailUninstall lookups
// and in the simulated inventory's own item id/name, so the simulator could
// never recognise its own "installed" app as present on a later check-in.
func TestSimIDFallsBackToPackageName(t *testing.T) {
	p := manifest.Package{PackageID: "GHDesktop", Kind: manifest.KindExe, Version: "3.6.9", PackageName: "GitHub Desktop",
		Exe: &manifest.ExeInstall{InstallerType: "msi", Detect: manifest.ExeDetect{DisplayVersion: "3.6.9"}}} // no display_name, no product_code
	if got := simID(p); got != "GitHub Desktop" {
		t.Fatalf("simID must fall back to package_name: %q", got)
	}
	// A product_code still wins over the name fallback.
	p.Exe.Detect.ProductCode = "{CODE}"
	if got := simID(p); got != "{CODE}" {
		t.Fatalf("simID must prefer product_code: %q", got)
	}
}

func TestSimDriverInstallIsDetectedByInfName(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "netrtwlan.inf")
	if err := os.WriteFile(file, []byte("inf"), 0o644); err != nil {
		t.Fatal(err)
	}
	sim := NewSim(SimConfig{Hostname: "h"}, filepath.Join(dir, "sim.json"))
	p := manifest.Package{
		PackageID: "wifi", Kind: manifest.KindDriver, Title: "Wi-Fi",
		Driver: &manifest.Driver{InfName: "netrtwlan.inf"},
	}
	if r := sim.Install(context.Background(), p, file); r.State != "installed" {
		t.Fatalf("%+v", r)
	}
	items, _, err := sim.Inventory()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, it := range items {
		if it.Kind == "driver" && it.ID == "netrtwlan.inf" {
			found = true
		}
	}
	if !found {
		t.Fatalf("inventory = %+v", items)
	}
}

func TestSimRepairUsesTheManifestCommand(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "app.msi")
	if err := os.WriteFile(file, []byte("msi"), 0o644); err != nil {
		t.Fatal(err)
	}
	sim := NewSim(SimConfig{Hostname: "h"}, filepath.Join(dir, "sim.json"))
	p := manifest.Package{
		PackageID: "app", Kind: "msi", Version: "1.0", Title: "App",
		ProductCode: "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}",
		Repair:      &manifest.AppRepair{Args: []string{"/qn", "REINSTALL=ALL"}},
	}
	r := sim.Repair(context.Background(), p, file)
	if r.State != "installed" || !strings.Contains(r.Detail, "repair command:") || !strings.Contains(r.Detail, "REINSTALL=ALL") {
		t.Fatalf("%+v", r)
	}
}

func TestSimRepairRerunsTheInstall(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "app.msi")
	if err := os.WriteFile(file, []byte("msi"), 0o644); err != nil {
		t.Fatal(err)
	}
	sim := NewSim(SimConfig{Hostname: "h"}, filepath.Join(dir, "sim.json"))
	p := manifest.Package{
		PackageID: "app", Kind: "msi", Version: "1.0", Title: "App",
		ProductCode: "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}",
	}
	r := sim.Repair(context.Background(), p, file)
	if r.State != "installed" || !strings.Contains(r.Detail, "simulated repair") {
		t.Fatalf("%+v", r)
	}
}
