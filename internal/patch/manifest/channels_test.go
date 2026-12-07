package manifest

import (
	"strings"
	"testing"
	"time"
)

func TestDriverFirmwareAndFeatureManifests(t *testing.T) {
	base := func() *Manifest { return validManifest(t) }
	ok := base()
	ok.Packages[0].Kind = KindDriver
	ok.Packages[0].KB = ""
	ok.Packages[0].File.Name = "payload/netrtwlan.inf"
	ok.Packages[0].Driver = &Driver{InfName: "netrtwlan.inf"}
	if err := ok.ValidateSchema(time.Now()); err == nil || !strings.Contains(err.Error(), "driver version") {
		t.Fatalf("P3: a driver with no version was accepted: %v", err)
	}
	ok.Packages[0].Version = "10.0.1.2"
	if err := ok.ValidateSchema(time.Now()); err != nil {
		t.Fatalf("driver: %v", err)
	}
	if ok.Packages[0].RollbackSupported() {
		t.Fatal("a driver must not claim rollback")
	}

	fw := base()
	fw.Packages[0].Kind = KindFirmware
	fw.Packages[0].KB = ""
	fw.Packages[0].File.Name = "payload/vendor.exe"
	fw.Packages[0].Firmware = &Firmware{Args: []string{"/silent"}, DetectID: "bios"}
	if err := fw.ValidateSchema(time.Now()); err == nil || !strings.Contains(err.Error(), "firmware version") {
		t.Fatalf("P3: firmware with no version was accepted: %v", err)
	}
	fw.Packages[0].Version = "1.4"
	if err := fw.ValidateSchema(time.Now()); err != nil {
		t.Fatalf("firmware: %v", err)
	}
	fw.Packages[0].Firmware.Args = nil
	if err := fw.ValidateSchema(time.Now()); err == nil || !strings.Contains(err.Error(), "UEFI") {
		t.Fatalf("firmware without a vendor command: %v", err)
	}

	up := base()
	up.Packages[0].Kind = KindFeature
	up.Packages[0].KB = ""
	up.Packages[0].File.Name = "payload/setup.exe"
	up.Packages[0].Feature = &FeatureUpgrade{TargetBuild: 26100, TargetUBR: 1, Args: []string{"/auto", "upgrade", "/quiet"}}
	up.Packages[0].Repair = &AppRepair{Args: []string{"/repair"}}
	if err := up.ValidateSchema(time.Now()); err != nil {
		t.Fatalf("feature: %v", err)
	}
}

func TestRepairArgsRejectShellText(t *testing.T) {
	m := validManifest(t)
	m.Packages[0].Repair = &AppRepair{Args: []string{"ok", "has\"quote"}}
	if err := m.ValidateSchema(time.Now()); err == nil {
		t.Fatal("a quoted repair argument was accepted")
	}
}

func TestVendorRecoveryFirmwareNeedsAModelScopedDetectID(t *testing.T) {
	for id, ok := range map[string]bool{"bios:latitude 7440": true, "BIOS:X1": true, "bios": false, "bios:": false, "dell-bios": false} {
		if got := modelScopedBIOS(id); got != ok {
			t.Errorf("modelScopedBIOS(%q) = %v, want %v", id, got, ok)
		}
	}
}
