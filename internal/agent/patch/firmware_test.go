package agent

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

func TestBIOSItemsAreModelScoped(t *testing.T) {
	items := biosItems(" 1.14.0 ", "Dell Inc.", "Latitude 7440")
	if v, ok := firmwareVersionIn(items, "BIOS:latitude 7440"); !ok || v != "1.14.0" {
		t.Fatalf("model item: %q %v (%+v)", v, ok, items)
	}
	if _, ok := firmwareVersionIn(items, "bios:latitude 5440"); ok {
		t.Fatal("another model matched")
	}
	if biosItems("", "x", "y") != nil {
		t.Fatal("items without a version")
	}
}

type fwPlatform struct {
	Platform
	ver   string
	found bool
}

func (f fwPlatform) FirmwareVersion(string) (string, bool) { return f.ver, f.found }

// P2: with vendor recovery declared, the agent holds the version it read and
// lets the write go ahead on the named model; on another model it refuses
// as not applicable; without the declaration it still needs an image.
func TestVendorRecoveryFirmwareHoldsTheVersionRead(t *testing.T) {
	pkg := manifest.Package{Kind: manifest.KindFirmware, Version: "1.15.0",
		Firmware: &manifest.Firmware{Args: []string{"/s"}, DetectID: "bios:latitude 7440", VendorRecovery: true}}
	dir := t.TempDir()

	m := &Manager{opt: ManagerOptions{DataDir: dir, Platform: fwPlatform{ver: "1.14.0", found: true}}}
	if res, stop := m.beforeWrite(context.Background(), pkg); stop {
		t.Fatalf("stopped: %+v", res)
	}
	art, err := Load(dir, "bios:latitude 7440")
	if err != nil || art.Version != "1.14.0" || art.HasCopy {
		t.Fatalf("held %+v %v", art, err)
	}

	m.opt.Platform = fwPlatform{found: false}
	if res, stop := m.beforeWrite(context.Background(), pkg); !stop || res.State != "not_applicable" {
		t.Fatalf("other model: %+v %v", res, stop)
	}

	pkg.Firmware.VendorRecovery = false
	m.opt.Platform = fwPlatform{ver: "1.14.0", found: true}
	if res, stop := m.beforeWrite(context.Background(), pkg); !stop || res.State != "not_applicable" {
		t.Fatalf("no vendor recovery: %+v %v", res, stop)
	}
}
