package patch

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

func TestDriverPresentOnlyWhenNoDeviceRunsAnOlderCopy(t *testing.T) {
	p := Package{Kind: manifest.KindDriver, Version: "30.0.101.1404", Driver: &manifest.Driver{InfName: "netrtwlan.inf"}}
	newer := InventoryItem{Kind: "driver", ID: "netrtwlan.inf", Version: "30.0.101.1404"}
	older := InventoryItem{Kind: "driver", ID: "NetRtWlan.inf", Version: "29.0.1.1"}
	other := InventoryItem{Kind: "driver", ID: "usb.inf", Version: "1.0"}
	if ok, _, _ := presentOn([]InventoryItem{other, newer}, OSFacts{}, p, nil); !ok {
		t.Fatal("current driver not seen")
	}
	if ok, _, _ := presentOn([]InventoryItem{newer, older}, OSFacts{}, p, nil); ok {
		t.Fatal("present while a device still runs the older driver")
	}
	if ok, _, _ := presentOn([]InventoryItem{other}, OSFacts{}, p, nil); ok {
		t.Fatal("present without the driver")
	}
}
