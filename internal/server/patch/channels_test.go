package patch

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

func TestChannelDetection(t *testing.T) {
	driver := Package{Kind: manifest.KindDriver, Version: "2.0.1", Driver: &manifest.Driver{InfName: "netrtwlan.inf"}}
	if ok, _, _ := presentOn([]InventoryItem{{Kind: "driver", ID: "netrtwlan.inf", Version: "2.0.1"}}, OSFacts{}, driver, nil); !ok {
		t.Fatal("driver inf was not detected")
	}
	fw := Package{Kind: manifest.KindFirmware, Version: "1.4", Firmware: &manifest.Firmware{DetectID: "bios", Args: []string{"/silent"}}}
	if ok, _, _ := presentOn([]InventoryItem{{Kind: "firmware", ID: "bios", Version: "1.5"}}, OSFacts{}, fw, nil); !ok {
		t.Fatal("firmware id was not detected")
	}
	// P3: the ID alone is not the install; an older or unknown version is not.
	for _, it := range []InventoryItem{
		{Kind: "driver", ID: "netrtwlan.inf", Version: "1.9"},
		{Kind: "driver", ID: "netrtwlan.inf"},
	} {
		if ok, _, _ := presentOn([]InventoryItem{it}, OSFacts{}, driver, nil); ok {
			t.Fatalf("driver %+v counted as the target version", it)
		}
	}
	if ok, _, _ := presentOn([]InventoryItem{{Kind: "firmware", ID: "bios", Version: "1.3"}}, OSFacts{}, fw, nil); ok {
		t.Fatal("older firmware counted as the target version")
	}
	noVer := driver
	noVer.Version = ""
	if ok, _, _ := presentOn([]InventoryItem{{Kind: "driver", ID: "netrtwlan.inf", Version: "2.0.1"}}, OSFacts{}, noVer, nil); ok {
		t.Fatal("a driver package with no version was proven")
	}
	up := Package{Kind: manifest.KindFeature, Feature: &manifest.FeatureUpgrade{TargetBuild: 26100, TargetUBR: 100}}
	if ok, _, _ := presentOn(nil, OSFacts{Build: 26100, UBR: 100}, up, nil); !ok {
		t.Fatal("a device already on the target build was missing")
	}
	if ok, _, _ := presentOn(nil, OSFacts{Build: 26100, UBR: 50}, up, nil); ok {
		t.Fatal("an older revision of the target build counted as upgraded")
	}
	if got := deriveClassification(Package{Kind: "driver"}); got != ClassDriver {
		t.Fatalf("driver class = %s", got)
	}
	if got := deriveClassification(Package{Kind: "feature", Severity: "critical"}); got != ClassFeature {
		t.Fatalf("feature class = %s", got)
	}
}

func TestMirrorObjectURL(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	got, err := MirrorObjectURL("https://mirror.example/content/", sha)
	if err != nil || got != "https://mirror.example/content/"+sha {
		t.Fatalf("mirror = %q %v", got, err)
	}
	if _, err := MirrorObjectURL("http://mirror.example/content", sha); err == nil {
		t.Fatal("plain http was accepted")
	}
	if _, err := MirrorObjectURL("https://user:pw@mirror.example/content", sha); err == nil {
		t.Fatal("a URL with user info was accepted")
	}
}
