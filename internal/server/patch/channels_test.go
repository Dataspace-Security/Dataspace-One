package patch

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

func TestChannelDetection(t *testing.T) {
	driver := Package{Kind: manifest.KindDriver, Driver: &manifest.Driver{InfName: "netrtwlan.inf"}}
	if ok, _, _ := presentOn([]InventoryItem{{Kind: "driver", ID: "netrtwlan.inf"}}, OSFacts{}, driver, nil); !ok {
		t.Fatal("driver inf was not detected")
	}
	fw := Package{Kind: manifest.KindFirmware, Firmware: &manifest.Firmware{DetectID: "bios-1.4", Args: []string{"/silent"}}}
	if ok, _, _ := presentOn([]InventoryItem{{Kind: "firmware", ID: "bios-1.4"}}, OSFacts{}, fw, nil); !ok {
		t.Fatal("firmware id was not detected")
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
