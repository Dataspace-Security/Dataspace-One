package shims_test

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The MDM approval profile must approve the bundle the Xcode project builds,
// and the host app must activate that same bundle.
func TestSystemExtensionProfileNamesTheRealBundle(t *testing.T) {
	proj, err := os.ReadFile(filepath.Join("macos", "project.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*PRODUCT_BUNDLE_IDENTIFIER:\s*(\S+endpoint-security)\s*$`).FindSubmatch(proj)
	if m == nil {
		t.Fatal("project.yml declares no endpoint-security bundle identifier")
	}
	bundle := string(m[1])

	profile, err := os.ReadFile(filepath.Join("..", "macos", "profiles", "dssone-agent-system-extension.mobileconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(profile, []byte("<string>"+bundle+"</string>")) {
		t.Errorf("the system extension profile does not approve %s", bundle)
	}

	plist, err := os.ReadFile(filepath.Join("macos", "Extension", "Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plist, []byte("$(PRODUCT_BUNDLE_IDENTIFIER)")) {
		t.Error("the extension Info.plist does not take its identifier from the project")
	}

	host, err := os.ReadFile(filepath.Join("macos", "HostApp", "ShimActivation.swift"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(host, []byte(`"`+bundle+`"`)) {
		t.Errorf("the host app does not activate %s", bundle)
	}
}

func TestMacOSAndTopLevelDocsSayTheCodeIsUnbuilt(t *testing.T) {
	checkBanner(t,
		"README.md",
		filepath.Join("macos", "README.md"),
		filepath.Join("macos", "BUILD.md"),
		filepath.Join("macos", "SIGNING_CHECKLIST.md"),
	)
}
