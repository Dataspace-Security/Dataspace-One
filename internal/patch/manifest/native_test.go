package manifest

import (
	"strings"
	"testing"
	"time"
)

func nativePkg(src, name, version string) Package {
	return Package{
		PackageID: "native-x", Title: "x", Kind: KindNative, Severity: "important",
		Applicability: Applicability{OS: NativeOS(src), Arch: "any"},
		PackageName:   name,
		Native:        &Native{Source: src, Name: name, Version: version},
	}
}

func TestValidateNativeAcceptsEachSource(t *testing.T) {
	wu := nativePkg(NativeWindowsUpdate, "0b6f3e52-6c1f-4e8a-9d1b-3f2a5c7e9b10", "")
	wu.PackageName, wu.KB = "", "KB5043080"
	snap := nativePkg(NativeSnap, "firefox", "2917")
	snap.PackageName, snap.Native.Channel = "", "latest/stable"
	flat := nativePkg(NativeFlatpak, "org.mozilla.firefox", strings.Repeat("ab", 32))
	flat.PackageName, flat.Native.Remote = "", "flathub"
	fw := nativePkg(NativeFwupd, strings.Repeat("a1", 20), "1.4.2")
	fw.PackageName, fw.Native.VendorRecovery = "", true
	for _, p := range []Package{
		nativePkg(NativeApt, "openssl", "3.0.2-0ubuntu1.15"),
		nativePkg(NativeDnf, "openssl", "1:3.0.7-27.el9"),
		nativePkg(NativeZypper, "openssl-3", "3.1.4-150600.5.3.1"),
		wu, snap, flat, fw,
	} {
		if err := ValidateNative(p); err != nil {
			t.Errorf("%s: %v", p.Native.Source, err)
		}
	}
}

func TestValidateNativeRefusesWhatCouldReachAnOption(t *testing.T) {
	for name, p := range map[string]Package{
		"option as version": nativePkg(NativeApt, "openssl", "-oDpkg::x=y"),
		"option as package": nativePkg(NativeApt, "-y", "1.0"),
		"space in version":  nativePkg(NativeDnf, "openssl", "1.0 2.0"),
		"no version":        nativePkg(NativeYum, "openssl", ""),
		"snap channel name": nativePkg(NativeSnap, "firefox", "stable"),
		"short commit":      nativePkg(NativeFlatpak, "org.mozilla.firefox", "abc123"),
		"fwupd guid":        nativePkg(NativeFwupd, "not-a-device", "1.0.0"),
		"unknown source":    nativePkg("brew", "wget", "1.0"),
		"wu without kb":     nativePkg(NativeWindowsUpdate, "0b6f3e52-6c1f-4e8a-9d1b-3f2a5c7e9b10", ""),
		"wrong os":          func() Package { p := nativePkg(NativeApt, "openssl", "1.0"); p.Applicability.OS = "windows"; return p }(),
		"carries a payload": func() Package {
			p := nativePkg(NativeApt, "openssl", "1.0")
			p.File = FileRef{Name: "a.deb", Size: 1}
			return p
		}(),
		"recovery on apt": func() Package { p := nativePkg(NativeApt, "openssl", "1.0"); p.Native.VendorRecovery = true; return p }(),
		"name differs":    func() Package { p := nativePkg(NativeApt, "openssl", "1.0"); p.PackageName = "libssl3"; return p }(),
		"installer attached": func() Package {
			p := nativePkg(NativeApt, "openssl", "1.0")
			p.Driver = &Driver{InfName: "a.inf"}
			return p
		}(),
	} {
		if err := ValidateNative(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := ValidateNative(Package{Kind: KindNative}); err == nil {
		t.Error("no native block: accepted")
	}
}

// A bundle cannot carry a native package: only the server creates them.
func TestBundleRefusesNativeKind(t *testing.T) {
	now := time.Now()
	m := Manifest{SchemaVersion: SchemaVersion, BundleID: "b1", Source: "s", Sequence: 1, KeyID: "ed25519:x",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), Packages: []Package{nativePkg(NativeApt, "openssl", "1.0")}}
	if err := m.ValidateSchema(now); err == nil || !strings.Contains(err.Error(), "kind must be") {
		t.Fatalf("native kind in a bundle: %v", err)
	}
}

func TestNativeRecoveryIsNeverAnUninstall(t *testing.T) {
	for _, src := range []string{NativeApt, NativeSnap, NativeFlatpak, NativeWindowsUpdate, NativeFwupd} {
		p := nativePkg(src, "x", "1")
		if r := DefaultRecovery(&p); r.Method == RecoveryUninstall || r.Limitations == "" {
			t.Errorf("%s: recovery %+v", src, r)
		}
		if p.RollbackSupported() {
			t.Errorf("%s: rollback supported", src)
		}
	}
}
