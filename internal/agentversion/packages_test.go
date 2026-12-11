package agentversion

import "testing"

func TestParsePackage(t *testing.T) {
	cases := []struct {
		name string
		want Package
		ok   bool
	}{
		{"dssone-agent_0.2.12-1_amd64.deb", Package{Kind: PackageDeb, GOOS: "linux", GOARCH: "amd64", Version: "0.2.12"}, true},
		{"dssone-agent_0.2.12-1_arm64.deb", Package{Kind: PackageDeb, GOOS: "linux", GOARCH: "arm64", Version: "0.2.12"}, true},
		{"dssone-agent-0.2.12-1.x86_64.rpm", Package{Kind: PackageRPM, GOOS: "linux", GOARCH: "amd64", Version: "0.2.12"}, true},
		{"dssone-agent-0.2.12-1.aarch64.rpm", Package{Kind: PackageRPM, GOOS: "linux", GOARCH: "arm64", Version: "0.2.12"}, true},
		{"DataspaceOneAgent-x64.msi", Package{Kind: PackageMSI, GOOS: "windows", GOARCH: "amd64"}, true},
		{"DataspaceOneAgent-arm64.msi", Package{Kind: PackageMSI, GOOS: "windows", GOARCH: "arm64"}, true},
		{"DataspaceOneAgent-0.2.12.pkg", Package{Kind: PackagePkg, GOOS: "darwin", Version: "0.2.12"}, true},
		{"DSSOneSetup-x64.exe", Package{}, false},
		{"dssone-agent-linux-amd64", Package{}, false},
		{"../dssone-agent_0.2.12-1_amd64.deb", Package{}, false},
		{"dssone-agent_0.2.12-1_i386.deb", Package{}, false},
	}
	for _, c := range cases {
		got, ok := ParsePackage(c.name)
		if ok != c.ok || got != c.want {
			t.Errorf("ParsePackage(%q) = %+v, %v; want %+v, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestReleasePackage(t *testing.T) {
	if !ReleasePackage("dssone-agent_0.2.12-1_amd64.deb", "0.2.12") {
		t.Error("the release's own deb is part of it")
	}
	if ReleasePackage("dssone-agent_0.2.11-1_amd64.deb", "0.2.12") {
		t.Error("an older deb left in the directory is not the release")
	}
	if !ReleasePackage("DataspaceOneAgent-x64.msi", "0.2.12") {
		t.Error("the MSI carries no version and belongs to whichever release holds it")
	}
	if ReleasePackage("dssone-agent-linux-amd64", "0.2.12") {
		t.Error("a plain binary is not a package")
	}
}

func TestChoosePackage(t *testing.T) {
	files := map[string]string{
		"dssone-agent-linux-amd64":          "a",
		"dssone-agent_0.2.12-1_amd64.deb":   "b",
		"dssone-agent_0.2.12-1_arm64.deb":   "c",
		"dssone-agent-0.2.12-1.x86_64.rpm":  "d",
		"dssone-agent-0.2.12-1.aarch64.rpm": "e",
		"DataspaceOneAgent-x64.msi":         "f",
		"DataspaceOneAgent-0.2.12.pkg":      "g",
		"dssone-agent_0.2.11-1_amd64.deb":   "h",
	}
	cases := []struct{ kind, arch, version, want string }{
		{PackageDeb, "amd64", "0.2.12", "dssone-agent_0.2.12-1_amd64.deb"},
		{PackageDeb, "arm64", "0.2.12", "dssone-agent_0.2.12-1_arm64.deb"},
		{PackageDeb, "386", "0.2.12", ""},
		{PackageDeb, "amd64", "0.2.13", ""},
		{PackageRPM, "amd64", "0.2.12", "dssone-agent-0.2.12-1.x86_64.rpm"},
		{PackageRPM, "arm64", "0.2.12", "dssone-agent-0.2.12-1.aarch64.rpm"},
		{PackageMSI, "amd64", "0.2.12", "DataspaceOneAgent-x64.msi"},
		{PackageMSI, "arm64", "0.2.12", ""},
		{PackagePkg, "arm64", "0.2.12", "DataspaceOneAgent-0.2.12.pkg"},
		{PackagePkg, "amd64", "0.2.12", "DataspaceOneAgent-0.2.12.pkg"},
		{PackagePkg, "amd64", "0.2.11", ""},
		{"", "amd64", "0.2.12", ""},
	}
	for _, c := range cases {
		if got := ChoosePackage(files, c.kind, c.arch, c.version); got != c.want {
			t.Errorf("ChoosePackage(%s, %s, %s) = %q, want %q", c.kind, c.arch, c.version, got, c.want)
		}
	}
	two := map[string]string{"dssone-agent_0.2.12-1_amd64.deb": "a", "dssone-agent_0.2.12-2_amd64.deb": "b"}
	if got := ChoosePackage(two, PackageDeb, "amd64", "0.2.12"); got != "dssone-agent_0.2.12-2_amd64.deb" {
		t.Errorf("two revisions: got %q", got)
	}
}
