package deploy_test

// What Ubuntu App Center and GNOME Software show for a double-clicked .deb
// comes from the package's control fields and its AppStream metadata. Both
// are text nothing else reads until a person opens the package, so they are
// pinned here: the publisher, the product name, an icon that exists, a
// release filled in at build time, and a description without paths or
// commands.

import (
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	metainfoSrc = "linux/one.dataspacesecurity.agent.metainfo.xml"
	metainfoDst = "/usr/share/metainfo/one.dataspacesecurity.agent.metainfo.xml"
	iconDst     = "/usr/share/icons/hicolor/scalable/apps/one.dataspacesecurity.agent.svg"
)

type nfpmConfig struct {
	Maintainer  string `yaml:"maintainer"`
	Vendor      string `yaml:"vendor"`
	Homepage    string `yaml:"homepage"`
	License     string `yaml:"license"`
	Description string `yaml:"description"`
	RPM         struct {
		Summary string `yaml:"summary"`
	} `yaml:"rpm"`
	Contents []struct {
		Src string `yaml:"src"`
		Dst string `yaml:"dst"`
	} `yaml:"contents"`
}

func loadNfpm(t *testing.T) nfpmConfig {
	t.Helper()
	raw, err := os.ReadFile("linux/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c nfpmConfig
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatalf("parse nfpm.yaml: %v", err)
	}
	return c
}

func TestPackageMetadataIsWrittenForAPerson(t *testing.T) {
	c := loadNfpm(t)
	if c.Maintainer != "Dataspace Security <info@dataspacesecurity.com>" {
		t.Errorf("maintainer = %q", c.Maintainer)
	}
	if c.Vendor != "Dataspace Security" {
		t.Errorf("vendor = %q", c.Vendor)
	}
	if c.Homepage != "https://one.dataspacesecurity.com" {
		t.Errorf("homepage = %q", c.Homepage)
	}
	if c.License != "Proprietary" {
		t.Errorf("license = %q", c.License)
	}
	const summary = "DSS One Agent — data protection and patching for this device"
	if first, _, _ := strings.Cut(c.Description, "\n"); first != summary {
		t.Errorf("the description's first line (the deb summary) is %q, want %q", first, summary)
	}
	if c.RPM.Summary != summary {
		t.Errorf("rpm summary = %q, want %q", c.RPM.Summary, summary)
	}
	// No paths or commands: a person double-clicking the package reads this.
	if regexp.MustCompile(`/[a-z]|\bsudo\b|\bTOKEN\b|agent\.env`).MatchString(c.Description) {
		t.Errorf("the description has a path or a command in it:\n%s", c.Description)
	}
	if strings.Contains(c.Description, "Dataspace One") || strings.Contains(c.Description, "DLP") {
		t.Errorf("the description still uses an old product name:\n%s", c.Description)
	}
	if !strings.Contains(c.Description, "workspace") {
		t.Error("the description does not say the agent joins the organisation's workspace by itself")
	}
	dst := map[string]string{}
	for _, f := range c.Contents {
		dst[f.Dst] = f.Src
	}
	if dst[metainfoDst] != "dist/pkg-stage/one.dataspacesecurity.agent.metainfo.xml" {
		t.Errorf("the AppStream metadata is not installed at %s from the staged copy (got %q)", metainfoDst, dst[metainfoDst])
	}
	icon := dst[iconDst]
	if icon == "" {
		t.Fatalf("no icon at %s", iconDst)
	}
	// nfpm resolves sources from the repository root.
	if _, err := os.Stat(filepath.Join("..", icon)); err != nil {
		t.Errorf("the icon source %s: %v", icon, err)
	}
	if _, ok := dst["/usr/share/dssone-agent/agent.env.example"]; !ok {
		t.Error("the agent.env example is no longer in the package")
	}
	script, err := os.ReadFile("../scripts/build-linux-packages.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "deploy/"+metainfoSrc) || !strings.Contains(string(script), "@VERSION@") || !strings.Contains(string(script), "@DATE@") {
		t.Error("scripts/build-linux-packages.sh does not stage the metadata with the version and date filled in")
	}
}

type appstream struct {
	XMLName  xml.Name `xml:"component"`
	Type     string   `xml:"type,attr"`
	ID       string   `xml:"id"`
	Name     string   `xml:"name"`
	Summary  string   `xml:"summary"`
	License  string   `xml:"project_license"`
	Develop  string   `xml:"developer>name"`
	Icon     string   `xml:"icon"`
	Binary   string   `xml:"provides>binary"`
	URLs     []string `xml:"url"`
	Releases []struct {
		Version string `xml:"version,attr"`
		Date    string `xml:"date,attr"`
	} `xml:"releases>release"`
}

func TestAppStreamMetadata(t *testing.T) {
	raw, err := os.ReadFile(metainfoSrc)
	if err != nil {
		t.Fatal(err)
	}
	filled := strings.NewReplacer("@VERSION@", "1.2.3", "@DATE@", "2026-12-10").Replace(string(raw))
	var a appstream
	if err := xml.Unmarshal([]byte(filled), &a); err != nil {
		t.Fatalf("not well-formed XML: %v", err)
	}
	if a.ID != "one.dataspacesecurity.agent" || filepath.Base(metainfoDst) != a.ID+".metainfo.xml" {
		t.Errorf("id %q does not match the installed file name %s", a.ID, filepath.Base(metainfoDst))
	}
	if a.Name != "DSS One Agent" || a.Develop != "Dataspace Security" {
		t.Errorf("name %q, developer %q", a.Name, a.Develop)
	}
	if a.License == "" || a.Summary == "" || len(a.URLs) == 0 {
		t.Errorf("licence %q, summary %q, urls %v: App Center shows these", a.License, a.Summary, a.URLs)
	}
	if a.Icon+".svg" != filepath.Base(iconDst) {
		t.Errorf("icon %q is not the installed %s", a.Icon, filepath.Base(iconDst))
	}
	if a.Binary != packagedBinary[strings.LastIndex(packagedBinary, "/")+1:] {
		t.Errorf("provides binary %q", a.Binary)
	}
	if len(a.Releases) != 1 || a.Releases[0].Version != "1.2.3" || a.Releases[0].Date != "2026-12-10" {
		t.Errorf("releases %+v: the version and date are not the build's placeholders", a.Releases)
	}
	if _, err := exec.LookPath("appstreamcli"); err != nil {
		t.Log("appstreamcli not installed; checked well-formedness only")
		return
	}
	path := filepath.Join(t.TempDir(), filepath.Base(metainfoDst))
	if err := os.WriteFile(path, []byte(filled), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("appstreamcli", "validate", "--no-net", path).CombinedOutput(); err != nil {
		t.Errorf("appstreamcli validate: %v\n%s", err, out)
	}
}
