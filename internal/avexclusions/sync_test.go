package avexclusions

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/service"
)

// The list must name everything the installers put down. These tests read
// the packaging definitions themselves -- not a copy of them -- so a new
// binary, a renamed folder or a new service fails here until the list (and
// with it the published document) names it.

func read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func has(items []Item, p string) bool {
	return slices.ContainsFunc(items, func(it Item) bool { return strings.EqualFold(it.Path, p) })
}

func TestWindowsMSIIsCovered(t *testing.T) {
	wxs := read(t, "deploy/msi/dataspace-dlp-agent.wxs")
	l, _ := For(Windows)
	dir := regexp.MustCompile(`<Directory Id="INSTALLFOLDER" Name="([^"]+)"`).FindStringSubmatch(wxs)
	if dir == nil {
		t.Fatal("the MSI's INSTALLFOLDER was not found")
	}
	install := `C:\Program Files\` + dir[1]
	if !has(l.Folders, install) {
		t.Errorf("the MSI installs to %s, which the list does not exclude", install)
	}
	files := regexp.MustCompile(`<File Id="[^"]+" Source="([^"]+)"`).FindAllStringSubmatch(wxs, -1)
	if len(files) < 3 {
		t.Fatalf("found %d files in the MSI", len(files))
	}
	for _, f := range files {
		src := f[1]
		ext := strings.ToLower(path.Ext(src))
		if ext != ".exe" && ext != ".sys" && ext != ".dll" {
			continue // the driver's .inf and .cat are not code
		}
		want := install + `\` + strings.ReplaceAll(src, "/", `\`)
		if !has(l.Binaries, want) {
			t.Errorf("the MSI installs %s, which the list does not name", want)
		}
		if ext == ".exe" && !has(l.Processes, path.Base(src)) {
			t.Errorf("%s runs as a process the list does not name", path.Base(src))
		}
	}
	for _, s := range regexp.MustCompile(`<ServiceControl [^>]*Name="([^"]+)"`).FindAllStringSubmatch(wxs, -1) {
		if s[1] == service.LegacyName {
			// Only stopped and deleted on upgrade: nothing to exclude.
			if has(l.Services, s[1]) {
				t.Errorf("the list still names the legacy service %s, which an upgrade removes", s[1])
			}
			continue
		}
		if !has(l.Services, s[1]) {
			t.Errorf("the MSI controls service %s, which the list does not name", s[1])
		}
	}
	if !has(l.Services, service.Name) {
		t.Errorf("the agent registers as %s, which the list does not name", service.Name)
	}
	if strings.Contains(wxs, "dssonefilter.sys") && !has(l.Drivers, "dssonefilter") {
		t.Error("the MSI can carry the minifilter, which the list does not name")
	}
}

func TestWindowsOneLineInstallerIsCovered(t *testing.T) {
	src := read(t, "internal/server/api/agentdist.go")
	l, _ := For(Windows)
	if !strings.Contains(src, `Join-Path $pf 'Dataspace One'`) || !has(l.Folders, `C:\Program Files\Dataspace One`) {
		t.Error("the Windows one-line installer's folder is not the one the list names")
	}
	if !strings.Contains(src, `Join-Path $env:LOCALAPPDATA 'Programs\Dataspace One'`) || !has(l.Folders, WinUserInstall) {
		t.Error("the per-user install folder is not the one the list names")
	}
	for _, m := range regexp.MustCompile(`Join-Path \$dir '([a-z-]+\.exe)'`).FindAllStringSubmatch(src, -1) {
		if m[1] == "dssone-agentw.exe" {
			continue // the per-user windowed build, inside the per-user folder
		}
		if !has(l.Binaries, `C:\Program Files\Dataspace One\`+m[1]) {
			t.Errorf("the one-line installer puts down %s, which the list does not name", m[1])
		}
	}
}

func TestLinuxPackagesAreCovered(t *testing.T) {
	l, _ := For(Linux)
	nfpm := read(t, "deploy/linux/nfpm.yaml")
	n := 0
	for _, m := range regexp.MustCompile(`(?m)^\s+dst: (/usr/bin/\S+)`).FindAllStringSubmatch(nfpm, -1) {
		n++
		if !has(l.Binaries, m[1]) {
			t.Errorf("the deb/rpm installs %s, which the list does not name", m[1])
		}
		if !has(l.Processes, path.Base(m[1])) {
			t.Errorf("%s runs as a process the list does not name", path.Base(m[1]))
		}
	}
	if n < 2 {
		t.Fatalf("found %d binaries in nfpm.yaml", n)
	}
	unit := read(t, "deploy/linux/"+service.UnitName+".service")
	exec := regexp.MustCompile(`(?m)^ExecStart=(\S+).*-data-dir (\S+)`).FindStringSubmatch(unit)
	if exec == nil {
		t.Fatal("ExecStart not found in the unit")
	}
	if !has(l.Binaries, exec[1]) || !has(l.Folders, exec[2]) {
		t.Errorf("the unit runs %s with %s, which the list does not both name", exec[1], exec[2])
	}
	if !has(l.Services, service.UnitName+".service") {
		t.Errorf("the unit %s.service is not named", service.UnitName)
	}
	sh := read(t, "internal/server/api/agentdist.go")
	if strings.Contains(sh, "bindir=/usr/local/bin") {
		for _, b := range []string{"/usr/local/bin/dssone-agent", "/usr/local/bin/dssone-browser-host"} {
			if !has(l.Binaries, b) {
				t.Errorf("the one-line installer puts down %s, which the list does not name", b)
			}
		}
	}
}

func TestMacPackageIsCovered(t *testing.T) {
	l, _ := For(MacOS)
	sh := read(t, "scripts/build-macos-pkg.sh")
	n := 0
	for _, m := range regexp.MustCompile(`root/usr/local/bin/([a-z-]+)"`).FindAllStringSubmatch(sh, -1) {
		n++
		if !has(l.Binaries, "/usr/local/bin/"+m[1]) {
			t.Errorf("the pkg installs /usr/local/bin/%s, which the list does not name", m[1])
		}
	}
	if n < 2 {
		t.Fatalf("found %d binaries in the pkg script", n)
	}
	if strings.Contains(sh, "DSS ONE Shim.app") && !has(l.Folders, "/Applications/DSS ONE Shim.app") {
		t.Error("the pkg can carry the Endpoint Security shim, which the list does not name")
	}
	for _, m := range regexp.MustCompile(`launchagents/([a-z.]+)\.plist`).FindAllStringSubmatch(sh, -1) {
		if !has(l.Services, m[1]) {
			t.Errorf("the pkg installs LaunchAgent %s, which the list does not name", m[1])
		}
	}
	if !has(l.Services, service.Label) {
		t.Errorf("the agent's LaunchDaemon %s is not named", service.Label)
	}
}

// The agent's own state folders, read from the source that decides them.
func TestDataFoldersAreCovered(t *testing.T) {
	src := read(t, "internal/agent/config/config.go")
	// systemDataDir alone: the legacy folders (LegacySystemDataDir) are
	// moved to these on upgrade and are not the agent's any more.
	start, end := strings.Index(src, "func systemDataDir()"), strings.Index(src, "func LegacySystemDataDir()")
	if start < 0 || end < start {
		t.Fatal("systemDataDir and LegacySystemDataDir not found in config.go")
	}
	src = src[start:end]
	all := map[string][]Item{}
	for _, o := range OSes {
		l, _ := For(o)
		all[o] = l.Folders
	}
	for _, m := range regexp.MustCompile("`(C:\\\\ProgramData\\\\[^`]+)`").FindAllStringSubmatch(src, -1) {
		if !has(all[Windows], m[1]) {
			t.Errorf("the agent keeps state in %s, which the list does not name", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`"(/Library/Application Support/[^"]+)"`).FindAllStringSubmatch(src, -1) {
		if !has(all[MacOS], m[1]) {
			t.Errorf("the agent keeps state in %s, which the list does not name", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`"(/var/lib/[^"]+)"`).FindAllStringSubmatch(src, -1) {
		if !has(all[Linux], m[1]) {
			t.Errorf("the agent keeps state in %s, which the list does not name", m[1])
		}
	}
}
