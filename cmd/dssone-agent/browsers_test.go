package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browserinstall"
)

// What `dssone-agent install` and `uninstall` do to a Linux machine's browsers,
// through the same calls runInstall and runUninstall make, with the machine's
// file system rooted in a temporary directory.
func TestInstallAndUninstallSetUpTheBrowsersOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the Linux layout; the Windows registry plan is tested in internal/agent/browserinstall")
	}
	root := t.TempDir()
	dataDir := t.TempDir()
	env := browserinstall.Env{Files: browserinstall.RootFS{Root: root}}
	exe := "/usr/local/bin/dssone-agent"
	if err := env.Files.WriteFile("/usr/local/bin/dssone-browser-host", []byte("host")); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	update := "https://one.example.com/downloads/extension/update.xml"

	installBrowsers(env, exe, dataDir, false, update, log)

	want := []string{
		"/etc/chromium/native-messaging-hosts/com.dataspace.dlp.json",
		"/etc/chromium/policies/managed/dssone.json",
		"/etc/opt/chrome/native-messaging-hosts/com.dataspace.dlp.json",
		"/etc/opt/chrome/policies/managed/dssone.json",
		"/etc/opt/edge/native-messaging-hosts/com.dataspace.dlp.json",
		"/etc/opt/edge/policies/managed/dssone.json",
		"/usr/local/bin/dssone-browser-host",
	}
	if got := files(t, root); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("files after install:\n%s", strings.Join(got, "\n"))
	}
	policy, _ := env.Files.ReadFile("/etc/opt/chrome/policies/managed/dssone.json")
	if !strings.Contains(string(policy), browserinstall.ExtensionID+";"+update) {
		t.Errorf("policy = %s", policy)
	}
	host, _ := env.Files.ReadFile("/etc/opt/edge/native-messaging-hosts/com.dataspace.dlp.json")
	if !strings.Contains(string(host), `"path": "/usr/local/bin/dssone-browser-host"`) ||
		!strings.Contains(string(host), "chrome-extension://"+browserinstall.ExtensionID+"/") {
		t.Errorf("native host manifest = %s", host)
	}
	if !strings.Contains(logs.String(), "force_install_policy=chrome,chromium,edge") {
		t.Errorf("log does not say what was written:\n%s", logs.String())
	}

	// A re-run with no flag (an upgrade, a repeated one-line install) keeps
	// the URL it was given before.
	installBrowsers(env, exe, dataDir, false, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if again, _ := env.Files.ReadFile("/etc/opt/chrome/policies/managed/dssone.json"); !bytes.Equal(again, policy) {
		t.Errorf("a re-run without the flag changed the policy: %s", again)
	}

	uninstallBrowsers(env, exe, false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if got := files(t, root); len(got) != 1 || got[0] != "/usr/local/bin/dssone-browser-host" {
		t.Errorf("files after uninstall: %v", got)
	}
}

func TestResolveUpdateURL(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DSSONE_EXTENSION_UPDATE_URL", "")
	if got := resolveUpdateURL("", dir); got != "" {
		t.Errorf("nothing given or saved: %q", got)
	}
	if err := browserinstall.SaveUpdateURL(dir, "https://saved.example.com/downloads/extension/update.xml"); err != nil {
		t.Fatal(err)
	}
	if got := resolveUpdateURL("", dir); got != "https://saved.example.com/downloads/extension/update.xml" {
		t.Errorf("saved: %q", got)
	}
	t.Setenv("DSSONE_EXTENSION_UPDATE_URL", "https://env.example.com/downloads/extension/update.xml")
	if got := resolveUpdateURL("", dir); got != "https://env.example.com/downloads/extension/update.xml" {
		t.Errorf("environment: %q", got)
	}
	if got := resolveUpdateURL("https://flag.example.com/u.xml", dir); got != "https://flag.example.com/u.xml" {
		t.Errorf("flag: %q", got)
	}
	if got := resolveUpdateURL("NONE", dir); got != "" {
		t.Errorf("none: %q", got)
	}
}

func files(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			out = append(out, "/"+filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}
