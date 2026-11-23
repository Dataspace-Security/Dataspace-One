package browserinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/crx"
)

const updateURL = "https://one.example.com/downloads/extension/update.xml"

// The ID every policy names is the one Chrome gives the extension, because it
// is derived from the public key in the manifest. If the key is changed, this
// fails until the constant is too -- and every deployed policy with it.
func TestExtensionIDMatchesManifestKey(t *testing.T) {
	raw, err := os.ReadFile("../../../web/extension/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m.Key == "" {
		t.Fatal("web/extension/manifest.json has no key, so the extension has no fixed ID")
	}
	id, err := crx.IDFromManifestKey(m.Key)
	if err != nil {
		t.Fatal(err)
	}
	if id != ExtensionID {
		t.Errorf("manifest key gives ID %s; ExtensionID is %s", id, ExtensionID)
	}
}

// The extension connects to HostName; a native host registered under any
// other name is never started.
func TestHostNameIsWhatTheExtensionConnectsTo(t *testing.T) {
	raw, err := os.ReadFile("../../../web/extension/background.js")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`const HOST = "([^"]+)"`).FindSubmatch(raw)
	if m == nil || string(m[1]) != HostName {
		t.Errorf("background.js connects to %q, HostName is %q", m, HostName)
	}
}

func TestNativeHostManifestNamesOnlyOurExtension(t *testing.T) {
	var m map[string]any
	if err := json.Unmarshal(NativeHostManifest("/usr/local/bin/dssone-browser-host"), &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"name": HostName, "description": "DSS ONE browser channel",
		"path": "/usr/local/bin/dssone-browser-host", "type": "stdio",
		"allowed_origins": []any{"chrome-extension://" + ExtensionID + "/"},
	}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("manifest = %v", m)
	}
}

func TestValidateUpdateURL(t *testing.T) {
	for _, ok := range []string{"", updateURL, "http://10.0.0.5:8080/downloads/extension/update.xml"} {
		if err := ValidateUpdateURL(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"one.example.com/update.xml", "ftp://x/u.xml", "https://x/u.xml;evil", "https:///u.xml", "https://x/a b"} {
		if ValidateUpdateURL(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if UpdateURLFor("https://one.example.com/") != updateURL {
		t.Error(UpdateURLFor("https://one.example.com/"))
	}
}

func TestHostPathFor(t *testing.T) {
	if got := HostPathFor("windows", `C:\Program Files\Dataspace One\dssone-agent.exe`); got != `C:\Program Files\Dataspace One\dssone-browser-host.exe` {
		t.Error(got)
	}
	if got := HostPathFor("linux", "/usr/local/bin/dssone-agent"); got != "/usr/local/bin/dssone-browser-host" {
		t.Error(got)
	}
}

// --- Linux and macOS, under a temporary root ------------------------------

// tree lists every file under root with its content.
func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out["/"+filepath.ToSlash(rel)] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func put(t *testing.T, root, name, body string) {
	t.Helper()
	if err := (RootFS{Root: root}).WriteFile(name, []byte(body)); err != nil {
		t.Fatal(err)
	}
}

const linuxHost = "/usr/local/bin/dssone-browser-host"

// What `dssone-agent install` does to a Linux machine, and what uninstall
// undoes, on a file system rooted in a temporary directory.
func TestLinuxSystemInstallAndUninstall(t *testing.T) {
	root := t.TempDir()
	put(t, root, linuxHost, "binary")
	// Things that are not ours and must survive both.
	put(t, root, "/etc/opt/chrome/policies/managed/corp.json", `{"HomepageLocation":"https://intranet"}`)
	put(t, root, "/etc/opt/chrome/native-messaging-hosts/com.other.vendor.json", `{"name":"com.other.vendor"}`)
	before := tree(t, root)

	env := Env{Files: RootFS{Root: root}}
	o := Options{GOOS: "linux", Scope: System, HostPath: linuxHost, UpdateURL: updateURL}
	r, err := Install(env, o)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Policy, []Browser{Chrome, Chromium, Edge}) ||
		!reflect.DeepEqual(r.NativeHost, []Browser{Chrome, Chromium, Edge}) {
		t.Errorf("report = %+v", r)
	}

	got := tree(t, root)
	policy := `{
  "ExtensionInstallForcelist": [
    "kjmlincpmmlchhfolkpeodjfbdbfedah;https://one.example.com/downloads/extension/update.xml"
  ]
}
`
	host := `{
  "name": "com.dataspace.dlp",
  "description": "DSS ONE browser channel",
  "path": "/usr/local/bin/dssone-browser-host",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://kjmlincpmmlchhfolkpeodjfbdbfedah/"
  ]
}
`
	want := map[string]string{
		"/etc/opt/chrome/policies/managed/dssone.json":                  policy,
		"/etc/chromium/policies/managed/dssone.json":                    policy,
		"/etc/opt/edge/policies/managed/dssone.json":                    policy,
		"/etc/opt/chrome/native-messaging-hosts/com.dataspace.dlp.json": host,
		"/etc/chromium/native-messaging-hosts/com.dataspace.dlp.json":   host,
		"/etc/opt/edge/native-messaging-hosts/com.dataspace.dlp.json":   host,
	}
	for k, v := range before {
		want[k] = v
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("after install:\n%s", diff(got, want))
	}
	info, err := os.Stat(filepath.Join(root, "etc/opt/chrome/policies/managed/dssone.json"))
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("policy file mode %v, %v; the browser reads it as the signed-in user", info.Mode(), err)
	}

	// Again: nothing changes, nothing is added.
	if _, err := Install(env, o); err != nil {
		t.Fatal(err)
	}
	if again := tree(t, root); !reflect.DeepEqual(again, got) {
		t.Errorf("a second install changed the tree:\n%s", diff(again, got))
	}

	// The heartbeat sees it.
	p := Probe(env, o)
	if !reflect.DeepEqual(p.Policy, []string{"chrome", "chromium", "edge"}) ||
		!reflect.DeepEqual(p.NativeHost, []string{"chrome", "chromium", "edge"}) || p.Managed != "" || p.UserScope {
		t.Errorf("probe = %+v", p)
	}

	if err := Uninstall(env, o); err != nil {
		t.Fatal(err)
	}
	if after := tree(t, root); !reflect.DeepEqual(after, before) {
		t.Errorf("uninstall did not remove exactly what install wrote:\n%s", diff(after, before))
	}
	if err := Uninstall(env, o); err != nil {
		t.Errorf("a second uninstall: %v", err)
	}
	if p := Probe(env, o); len(p.Policy)+len(p.NativeHost) != 0 {
		t.Errorf("probe after uninstall = %+v", p)
	}
}

func TestLinuxInstallWarnsAboutAnotherForcelistFile(t *testing.T) {
	root := t.TempDir()
	put(t, root, linuxHost, "binary")
	put(t, root, "/etc/opt/chrome/policies/managed/corp.json", `{"ExtensionInstallForcelist":["aaaa;https://x/u.xml"]}`)
	r, err := Install(Env{Files: RootFS{Root: root}}, Options{GOOS: "linux", HostPath: linuxHost, UpdateURL: updateURL})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.Notes, "\n"), "corp.json") {
		t.Errorf("no note about corp.json: %q", r.Notes)
	}
}

// A policy an administrator deployed counts, whoever wrote it.
func TestProbeCountsAnAdministratorsPolicy(t *testing.T) {
	root := t.TempDir()
	put(t, root, "/etc/opt/edge/policies/managed/fleet.json",
		`{"ExtensionInstallForcelist":["other;https://x","`+ExtensionID+`;https://y/u.xml"]}`)
	p := Probe(Env{Files: RootFS{Root: root}}, Options{GOOS: "linux", HostPath: linuxHost})
	if !reflect.DeepEqual(p.Policy, []string{"edge"}) || len(p.NativeHost) != 0 {
		t.Errorf("probe = %+v", p)
	}
}

// A manifest naming a host binary that is not there is not a registration.
func TestProbeNeedsTheHostBinary(t *testing.T) {
	root := t.TempDir()
	put(t, root, "/etc/opt/chrome/native-messaging-hosts/com.dataspace.dlp.json", string(NativeHostManifest(linuxHost)))
	if p := Probe(Env{Files: RootFS{Root: root}}, Options{GOOS: "linux"}); len(p.NativeHost) != 0 {
		t.Errorf("probe = %+v", p)
	}
	put(t, root, linuxHost, "binary")
	if p := Probe(Env{Files: RootFS{Root: root}}, Options{GOOS: "linux"}); !reflect.DeepEqual(p.NativeHost, []string{"chrome"}) {
		t.Errorf("probe = %+v", p)
	}
}

func TestLinuxUserInstallRegistersTheHostOnly(t *testing.T) {
	root := t.TempDir()
	home := "/home/asha"
	host := home + "/.local/bin/dssone-browser-host"
	put(t, root, host, "binary")
	env := Env{Files: RootFS{Root: root}}
	o := Options{GOOS: "linux", Scope: User, HostPath: host, Home: home, UpdateURL: updateURL}
	r, err := Install(env, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Policy) != 0 || !strings.Contains(strings.Join(r.Notes, " "), "cannot write browser policy") {
		t.Errorf("report = %+v", r)
	}
	got := tree(t, root)
	var files []string
	for k := range got {
		files = append(files, k)
	}
	sort.Strings(files)
	want := []string{
		"/home/asha/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.dataspace.dlp.json",
		"/home/asha/.config/chromium/NativeMessagingHosts/com.dataspace.dlp.json",
		"/home/asha/.config/google-chrome/NativeMessagingHosts/com.dataspace.dlp.json",
		"/home/asha/.config/microsoft-edge/NativeMessagingHosts/com.dataspace.dlp.json",
		host,
	}
	if !reflect.DeepEqual(files, want) {
		t.Errorf("files = %v", files)
	}
	if !strings.Contains(got[want[0]], `"path": "`+host+`"`) {
		t.Errorf("manifest does not name the user's host: %s", got[want[0]])
	}
	p := Probe(env, o)
	if !p.UserScope || len(p.NativeHost) != 4 {
		t.Errorf("probe = %+v", p)
	}
	if err := Uninstall(env, o); err != nil {
		t.Fatal(err)
	}
	if after := tree(t, root); len(after) != 1 {
		t.Errorf("left behind: %v", after)
	}
}

func TestDarwinSystemInstallWritesNoPolicy(t *testing.T) {
	root := t.TempDir()
	put(t, root, linuxHost, "binary")
	env := Env{Files: RootFS{Root: root}}
	o := Options{GOOS: "darwin", Scope: System, HostPath: linuxHost, UpdateURL: updateURL}
	r, err := Install(env, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Policy) != 0 || !strings.Contains(strings.Join(r.Notes, " "), "configuration profiles") {
		t.Errorf("report = %+v", r)
	}
	for _, p := range []string{
		"/Library/Google/Chrome/NativeMessagingHosts/com.dataspace.dlp.json",
		"/Library/Microsoft/Edge/NativeMessagingHosts/com.dataspace.dlp.json",
		"/Library/Application Support/Chromium/NativeMessagingHosts/com.dataspace.dlp.json",
	} {
		if !env.Files.Exists(p) {
			t.Errorf("%s not written", p)
		}
	}
	// A profile pushed by MDM shows up as a managed preference.
	put(t, root, "/Library/Managed Preferences/com.google.Chrome.plist",
		"bplist00\x00"+ExtensionID+";"+updateURL+"\x00")
	if p := Probe(env, o); !reflect.DeepEqual(p.Policy, []string{"chrome"}) || len(p.NativeHost) != 3 {
		t.Errorf("probe = %+v", p)
	}
}

func TestMissingHostBinaryIsSaidNotHidden(t *testing.T) {
	root := t.TempDir()
	r, err := Install(Env{Files: RootFS{Root: root}}, Options{GOOS: "linux", HostPath: linuxHost, UpdateURL: updateURL})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.NativeHost) != 0 || len(r.Policy) != 3 || !strings.Contains(strings.Join(r.Notes, " "), "not installed beside the agent") {
		t.Errorf("report = %+v", r)
	}
}

func TestNoUpdateURLWritesNoPolicy(t *testing.T) {
	root := t.TempDir()
	put(t, root, linuxHost, "binary")
	r, err := Install(Env{Files: RootFS{Root: root}}, Options{GOOS: "linux", HostPath: linuxHost})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Policy) != 0 || len(r.NativeHost) != 3 {
		t.Errorf("report = %+v", r)
	}
	if _, err := Install(Env{Files: RootFS{Root: root}}, Options{GOOS: "linux", HostPath: linuxHost, UpdateURL: "x;y"}); err == nil {
		t.Error("an unusable update URL was accepted")
	}
}

func TestSavedUpdateURL(t *testing.T) {
	dir := t.TempDir()
	if SavedUpdateURL(dir) != "" {
		t.Error("nothing saved yet")
	}
	if err := SaveUpdateURL(dir, updateURL); err != nil {
		t.Fatal(err)
	}
	if SavedUpdateURL(dir) != updateURL {
		t.Error(SavedUpdateURL(dir))
	}
	if err := SaveUpdateURL(dir, ""); err != nil || SavedUpdateURL(dir) != "" {
		t.Errorf("clear: %v", err)
	}
}

func diff(got, want map[string]string) string {
	var b strings.Builder
	for k, v := range got {
		if w, ok := want[k]; !ok {
			b.WriteString("+ " + k + "\n")
		} else if w != v {
			b.WriteString("~ " + k + "\n" + v + "\n")
		}
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			b.WriteString("- " + k + "\n")
		}
	}
	return b.String()
}
