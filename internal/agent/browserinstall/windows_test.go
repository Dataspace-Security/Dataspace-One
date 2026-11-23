package browserinstall

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// fakeRegistry is the Windows registry as a map, for testing the registry
// plan on any OS. Keys are compared case-insensitively, as Windows does.
type fakeRegistry struct {
	keys map[Hive]map[string]map[string]string
}

func newFakeRegistry() *fakeRegistry {
	return &fakeRegistry{keys: map[Hive]map[string]map[string]string{LocalMachine: {}, CurrentUser: {}}}
}

func (f *fakeRegistry) key(h Hive, k string) (map[string]string, bool) {
	v, ok := f.keys[h][strings.ToLower(k)]
	return v, ok
}

func (f *fakeRegistry) Values(h Hive, k string) (map[string]string, error) {
	v, ok := f.key(h, k)
	if !ok {
		return nil, ErrNotExist
	}
	out := map[string]string{}
	for n, s := range v {
		out[n] = s
	}
	return out, nil
}

func (f *fakeRegistry) SubKeys(h Hive, k string) ([]string, error) {
	prefix := strings.ToLower(k) + `\`
	if _, ok := f.key(h, k); !ok {
		return nil, ErrNotExist
	}
	var out []string
	for name := range f.keys[h] {
		if rest, ok := strings.CutPrefix(name, prefix); ok && !strings.Contains(rest, `\`) {
			out = append(out, rest)
		}
	}
	return out, nil
}

func (f *fakeRegistry) SetString(h Hive, k, name, value string) error {
	// Creating a key creates its parents, as RegCreateKeyEx does.
	parts := strings.Split(strings.ToLower(k), `\`)
	for i := 1; i <= len(parts); i++ {
		p := strings.Join(parts[:i], `\`)
		if _, ok := f.keys[h][p]; !ok {
			f.keys[h][p] = map[string]string{}
		}
	}
	f.keys[h][strings.ToLower(k)][name] = value
	return nil
}

func (f *fakeRegistry) DeleteValue(h Hive, k, name string) error {
	if v, ok := f.key(h, k); ok {
		delete(v, name)
	}
	return nil
}

func (f *fakeRegistry) DeleteKey(h Hive, k string) error {
	delete(f.keys[h], strings.ToLower(k))
	return nil
}

// memFiles is an in-memory Files for Windows paths.
type memFiles map[string]string

func (m memFiles) ReadFile(n string) ([]byte, error) {
	v, ok := m[n]
	if !ok {
		return nil, ErrNotExist
	}
	return []byte(v), nil
}
func (m memFiles) WriteFile(n string, d []byte) error { m[n] = string(d); return nil }
func (m memFiles) Remove(n string) error              { delete(m, n); return nil }
func (m memFiles) Exists(n string) bool               { _, ok := m[n]; return ok }
func (m memFiles) ReadDir(string) ([]string, error)   { return nil, ErrNotExist }

const (
	winDir  = `C:\Program Files\Dataspace One`
	winHost = winDir + `\dssone-browser-host.exe`
	chromeP = `SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`
	edgeP   = `SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist`
)

func winOptions() Options {
	return Options{GOOS: "windows", Scope: System, HostPath: winHost, ManifestDir: winDir, UpdateURL: updateURL}
}

func values(t *testing.T, r *fakeRegistry, h Hive, k string) map[string]string {
	t.Helper()
	v, err := r.Values(h, k)
	if err != nil {
		return nil
	}
	return v
}

func TestWindowsSystemInstallRegistryPlan(t *testing.T) {
	reg := newFakeRegistry()
	files := memFiles{winHost: "exe"}
	// An administrator's own force-installs, which must survive.
	reg.SetString(LocalMachine, chromeP, "1", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://clients2.google.com/service/update2/crx")
	reg.SetString(LocalMachine, chromeP, "2", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;https://clients2.google.com/service/update2/crx")
	// Another vendor's native host.
	reg.SetString(LocalMachine, `SOFTWARE\Google\Chrome\NativeMessagingHosts\com.other.vendor`, "", `C:\other.json`)
	managed := false
	env := Env{Files: files, Registry: reg, Managed: func() (bool, error) { return managed, nil }}

	r, err := Install(env, winOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.Policy, []Browser{Chrome, Edge}) ||
		!reflect.DeepEqual(r.NativeHost, []Browser{Brave, Chrome, Chromium, Edge}) {
		t.Errorf("report = %+v", r)
	}
	if !strings.Contains(strings.Join(r.Notes, " "), "ignore a force-install") {
		t.Errorf("an unmanaged machine got no warning: %q", r.Notes)
	}

	manifest := winDir + `\com.dataspace.dlp.json`
	if files[manifest] != string(NativeHostManifest(winHost)) {
		t.Errorf("manifest = %q", files[manifest])
	}
	if !strings.Contains(files[manifest], `"path": "C:\\Program Files\\Dataspace One\\dssone-browser-host.exe"`) ||
		!strings.Contains(files[manifest], "chrome-extension://"+ExtensionID+"/") {
		t.Errorf("manifest content: %s", files[manifest])
	}
	for b, k := range HostKeys() {
		if got := values(t, reg, LocalMachine, k)[""]; got != manifest {
			t.Errorf("%s: HKLM\\%s = %q", b, k, got)
		}
	}
	entry := ExtensionID + ";" + updateURL
	wantChrome := map[string]string{
		"1": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://clients2.google.com/service/update2/crx",
		"2": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;https://clients2.google.com/service/update2/crx",
		"3": entry,
	}
	if got := values(t, reg, LocalMachine, chromeP); !reflect.DeepEqual(got, wantChrome) {
		t.Errorf("chrome forcelist = %v", got)
	}
	if got := values(t, reg, LocalMachine, edgeP); !reflect.DeepEqual(got, map[string]string{"1": entry}) {
		t.Errorf("edge forcelist = %v", got)
	}

	// Idempotent.
	snapshot := clone(reg)
	if _, err := Install(env, winOptions()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(reg.keys, snapshot) {
		t.Error("a second install changed the registry")
	}

	// The server moved: updated in place, not added again.
	o := winOptions()
	o.UpdateURL = "https://new.example.com/downloads/extension/update.xml"
	if _, err := Install(env, o); err != nil {
		t.Fatal(err)
	}
	if got := values(t, reg, LocalMachine, chromeP); len(got) != 3 || got["3"] != ExtensionID+";"+o.UpdateURL {
		t.Errorf("after a URL change: %v", got)
	}

	managed = true
	p := Probe(env, o)
	if !reflect.DeepEqual(p.Policy, []string{"chrome", "edge"}) ||
		!reflect.DeepEqual(p.NativeHost, []string{"brave", "chrome", "chromium", "edge"}) || p.Managed != "yes" {
		t.Errorf("probe = %+v", p)
	}

	if err := Uninstall(env, o); err != nil {
		t.Fatal(err)
	}
	if got := values(t, reg, LocalMachine, chromeP); !reflect.DeepEqual(got, map[string]string{"1": wantChrome["1"], "2": wantChrome["2"]}) {
		t.Errorf("chrome forcelist after uninstall = %v", got)
	}
	if _, err := reg.Values(LocalMachine, edgeP); err == nil {
		t.Error("the edge forcelist key, which held only our entry, was left behind")
	}
	for _, k := range HostKeys() {
		if _, err := reg.Values(LocalMachine, k); err == nil {
			t.Errorf("HKLM\\%s left behind", k)
		}
	}
	if values(t, reg, LocalMachine, `SOFTWARE\Google\Chrome\NativeMessagingHosts\com.other.vendor`)[""] != `C:\other.json` {
		t.Error("another vendor's native host was removed")
	}
	if _, ok := files[manifest]; ok {
		t.Error("the manifest file was left beside the agent")
	}
}

// Chrome reads "1", "2", ... and stops at the first gap, so removing our
// entry from the middle has to close the gap or the entries after it vanish.
func TestUninstallClosesTheGapItLeaves(t *testing.T) {
	ours := ExtensionID + ";" + updateURL
	vals := map[string]string{"1": "a;u", "2": ours, "3": "b;u", "4": "c;u"}
	plan := PlanForcelistRemoval(vals)
	if !reflect.DeepEqual(plan.Delete, []string{"2"}) ||
		!reflect.DeepEqual(plan.Moves, [][2]string{{"3", "2"}, {"4", "3"}}) {
		t.Errorf("plan = %+v", plan)
	}

	reg := newFakeRegistry()
	for n, v := range vals {
		reg.SetString(LocalMachine, chromeP, n, v)
	}
	if err := Uninstall(Env{Files: memFiles{}, Registry: reg}, winOptions()); err != nil {
		t.Fatal(err)
	}
	if got := values(t, reg, LocalMachine, chromeP); !reflect.DeepEqual(got, map[string]string{"1": "a;u", "2": "b;u", "3": "c;u"}) {
		t.Errorf("after uninstall = %v", got)
	}
}

// A gap an administrator left is theirs: entries after it are off in Chrome,
// and closing it would switch them on.
func TestUninstallLeavesSomebodyElsesGap(t *testing.T) {
	ours := ExtensionID + ";" + updateURL
	plan := PlanForcelistRemoval(map[string]string{"1": ours, "2": "a;u", "4": "b;u", "5": ours, "x": ours})
	if !reflect.DeepEqual(plan.Delete, []string{"1", "5", "x"}) ||
		!reflect.DeepEqual(plan.Moves, [][2]string{{"2", "1"}}) {
		t.Errorf("plan = %+v", plan)
	}
}

func TestPlanForcelist(t *testing.T) {
	entry := ExtensionID + ";" + updateURL
	cases := []struct {
		name string
		vals map[string]string
		want ForcelistChange
	}{
		{"empty", map[string]string{}, ForcelistChange{"1", entry}},
		{"after others", map[string]string{"1": "a;u", "2": "b;u"}, ForcelistChange{"3", entry}},
		{"first gap", map[string]string{"1": "a;u", "3": "b;u"}, ForcelistChange{"2", entry}},
		{"already there", map[string]string{"1": "a;u", "2": entry}, ForcelistChange{}},
		{"there, upper-case id", map[string]string{"1": strings.ToUpper(ExtensionID) + ";https://old/u.xml"}, ForcelistChange{"1", entry}},
		{"there, old URL", map[string]string{"7": ExtensionID + ";https://old/u.xml"}, ForcelistChange{"7", entry}},
	}
	for _, c := range cases {
		if got := PlanForcelist(c.vals, entry); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestWindowsUserInstallUsesHKCUAndWritesNoPolicy(t *testing.T) {
	reg := newFakeRegistry()
	dir := `C:\Users\asha\AppData\Local\Programs\Dataspace One`
	files := memFiles{dir + `\dssone-browser-host.exe`: "exe"}
	o := Options{GOOS: "windows", Scope: User, HostPath: dir + `\dssone-browser-host.exe`, ManifestDir: dir, UpdateURL: updateURL}
	env := Env{Files: files, Registry: reg}
	r, err := Install(env, o)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Policy) != 0 || len(r.NativeHost) != 4 || !strings.Contains(strings.Join(r.Notes, " "), "cannot write browser policy") {
		t.Errorf("report = %+v", r)
	}
	for _, k := range HostKeys() {
		if values(t, reg, CurrentUser, k)[""] != dir+`\com.dataspace.dlp.json` {
			t.Errorf("HKCU\\%s not set", k)
		}
		if _, err := reg.Values(LocalMachine, k); err == nil {
			t.Errorf("a per-user install wrote HKLM\\%s", k)
		}
	}
	for _, k := range PolicyKeys() {
		if _, err := reg.Values(LocalMachine, k); err == nil {
			t.Errorf("a per-user install wrote policy %s", k)
		}
	}
	if p := Probe(env, o); !p.UserScope || len(p.NativeHost) != 4 {
		t.Errorf("probe = %+v", p)
	}
	if err := Uninstall(env, o); err != nil {
		t.Fatal(err)
	}
	for _, k := range HostKeys() {
		if _, err := reg.Values(CurrentUser, k); err == nil {
			t.Errorf("HKCU\\%s left behind", k)
		}
	}
}

// The GPO script registers the same host under the same keys; uninstall
// removes that too (it is our host), but not a key pointing at something else.
func TestWindowsUninstallLeavesAHostKeyThatIsNotOurs(t *testing.T) {
	reg := newFakeRegistry()
	key := HostKeys()[Chrome]
	reg.SetString(LocalMachine, key, "", `D:\elsewhere\com.dataspace.dlp.json`)
	files := memFiles{`D:\elsewhere\com.dataspace.dlp.json`: `{"name":"com.dataspace.dlp","allowed_origins":["chrome-extension://someoneelse/"]}`}
	if err := Uninstall(Env{Files: files, Registry: reg}, winOptions()); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Values(LocalMachine, key); err != nil {
		t.Error("removed a host key registering a different extension")
	}
}

func TestManagedByRegistry(t *testing.T) {
	reg := newFakeRegistry()
	if ManagedByRegistry(reg) {
		t.Error("an empty registry is managed")
	}
	reg.SetString(LocalMachine, enrollmentsKey+`\{A1}`, "ProviderID", "MS Passport")
	if ManagedByRegistry(reg) {
		t.Error("a non-MDM enrolment counted")
	}
	reg.SetString(LocalMachine, enrollmentsKey+`\{B2}`, "ProviderID", "MS DM Server")
	if !ManagedByRegistry(reg) {
		t.Error("an MDM enrolment did not count")
	}

	reg = newFakeRegistry()
	reg.SetString(LocalMachine, cloudJoinKey+`\ABCDEF`, "TenantId", "t")
	if !ManagedByRegistry(reg) {
		t.Error("an Entra join did not count")
	}

	reg = newFakeRegistry()
	reg.SetString(LocalMachine, cbcmPolicyKey, cbcmTokenValue, "token")
	if !ManagedByRegistry(reg) {
		t.Error("Chrome Browser Cloud Management did not count")
	}
}

// Probe reads the list the way Chrome does: an entry after a gap is not seen.
func TestWindowsProbeReadsTheListLikeChrome(t *testing.T) {
	reg := newFakeRegistry()
	reg.SetString(LocalMachine, chromeP, "1", "a;u")
	reg.SetString(LocalMachine, chromeP, "3", ExtensionID+";"+updateURL)
	p := Probe(Env{Files: memFiles{}, Registry: reg}, winOptions())
	if len(p.Policy) != 0 {
		t.Errorf("an entry after a gap counted: %+v", p)
	}
}

func clone(r *fakeRegistry) map[Hive]map[string]map[string]string {
	out := map[Hive]map[string]map[string]string{}
	for h, keys := range r.keys {
		out[h] = map[string]map[string]string{}
		names := make([]string, 0, len(keys))
		for k := range keys {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			out[h][k] = map[string]string{}
			for n, v := range keys[k] {
				out[h][k][n] = v
			}
		}
	}
	return out
}
