package browserinstall

import (
	"fmt"
	"path"
	"strings"
)

// Linux and macOS: everything is a file.

// HostDirs is where each browser looks for native messaging host manifests.
//
// Brave has no documented machine-wide location on Linux or macOS, so it is
// registered only per user there. On Windows it has a registry key; see
// windows.go.
func HostDirs(goos string, scope Scope, home string) map[Browser]string {
	switch {
	case goos == "linux" && scope == System:
		return map[Browser]string{
			Chrome:   "/etc/opt/chrome/native-messaging-hosts",
			Chromium: "/etc/chromium/native-messaging-hosts",
			Edge:     "/etc/opt/edge/native-messaging-hosts",
		}
	case goos == "linux" && home != "":
		return map[Browser]string{
			Chrome:   path.Join(home, ".config/google-chrome/NativeMessagingHosts"),
			Chromium: path.Join(home, ".config/chromium/NativeMessagingHosts"),
			Edge:     path.Join(home, ".config/microsoft-edge/NativeMessagingHosts"),
			Brave:    path.Join(home, ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
		}
	case goos == "darwin" && scope == System:
		return map[Browser]string{
			Chrome:   "/Library/Google/Chrome/NativeMessagingHosts",
			Chromium: "/Library/Application Support/Chromium/NativeMessagingHosts",
			Edge:     "/Library/Microsoft/Edge/NativeMessagingHosts",
		}
	case goos == "darwin" && home != "":
		as := path.Join(home, "Library/Application Support")
		return map[Browser]string{
			Chrome:   path.Join(as, "Google/Chrome/NativeMessagingHosts"),
			Chromium: path.Join(as, "Chromium/NativeMessagingHosts"),
			Edge:     path.Join(as, "Microsoft Edge/NativeMessagingHosts"),
			Brave:    path.Join(as, "BraveSoftware/Brave-Browser/NativeMessagingHosts"),
		}
	}
	return nil
}

// PolicyDirs is where each browser reads machine-wide managed policy JSON.
// Only Linux has one: macOS policy comes from configuration profiles.
func PolicyDirs(goos string) map[Browser]string {
	if goos != "linux" {
		return nil
	}
	return map[Browser]string{
		Chrome:   "/etc/opt/chrome/policies/managed",
		Chromium: "/etc/chromium/policies/managed",
		Edge:     "/etc/opt/edge/policies/managed",
	}
}

// File is one file an install writes.
type File struct {
	Browser Browser
	// Policy is true for a managed policy file, false for a native host
	// manifest.
	Policy bool
	Path   string
	Body   []byte
}

// FilePlan is every file Install writes on Linux or macOS, in a fixed order.
// hostPresent is whether dssone-browser-host exists at o.HostPath.
func FilePlan(o Options, hostPresent bool) ([]File, Report) {
	var out []File
	var r Report
	if hostPresent {
		dirs := HostDirs(o.GOOS, o.Scope, o.Home)
		if len(dirs) == 0 {
			r.note("no home directory, so the native host was not registered for this user")
		}
		for _, b := range sortedKeys(dirs) {
			out = append(out, File{Browser: b, Path: path.Join(dirs[b], HostName+".json"),
				Body: NativeHostManifest(o.HostPath)})
			r.NativeHost = append(r.NativeHost, b)
		}
	} else {
		r.note("%s is not installed beside the agent, so the native host was not registered: "+
			"the extension cannot reach the agent and lets everything through", o.HostPath)
	}

	switch {
	case o.Scope == User:
		r.note("a per-user install cannot write browser policy: the extension itself has to come " +
			"from the administrator's policy (group policy, MDM) or a store listing")
	case o.UpdateURL == "":
		r.note("no extension update URL was given (-extension-update-url), so no force-install policy was written")
	case o.GOOS == "darwin":
		r.note("macOS browsers read force-install policy only from configuration profiles: push " +
			"deploy/macos/profiles/dssone-extension.mobileconfig from your MDM (docs/deploy/jamf.md)")
	default:
		dirs := PolicyDirs(o.GOOS)
		for _, b := range sortedKeys(dirs) {
			out = append(out, File{Browser: b, Policy: true, Path: path.Join(dirs[b], PolicyFileName),
				Body: PolicyJSON(o.UpdateURL)})
			r.Policy = append(r.Policy, b)
		}
	}
	return out, r
}

func installFiles(fs Files, o Options) (Report, error) {
	plan, r := FilePlan(o, fs.Exists(o.HostPath))
	for _, f := range plan {
		if cur, err := fs.ReadFile(f.Path); err == nil && string(cur) == string(f.Body) {
			continue
		}
		if err := fs.WriteFile(f.Path, f.Body); err != nil {
			return r, fmt.Errorf("browserinstall: write %s: %w", f.Path, err)
		}
	}
	if o.Scope == System {
		for _, b := range sortedKeys(PolicyDirs(o.GOOS)) {
			if other := otherForcelists(fs, PolicyDirs(o.GOOS)[b]); len(other) > 0 {
				r.note("%s also has ExtensionInstallForcelist in %s; when two managed files set the "+
					"same policy the browser uses only one of them, so merge ours (%s) into that file",
					b, strings.Join(other, ", "), PolicyFileName)
			}
		}
	}
	return r, nil
}

// otherForcelists names the managed policy files in dir, other than ours,
// that set ExtensionInstallForcelist.
func otherForcelists(fs Files, dir string) []string {
	names, err := fs.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range names {
		if n == PolicyFileName || !strings.HasSuffix(n, ".json") {
			continue
		}
		if raw, err := fs.ReadFile(path.Join(dir, n)); err == nil &&
			strings.Contains(string(raw), "ExtensionInstallForcelist") {
			out = append(out, n)
		}
	}
	return out
}

// uninstallFiles removes our native host manifests and our policy file. A
// policy file of ours is only ever ours, so it goes whole; a native host
// manifest is removed only when it registers our host for our extension.
func uninstallFiles(fs Files, o Options) error {
	var errs []string
	for _, dir := range HostDirs(o.GOOS, o.Scope, o.Home) {
		p := path.Join(dir, HostName+".json")
		if raw, err := fs.ReadFile(p); err == nil {
			if _, ours := isOurHostManifest(raw); !ours {
				continue
			}
		}
		if err := fs.Remove(p); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if o.Scope == System {
		for _, dir := range PolicyDirs(o.GOOS) {
			if err := fs.Remove(path.Join(dir, PolicyFileName)); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("browserinstall: %s", strings.Join(errs, "; "))
	}
	return nil
}

func sortedKeys(m map[Browser]string) []Browser {
	out := make([]Browser, 0, len(m))
	for b := range m {
		out = append(out, b)
	}
	return sortBrowsers(out)
}
