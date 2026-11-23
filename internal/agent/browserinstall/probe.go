package browserinstall

import (
	"path"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Probe reads what is actually in place on this machine now, for the
// heartbeat: which browsers have a force-install entry for the extension and
// which have our native host registered. Read from the registry and disk
// every time rather than remembered from the install, so a policy an
// administrator removed, or a manifest a clean-up tool deleted, shows.
//
// An entry or manifest counts whoever wrote it -- a GPO, an MDM profile, or
// the agent -- because the question is whether the browser has been told to
// install the extension, not who told it.
func Probe(env Env, o Options) protocol.BrowserInstall {
	var out protocol.BrowserInstall
	out.UserScope = o.Scope == User
	switch o.GOOS {
	case "windows":
		probeWindows(env, o, &out)
	case "linux", "darwin":
		probeFiles(env.Files, o, &out)
	}
	return out
}

func probeWindows(env Env, o Options, out *protocol.BrowserInstall) {
	if env.Registry == nil {
		return
	}
	pk := PolicyKeys()
	for _, b := range sortedKeys(pk) {
		vals, err := env.Registry.Values(LocalMachine, pk[b])
		if err != nil {
			continue
		}
		for _, v := range listSlots(vals) {
			if isOurEntry(v) {
				out.Policy = append(out.Policy, string(b))
				break
			}
		}
	}
	hk := HostKeys()
	for _, b := range sortedKeys(hk) {
		// A per-user install reads its own registration first; a machine-wide
		// one serves every user, so it counts for both.
		for _, h := range []Hive{hiveFor(o.Scope), LocalMachine} {
			vals, err := env.Registry.Values(h, hk[b])
			if err != nil {
				continue
			}
			if hostRegistered(env.Files, vals[""]) {
				out.NativeHost = append(out.NativeHost, string(b))
				break
			}
		}
	}
	if env.Managed != nil {
		if managed, err := env.Managed(); err == nil {
			out.Managed = "no"
			if managed {
				out.Managed = "yes"
			}
		}
	}
}

func probeFiles(fs Files, o Options, out *protocol.BrowserInstall) {
	if o.GOOS == "darwin" {
		// Configuration profiles land in /Library/Managed Preferences as a
		// plist per browser, usually binary. A binary plist stores an ASCII
		// string as its bytes, so looking for "<id>;" in the file is enough
		// to say the profile names us, without a plist parser.
		for b, domain := range map[Browser]string{Chrome: "com.google.Chrome", Edge: "com.microsoft.Edge"} {
			raw, err := fs.ReadFile("/Library/Managed Preferences/" + domain + ".plist")
			if err == nil && strings.Contains(string(raw), ExtensionID+";") {
				out.Policy = append(out.Policy, string(b))
			}
		}
	}
	dirs := PolicyDirs(o.GOOS)
	for _, b := range sortedKeys(dirs) {
		names, err := fs.ReadDir(dirs[b])
		if err != nil {
			continue
		}
		for _, n := range names {
			if !strings.HasSuffix(n, ".json") {
				continue
			}
			if raw, err := fs.ReadFile(path.Join(dirs[b], n)); err == nil && policyNamesUs(raw) {
				out.Policy = append(out.Policy, string(b))
				break
			}
		}
	}
	seen := map[Browser]bool{}
	scopes := []Scope{o.Scope}
	if o.Scope == User {
		scopes = append(scopes, System)
	}
	for _, s := range scopes {
		hd := HostDirs(o.GOOS, s, o.Home)
		for _, b := range sortedKeys(hd) {
			if !seen[b] && hostRegistered(fs, path.Join(hd[b], HostName+".json")) {
				seen[b] = true
				out.NativeHost = append(out.NativeHost, string(b))
			}
		}
	}
	out.Policy = sortStrings(out.Policy)
	out.NativeHost = sortStrings(out.NativeHost)
}

// hostRegistered: the manifest at p registers our host for our extension and
// names a host binary that is there.
func hostRegistered(fs Files, p string) bool {
	if p == "" {
		return false
	}
	raw, err := fs.ReadFile(p)
	if err != nil {
		return false
	}
	host, ours := isOurHostManifest(raw)
	return ours && fs.Exists(host)
}

func sortStrings(s []string) []string {
	bs := make([]Browser, len(s))
	for i, v := range s {
		bs[i] = Browser(v)
	}
	sortBrowsers(bs)
	for i, b := range bs {
		s[i] = string(b)
	}
	return s
}
