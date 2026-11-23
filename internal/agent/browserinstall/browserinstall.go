// Package browserinstall puts the DSS ONE extension into the device's
// browsers when the agent is installed, and takes it out again on uninstall.
//
// Two separate things have to happen for browser coverage, and they have very
// different reach:
//
//   - The native messaging host. The extension can only talk to the agent
//     through dssone-browser-host, and a browser only starts a host that is
//     registered with it (a registry key on Windows, a JSON file elsewhere)
//     and whose manifest names the extension's ID in allowed_origins. This
//     always works: it is ordinary local configuration.
//
//   - The extension itself, by force-install policy (ExtensionInstallForcelist,
//     "<id>;<update.xml URL>"). Where that is honoured depends on the browser
//     and the machine, and it is the part customers will ask about:
//
//     Windows: Chrome and Edge only honour a force-install from outside their
//     stores on machines that are joined to Active Directory, joined to Entra
//     ID or enrolled in MDM, or (Chrome) enrolled in Chrome Browser Cloud
//     Management. On an unmanaged home or small-office PC the policy is
//     written, shows in chrome://policy, and the extension is not installed.
//     The agent writes it anyway and reports whether the machine looks
//     managed, so the console can say why the extension is not reporting.
//
//     Linux: Chrome, Chromium and Edge read managed policy from JSON files
//     under /etc, with no management requirement.
//
//     macOS: Chrome and Edge read force-install policy only from configuration
//     profiles installed by MDM. The agent cannot write one; the profile in
//     deploy/macos/profiles is for the MDM to push. Only the native host is
//     registered here.
//
//     Firefox: not handled. Its MV3 extension needs a Mozilla-signed XPI and
//     a background script rather than a service worker; see
//     web/extension/README.md.
//
// A per-user install (`install -user`) cannot write machine policy at all. It
// registers the native host for that user and says plainly that the extension
// has to come from the administrator's policy or a store listing.
//
// Everything that decides what is written -- paths, registry keys, the JSON,
// which numbered slot a policy entry goes in -- is pure and tested on every
// OS against fakes. The files that touch the real registry and disk are thin.
package browserinstall

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
)

const (
	// ExtensionID is the extension's fixed ID, derived from the public key in
	// web/extension/manifest.json (TestExtensionIDMatchesManifestKey). The
	// matching private key signs the CRX and is held as a CI secret; it is
	// not in this repository.
	ExtensionID = "kjmlincpmmlchhfolkpeodjfbdbfedah"

	// HostName is the native messaging host the extension connects to
	// (background.js) and the name of its manifest file.
	HostName = "com.dataspace.dlp"

	// PolicyFileName is the managed policy file the agent owns on Linux.
	PolicyFileName = "dssone.json"

	// UpdatePath is where the DSS ONE server publishes the update manifest,
	// relative to its public origin (internal/server/api/agentdist.go).
	UpdatePath = "/downloads/extension/update.xml"
)

// Origin is the extension's origin as a native host manifest names it.
const Origin = "chrome-extension://" + ExtensionID + "/"

// Browser is a short browser name, as reported to the console.
type Browser string

const (
	Chrome   Browser = "chrome"
	Edge     Browser = "edge"
	Chromium Browser = "chromium"
	Brave    Browser = "brave"
)

// Scope is whether the install is for the machine or for one user.
type Scope int

const (
	System Scope = iota
	User
)

// Options is everything an install needs to know about this machine.
type Options struct {
	// GOOS is the operating system being planned for (runtime.GOOS in the
	// agent; anything in tests).
	GOOS  string
	Scope Scope
	// HostPath is the absolute path of dssone-browser-host on this machine:
	// the "path" in the native host manifest. When the file is not there the
	// native host is not registered, since a browser would fail to start it.
	HostPath string
	// ManifestDir is where the native host manifest is written on Windows,
	// which points at it from the registry: beside the agent.
	ManifestDir string
	// Home is the user's home directory, for a per-user install on Linux and
	// macOS.
	Home string
	// UpdateURL is the update manifest the force-install entry names. Empty
	// writes no policy.
	UpdateURL string
}

// HostPathFor is where dssone-browser-host sits: beside the agent binary.
func HostPathFor(goos, agentExe string) string {
	name := "dssone-browser-host"
	if goos == "windows" {
		name += ".exe"
	}
	return joinFor(goos, dirFor(goos, agentExe), name)
}

// UpdateURLFor is the update manifest on a DSS ONE server's public origin.
func UpdateURLFor(origin string) string {
	return strings.TrimRight(origin, "/") + UpdatePath
}

// ValidateUpdateURL refuses a value that would make a broken policy entry: it
// is joined to the ID with ';', so it must not contain one, and a browser
// fetches it unattended, so it must be an absolute http(s) URL.
func ValidateUpdateURL(u string) error {
	if u == "" {
		return nil
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" ||
		strings.ContainsAny(u, "; \t\r\n\"") {
		return fmt.Errorf("browserinstall: %q is not a usable update URL (want https://host/downloads/extension/update.xml)", u)
	}
	return nil
}

// ForcelistEntry is the ExtensionInstallForcelist value for this extension.
func ForcelistEntry(updateURL string) string { return ExtensionID + ";" + updateURL }

// isOurEntry reports whether a forcelist value names this extension, with
// whatever update URL.
func isOurEntry(v string) bool {
	id, _, _ := strings.Cut(strings.TrimSpace(v), ";")
	return strings.EqualFold(id, ExtensionID)
}

type nativeHostManifest struct {
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Path           string   `json:"path"`
	Type           string   `json:"type"`
	AllowedOrigins []string `json:"allowed_origins"`
}

// NativeHostManifest is the manifest that registers dssone-browser-host, for
// this extension only. Never a wildcard: any extension a user installed could
// then drive the DLP channel.
func NativeHostManifest(hostPath string) []byte {
	b, _ := json.MarshalIndent(nativeHostManifest{
		Name:           HostName,
		Description:    "DSS ONE browser channel",
		Path:           hostPath,
		Type:           "stdio",
		AllowedOrigins: []string{Origin},
	}, "", "  ")
	return append(b, '\n')
}

// isOurHostManifest reports whether raw registers our host for our extension,
// and the host path it names.
func isOurHostManifest(raw []byte) (string, bool) {
	var m nativeHostManifest
	if json.Unmarshal(raw, &m) != nil || m.Name != HostName {
		return "", false
	}
	for _, o := range m.AllowedOrigins {
		if o == Origin {
			return m.Path, true
		}
	}
	return "", false
}

// PolicyJSON is the managed policy file the agent writes on Linux.
func PolicyJSON(updateURL string) []byte {
	b, _ := json.MarshalIndent(map[string][]string{
		"ExtensionInstallForcelist": {ForcelistEntry(updateURL)},
	}, "", "  ")
	return append(b, '\n')
}

// policyNamesUs reports whether a managed policy JSON force-installs this
// extension, whoever wrote it.
func policyNamesUs(raw []byte) bool {
	var p struct {
		Forcelist []string `json:"ExtensionInstallForcelist"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return false
	}
	for _, v := range p.Forcelist {
		if isOurEntry(v) {
			return true
		}
	}
	return false
}

// Report is what an install did, for its log.
type Report struct {
	// Policy lists the browsers given a force-install entry.
	Policy []Browser
	// NativeHost lists the browsers the native host was registered with.
	NativeHost []Browser
	// Notes are the things a person installing should be told: what was not
	// done and why.
	Notes []string
}

func (r *Report) note(format string, args ...any) {
	r.Notes = append(r.Notes, fmt.Sprintf(format, args...))
}

// Files is the file system an install writes to. Paths are the machine's real
// absolute paths; RootFS can put them under a test directory.
type Files interface {
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte) error // creates missing parents
	Remove(name string) error                 // nil when it does not exist
	Exists(name string) bool
	ReadDir(name string) ([]string, error) // names of the regular files in it
}

// Env is the machine: its files, and on Windows its registry.
type Env struct {
	Files    Files
	Registry Registry
	// Managed reports whether a Windows machine is joined to a domain or
	// Entra ID, enrolled in MDM, or in Chrome Browser Cloud Management, the
	// conditions under which an off-store force-install is honoured. Nil
	// where it does not apply.
	Managed func() (bool, error)
}

// ErrUnsupported is returned for an OS with no plan.
var ErrUnsupported = errors.New("browserinstall: no browser integration for this operating system")

// Install registers the native host and, for a system install with an update
// URL, writes the force-install policy. Idempotent: run again, it writes the
// same things in the same places and adds no second entry.
func Install(env Env, o Options) (Report, error) {
	if err := ValidateUpdateURL(o.UpdateURL); err != nil {
		return Report{}, err
	}
	switch o.GOOS {
	case "windows":
		return installWindows(env, o)
	case "linux", "darwin":
		return installFiles(env.Files, o)
	}
	return Report{}, ErrUnsupported
}

// Uninstall removes exactly what Install writes: our native host
// registrations and the force-install entries naming this extension.
// Anything else in the same keys and directories is left alone.
func Uninstall(env Env, o Options) error {
	switch o.GOOS {
	case "windows":
		return uninstallWindows(env, o)
	case "linux", "darwin":
		return uninstallFiles(env.Files, o)
	}
	return nil
}

func sortBrowsers(bs []Browser) []Browser {
	sort.Slice(bs, func(i, j int) bool { return bs[i] < bs[j] })
	return bs
}

// --- path helpers that work for a GOOS other than the running one ---------

func joinFor(goos string, parts ...string) string {
	if goos == "windows" {
		return strings.Join(trimSeps(parts, `\`), `\`)
	}
	return path.Join(parts...)
}

func trimSeps(parts []string, sep string) []string {
	out := make([]string, 0, len(parts))
	for i, p := range parts {
		if i > 0 {
			p = strings.TrimLeft(p, `\/`)
		}
		if i < len(parts)-1 {
			p = strings.TrimRight(p, `\/`)
		}
		out = append(out, p)
	}
	return out
}

func dirFor(goos, p string) string {
	if goos == "windows" {
		if i := strings.LastIndexAny(p, `\/`); i >= 0 {
			return p[:i]
		}
		return "."
	}
	return path.Dir(p)
}
