// Package patchtypes holds the pure value types and pure helper functions the
// endpoint-side OS install engine (internal/agent/patch) exchanges with the
// server over the long-poll command channel: inventory, hardware, health
// checks, enrollment/check-in request/result envelopes, per-package
// assignments and reports, and the pre-install safety policy.
//
// PROVENANCE: these declarations were recovered verbatim (minus persistence)
// from the SQLite domain package internal/patch/store, which was deleted in the
// Phase 3 retire commit (chore: Phase 3 (retire) delete pmserver + SQLite
// domain; drop modernc sqlite deps). The install engine imported that package
// only for these DATA TYPES, never for persistence, so Phase 6 re-homes just
// the value types here as a small, self-contained package. Recovered from the
// untouched original repo Dss-Offline-Patcher/internal/store (endpoints.go,
// deployments.go, identity.go, safety.go, catalog.go, available.go).
//
// This package is deliberately PURE: it imports only the standard library
// (regexp, strconv, strings), holds NO database/sql or SQLite code, and carries
// NO persistence methods. Where a recovered struct had an unexported DB helper
// (e.g. Hardware.clean), the method was dropped and the struct kept. The agent
// talks to the server over the command channel, so it needs none of the server
// DB types.
package patchtypes

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// InventoryItem is one installed item the agent reports (a Windows update KB,
// an installed product, an MSIX/appx package, or a macOS app). Recovered from
// internal/patch/store/endpoints.go.
type InventoryItem struct {
	Kind    string `json:"kind"` // "kb" | "product" | "appx" (Windows Store/MSIX) | macOS kinds
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	// Source is "appstore" for macOS apps installed from the Mac App Store.
	Source string `json:"source,omitempty"`
	// Scope is "user" for a per-user install found in a loaded user hive
	// (HKU\<SID>\...\Uninstall), empty for a machine-wide install. Both
	// count the same for needs, targeting and verification.
	Scope string `json:"scope,omitempty"`
	// Hidden: the entry is marked SystemComponent (not shown in Apps &
	// features), e.g. Microsoft Edge WebView2 Runtime. It counts like any
	// other entry for needs and verification.
	Hidden bool `json:"hidden,omitempty"`
	// View: the registry view a machine-wide Apps & features entry came
	// from, "64" (native) or "32" (WOW6432Node, a 32-bit app on 64-bit
	// Windows); empty for per-user entries and older agents. It tells a
	// 32-bit app whose name mentions no architecture ("7-Zip 24.08") from
	// a 64-bit package (itemArchCompatible).
	View string `json:"view,omitempty"`
	// Provisioned: for an appx package family, the version provisioned for
	// the machine's users when it is higher than Version, the version the
	// users have now (they get the provisioned one at their next sign-in).
	// Only Version proves an MSIX package installed.
	Provisioned string `json:"provisioned,omitempty"`
	// UpgradeCode is the MSI UpgradeCode for a product-code entry, when the
	// Windows Installer UpgradeCodes key could be read. Empty otherwise.
	UpgradeCode string `json:"upgrade_code,omitempty"`
	// Ref is the source's own identifier when it differs from ID: the
	// Windows Update update id of a windows_update item, a snap's revision,
	// a flatpak's deployed commit (short form). Empty otherwise.
	Ref string `json:"ref,omitempty"`
	// MAC and Serial identify a Hyper-V guest (kind hyperv_vm): its first
	// network adapter's address and its BIOS serial (what the guest itself
	// reports), so the server can match the VM to the guest's own device.
	MAC    string `json:"mac,omitempty"`
	Serial string `json:"serial,omitempty"`
}

// Hardware is the endpoint's hardware and system snapshot, reported by the
// agent on check-in (all optional; fields an OS can't provide stay empty).
// Recovered from internal/patch/store/endpoints.go; the unexported clean()
// bounding helper was a store-side input-sanitiser and is intentionally dropped.
type Hardware struct {
	Manufacturer string     `json:"manufacturer,omitempty"`
	Model        string     `json:"model,omitempty"`
	SerialNumber string     `json:"serial_number,omitempty"`
	CPU          string     `json:"cpu,omitempty"`
	CPUCores     int        `json:"cpu_cores,omitempty"`
	MemoryBytes  int64      `json:"memory_bytes,omitempty"`
	Disks        []DiskInfo `json:"disks,omitempty"`
	IPAddresses  []string   `json:"ip_addresses,omitempty"`
	MACAddress   string     `json:"mac_address,omitempty"`
	BootTime     string     `json:"boot_time,omitempty"` // RFC 3339
	LoggedInUser string     `json:"logged_in_user,omitempty"`
	Timezone     string     `json:"timezone,omitempty"`
}

// DiskInfo is one disk/volume in a Hardware snapshot. Recovered from
// internal/patch/store/endpoints.go.
type DiskInfo struct {
	Mount      string `json:"mount"` // "/", "C:"
	TotalBytes int64  `json:"total_bytes"`
	FreeBytes  int64  `json:"free_bytes"`
}

// HealthCheck is a fixed, non-executable post-install check (no arbitrary
// commands: the agent offers no remote execution). Recovered from
// internal/patch/store/deployments.go.
type HealthCheck struct {
	Type string `json:"type"` // service_running | tcp_listening | process_running | http_ok | db_connect (protocol/healthcheck.go)
	Name string `json:"name"` // service, port, process, local URL or database address
}

// EnrollRequest is the agent's enrollment payload. Recovered from
// internal/patch/store/identity.go. The Source field is set server-side (never
// from JSON) and is kept for shape fidelity.
type EnrollRequest struct {
	Token        string `json:"token"`
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	OSVersion    string `json:"os_version"`
	Build        int    `json:"build"`
	Arch         string `json:"arch"`
	AgentVersion string `json:"agent_version"`
	CSR          string `json:"csr"` // PEM; required when the server runs with TLS
	// Source is the caller's address, set by the server (never from JSON).
	Source string `json:"-"`
}

// CheckinRequest is the agent's heartbeat + inventory check-in. Recovered from
// internal/patch/store/deployments.go.
type CheckinRequest struct {
	Hostname      string          `json:"hostname"`
	OSVersion     string          `json:"os_version"`
	Build         int             `json:"build"`
	Arch          string          `json:"arch"`
	AgentVersion  string          `json:"agent_version"`
	RebootPending bool            `json:"reboot_pending"`
	Inventory     []InventoryItem `json:"inventory"`
	Edition       string          `json:"edition"`
	// Hardware is nil from agents older than this field: keep the last value.
	Hardware *Hardware `json:"hardware,omitempty"`
}

// Assignment is one package the endpoint should install (or roll back).
// Recovered from internal/patch/store/deployments.go.
type Assignment struct {
	DeploymentID string `json:"deployment_id"`
	PackageID    string `json:"package_id"`
	Kind         string `json:"kind"`
	KB           string `json:"kb"`
	ProductCode  string `json:"product_code"`
	FileName     string `json:"file_name"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	URL          string `json:"url"`
	ManifestURL  string `json:"manifest_url"`
	// RebootAllowed: the agent may reboot right after this install if needed.
	RebootAllowed bool          `json:"reboot_allowed"`
	HealthChecks  []HealthCheck `json:"health_checks"`
	// Operation is "rollback" for uninstalls (omitted for installs).
	Operation string `json:"operation,omitempty"`
	// CloseApps: the agent may close the app's open windows before an
	// application update (its services are always stopped and restarted).
	// False: an open app makes the target wait and retry.
	CloseApps bool `json:"close_apps,omitempty"`
}

// CheckinResult is what the agent receives in response to a check-in.
// Recovered from internal/patch/store/deployments.go.
type CheckinResult struct {
	Assignments []Assignment `json:"assignments"`
	RebootNow   bool         `json:"reboot_now"`
	// NextCheckinSeconds > 0 asks the agent to check in again sooner than
	// its configured interval (work in progress or just released); 0 = use
	// the configured interval.
	NextCheckinSeconds int    `json:"next_checkin_seconds"`
	Site               string `json:"-"`
	OS                 string `json:"-"`
}

// Report is the per-package install/uninstall outcome the agent reports.
// Recovered from internal/patch/store/deployments.go.
type Report struct {
	DeploymentID string `json:"deployment_id"`
	PackageID    string `json:"package_id"`
	State        string `json:"state"`
	Detail       string `json:"detail"`
	ExitCode     int    `json:"exit_code"`
	Health       string `json:"health"` // "" | ok | failed (post-install checks)
	HealthDetail string `json:"health_detail"`
}

// PreinstallPolicy bounds when an install may run: the agent requires
// max(2 × package size, MinFreeDiskMB) free on the system volume, and AC power
// or MinBatteryPct (0 = no battery check). Failing either defers the install;
// it is not a failure. Recovered from internal/patch/store/safety.go.
type PreinstallPolicy struct {
	MinFreeDiskMB int `json:"min_free_disk_mb"`
	MinBatteryPct int `json:"min_battery_pct"`
}

// InWindow reports whether now (UTC) falls in the maintenance window
// [start,end) given as "HH:MM" strings; the window wraps midnight when
// start > end. An empty start means no window, so it is always open. It is a
// copy of the server's patchsvc.InWindow so the agent does not import
// internal/server/*; the two must stay behaviourally identical.
func InWindow(start, end string, now time.Time) bool {
	if start == "" {
		return true
	}
	cur := now.UTC().Format("15:04")
	if start <= end {
		return cur >= start && cur < end
	}
	return cur >= start || cur < end
}

// VersionAtLeast compares dotted versions numerically segment by segment
// ("10.0.19045.5011" >= "10.0.19045.4894"; "3.0.13-1" >= "3.0.13"). Non-numeric
// suffixes are compared as strings when numeric parts are equal. Recovered
// verbatim from internal/patch/store/deployments.go (pure, no DB).
func VersionAtLeast(have, want string) bool {
	have, want = strings.TrimPrefix(strings.TrimPrefix(have, "v"), "V"), strings.TrimPrefix(strings.TrimPrefix(want, "v"), "V")
	split := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '+' || r == '~' || r == ':' })
	}
	h, w := split(have), split(want)
	for i := 0; i < len(w); i++ {
		if i >= len(h) {
			return false
		}
		hn, herr := strconv.Atoi(h[i])
		wn, werr := strconv.Atoi(w[i])
		if herr == nil && werr == nil {
			if hn != wn {
				return hn > wn
			}
			continue
		}
		if h[i] != w[i] {
			return h[i] > w[i]
		}
	}
	return true
}

// Normalization regexps for SameAppName, recovered verbatim from
// internal/patch/intel/match.go so patchtypes stays self-contained (SameAppName
// originally delegated to intel.Normalize; that package is acquisition-zone and
// itself depended on the deleted store package, so the pure normalisation is
// inlined here rather than importing it).
var (
	parenRe   = regexp.MustCompile(`\([^)]*\)`)
	versionRe = regexp.MustCompile(`\bv?\d+(\.\d+)+\b`)
	archRe    = regexp.MustCompile(`\b(x64|x86|amd64|arm64|64-bit|32-bit|64 bit|32 bit|win64|win32)\b`)
	nonAlnum  = regexp.MustCompile(`[^\p{L}\p{N}]+`) // keep letters of every script
)

// normalizeName reduces a display name to letters and digits without versions,
// architecture or parenthetical qualifiers, in the spirit of winget's
// normalised names: "Mozilla Firefox (x64 en-US)" -> "mozillafirefox",
// "7-Zip 24.08 (x64)" -> "7zip". Recovered verbatim from intel.Normalize.
func normalizeName(s string) string {
	s = strings.ToLower(s)
	s = parenRe.ReplaceAllString(s, " ")
	s = versionRe.ReplaceAllString(s, " ")
	s = archRe.ReplaceAllString(s, " ")
	return nonAlnum.ReplaceAllString(s, "")
}

// SameAppName reports whether an installed display name and a package name
// refer to the same application. Names are compared exactly, or normalised
// (version numbers, architecture and parenthesised qualifiers dropped), so a
// package_name "7-Zip" matches "7-Zip 26.03 (x64 edition)", whose name changes
// with every version. Recovered from internal/patch/store/available.go; the
// intel.Normalize call is inlined as normalizeName to keep this package pure.
func SameAppName(installed, packageName string) bool {
	if strings.EqualFold(strings.TrimSpace(installed), strings.TrimSpace(packageName)) {
		return true
	}
	a, b := normalizeName(installed), normalizeName(packageName)
	return len(a) >= 3 && a == b
}
