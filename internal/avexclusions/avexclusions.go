// Package avexclusions is the published list of what an antivirus or EDR
// product should exclude so it and DSS One do not fight (PRD Rule 22): every
// binary, folder, process, service and driver the agent installs, per
// operating system, and the same list in the shapes the common products take.
//
// The list is one source of truth for three readers:
//
//   - the console serves it (GET /api/v1/agent/av-exclusions) as JSON and as
//     a document per OS, so an administrator can paste it into their AV;
//   - docs/AV_EXCLUSIONS.md and docs/av-exclusions/*.json are generated from
//     it, and a test fails when they drift (go test ./internal/avexclusions
//     -update rewrites them);
//   - the agent reads it to tell whether Microsoft Defender actually excludes
//     what it should, and reports a missing exclusion as a coverage gap.
//
// A second test reads the installers and packaging definitions (the MSI's
// WiX, the nfpm file, the systemd unit, the macOS package script) and the
// agent's own service names and data folders, and fails when something is
// installed that the list does not name, so the list cannot fall behind a
// packaging change.
//
// Exclusions are a trade: an excluded folder is one the AV no longer
// inspects. The list is deliberately narrow -- DSS One's own binaries, its
// own state folders and its own processes -- and never asks to switch a
// protection off. DSS One does not change any other product's settings.
package avexclusions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Version is the list's revision. Raise it whenever the content changes, so
// an administrator comparing a copy they applied can tell it is out of date;
// the golden test fails until it is raised with the content.
const Version = 3

// OS names, as Go spells them (and as the agent reports).
const (
	Windows = "windows"
	MacOS   = "darwin"
	Linux   = "linux"
)

// OSes lists every OS in display order.
var OSes = []string{Windows, MacOS, Linux}

// OSLabel is an OS's display name.
func OSLabel(os string) string {
	switch os {
	case Windows:
		return "Windows"
	case MacOS:
		return "macOS"
	case Linux:
		return "Linux"
	}
	return os
}

// Item is one thing to exclude, with why.
type Item struct {
	Path string `json:"path"`
	Why  string `json:"why"`
}

// List is one OS's exclusions.
type List struct {
	OS      string `json:"os"`
	Version int    `json:"version"`
	// Folders are excluded with everything below them.
	Folders []Item `json:"folders"`
	// Binaries are full paths of executables (and the driver file).
	Binaries []Item `json:"binaries"`
	// Processes are image names, for products that exclude by process.
	Processes []Item `json:"processes"`
	// Services are service or launchd names, for reference.
	Services []Item `json:"services"`
	// Drivers are kernel components (Windows minifilter, macOS system
	// extension).
	Drivers []Item `json:"drivers,omitempty"`
	// Vendors are the same exclusions in each product's own shape.
	Vendors []Vendor `json:"vendors"`
	// SHA256 is the hash of the list above (without Vendors and SHA256),
	// so two copies can be compared at a glance.
	SHA256 string `json:"sha256"`
}

// Vendor is one product's way of writing the exclusions.
type Vendor struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Where string `json:"where"`
	// Entries are what to add, one per line, in the product's syntax.
	Entries []VendorEntry `json:"entries"`
	Notes   string        `json:"notes,omitempty"`
}

// VendorEntry is one line to add, and its kind in the product's terms.
type VendorEntry struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// The Windows folders the agent checks Defender's exclusions against
// (agent/avinventory): the system install's programs and state.
const (
	WinInstall = winInstall
	WinData    = winData
	// WinUserInstall is a per-user install's programs in every profile, as a
	// wildcard: AV products resolve %LOCALAPPDATA% in their own (SYSTEM)
	// context, not the person's, so the variable would miss it.
	WinUserInstall = `C:\Users\*\AppData\Local\Programs\Dataspace One`
)

const (
	winInstall = `C:\Program Files\Dataspace One`
	winData    = `C:\ProgramData\DSSONE`
	macData    = "/Library/Application Support/DSSONE"
	linuxData  = "/var/lib/dssone"
)

func base(os string) List {
	switch os {
	case Windows:
		return List{
			OS: Windows,
			Folders: []Item{
				{winInstall, "The agent's programs (MSI and one-line installer). Self-update renames the running program aside here."},
				{winData, "The agent's state: encrypted event spool, policy cache, quarantine vault, logs."},
				{WinUserInstall, "Only for agents installed for one user without administrator rights (the one-line installer's per-user mode)."},
			},
			Binaries: []Item{
				{winInstall + `\dssone-agent.exe`, "The agent service."},
				{winInstall + `\dssone-browser-host.exe`, "The browser extension's native host, started by Chrome and Edge."},
				{winInstall + `\dssone-session.exe`, "The per-user session helper (clipboard, notices, opening encrypted files)."},
				{winInstall + `\driver\dssonefilter.sys`, "The enforcement minifilter, in builds that carry the signed driver."},
			},
			Processes: []Item{
				{"dssone-agent.exe", "Reads files as they are written, copied or uploaded, to check them for sensitive data."},
				{"dssone-browser-host.exe", "Passes browser uploads and pastes to the agent."},
				{"dssone-session.exe", "Watches the clipboard in each person's session."},
			},
			Services: []Item{
				{"DSSOneAgent", "The agent's Windows service (DSS One Agent)."},
			},
			Drivers: []Item{
				{"dssonefilter", "The file-system minifilter (when installed)."},
			},
		}
	case MacOS:
		return List{
			OS: MacOS,
			Folders: []Item{
				{macData, "The agent's state: encrypted event spool, policy cache, quarantine vault, logs."},
				{"/Applications/DSS ONE Shim.app", "The Endpoint Security system extension's host app (when installed)."},
			},
			Binaries: []Item{
				{"/usr/local/bin/dssone-agent", "The agent daemon, and the per-user session helper (dssone-agent session)."},
				{"/usr/local/bin/dssone-browser-host", "The browser extension's native host."},
			},
			Processes: []Item{
				{"dssone-agent", "Reads files as they are written, copied or uploaded, to check them for sensitive data."},
				{"dssone-browser-host", "Passes browser uploads and pastes to the agent."},
			},
			Services: []Item{
				{"com.dataspace.dssone.agent", "The agent's LaunchDaemon."},
				{"com.dataspace.dssone.session", "The session helper's LaunchAgent."},
			},
			Drivers: []Item{
				{"DSS ONE Shim.app (Endpoint Security extension)", "Enforcement on macOS (when installed)."},
			},
		}
	case Linux:
		return List{
			OS: Linux,
			Folders: []Item{
				{linuxData, "The agent's state: encrypted event spool, policy cache, quarantine vault, logs."},
				{"/etc/dssone", "The agent's enrolment settings (agent.env)."},
			},
			Binaries: []Item{
				{"/usr/bin/dssone-agent", "The agent service, and the per-user session helper (dssone-agent session)."},
				{"/usr/bin/dssone-browser-host", "The browser extension's native host."},
				{"/usr/bin/dssone-remote-helper", "Remote connect's desktop-session helper."},
				{"/usr/local/bin/dssone-agent", "The agent, where the one-line installer puts it (rather than the deb or rpm)."},
				{"/usr/local/bin/dssone-browser-host", "The native host, where the one-line installer puts it."},
			},
			Processes: []Item{
				{"dssone-agent", "Holds the fanotify gate: an AV that also scans on open must not scan the agent's own reads, or each waits for the other."},
				{"dssone-browser-host", "Passes browser uploads and pastes to the agent."},
				{"dssone-remote-helper", "Shows the remote-session consent prompt and banner."},
			},
			Services: []Item{
				{"dssone-agent.service", "The agent's systemd unit."},
			},
		}
	}
	return List{OS: os}
}

// For returns the full list for an OS, with every vendor's shape and the
// content hash. Unknown OS: an empty list and false.
func For(os string) (List, bool) {
	if !slices.Contains(OSes, os) {
		return List{}, false
	}
	l := base(os)
	l.Version = Version
	sum, _ := json.Marshal(struct {
		V             int
		F, B, P, S, D []Item
	}{l.Version, l.Folders, l.Binaries, l.Processes, l.Services, l.Drivers})
	h := sha256.Sum256(sum)
	l.SHA256 = hex.EncodeToString(h[:])
	l.Vendors = vendors(l)
	return l, true
}

// All is every OS's list.
func All() []List {
	out := make([]List, 0, len(OSes))
	for _, os := range OSes {
		l, _ := For(os)
		out = append(out, l)
	}
	return out
}

func paths(items []Item) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Path
	}
	return out
}

// noDrive is a Windows path without its drive letter, as CrowdStrike writes
// exclusions ("\Program Files\...").
func noDrive(p string) string {
	if len(p) > 2 && p[1] == ':' {
		return p[2:]
	}
	return p
}

// symantecPath writes a Windows path with Symantec's folder variables.
func symantecPath(p string) string {
	switch {
	case strings.HasPrefix(p, `C:\Program Files\`):
		return `[PROGRAM_FILES]\` + strings.TrimPrefix(p, `C:\Program Files\`)
	case strings.HasPrefix(p, `C:\ProgramData\`):
		return `[COMMON_APPDATA]\` + strings.TrimPrefix(p, `C:\ProgramData\`)
	}
	return p
}

// folderGlob is a folder with everything under it, for products that take
// globs: \** on Windows, /** elsewhere.
func folderGlob(os, p string) string {
	if os == Windows {
		return strings.TrimRight(p, `\`) + `\**`
	}
	return strings.TrimRight(p, "/") + "/**"
}

func folderSlash(os, p string) string {
	if os == Windows {
		return strings.TrimRight(p, `\`) + `\`
	}
	return strings.TrimRight(p, "/") + "/"
}

func vendors(l List) []Vendor {
	os := l.OS
	folders := paths(l.Folders)
	defFolders := folders
	bins := paths(l.Binaries)
	// Programs, for the process-shaped entries: not the driver file.
	var progs []string
	for _, b := range bins {
		if !strings.HasSuffix(b, ".sys") {
			progs = append(progs, b)
		}
	}
	var out []Vendor

	// Microsoft Defender.
	def := Vendor{ID: "defender", Name: "Microsoft Defender Antivirus / Defender for Endpoint"}
	if os == Windows {
		def.Where = "Intune: Endpoint security > Antivirus > Microsoft Defender Antivirus exclusions; Group Policy: Windows Defender Antivirus > Exclusions; or PowerShell as administrator."
		for _, f := range defFolders {
			def.Entries = append(def.Entries, VendorEntry{"powershell", fmt.Sprintf("Add-MpPreference -ExclusionPath '%s'", f)})
		}
		for _, b := range progs {
			def.Entries = append(def.Entries, VendorEntry{"powershell", fmt.Sprintf("Add-MpPreference -ExclusionProcess '%s'", b)})
		}
		def.Notes = "Process exclusions take the full path, so a renamed copy elsewhere is still scanned. The DSS One agent checks these with Get-MpPreference and reports a device whose Defender lacks them as a coverage gap."
	} else {
		def.Where = "Microsoft Defender for Endpoint on " + OSLabel(os) + ": the managed configuration (exclusions), or mdatp on the device."
		for _, f := range folders {
			def.Entries = append(def.Entries, VendorEntry{"mdatp", fmt.Sprintf("mdatp exclusion folder add --path '%s' --scope global", folderSlash(os, f))})
		}
		for _, b := range progs {
			def.Entries = append(def.Entries, VendorEntry{"mdatp", fmt.Sprintf("mdatp exclusion process add --path '%s'", b)})
		}
	}
	out = append(out, def)

	// CrowdStrike Falcon: machine-learning and sensor-visibility exclusions
	// are glob patterns; Windows paths without the drive letter.
	cs := Vendor{ID: "crowdstrike", Name: "CrowdStrike Falcon",
		Where: "Falcon console: Endpoint security > Exclusions > Machine learning exclusions (and, only if Falcon support asks, Sensor visibility exclusions), applied to the host group with DSS One.",
		Notes: "Falcon patterns are globs; Windows patterns leave out the drive letter."}
	for _, f := range folders {
		p := folderGlob(os, f)
		if os == Windows {
			p = noDrive(p)
		}
		cs.Entries = append(cs.Entries, VendorEntry{"ml_exclusion", p})
	}
	for _, b := range bins {
		if os == Windows {
			b = noDrive(b)
		}
		cs.Entries = append(cs.Entries, VendorEntry{"ml_exclusion", b})
	}
	out = append(out, cs)

	// SentinelOne: path exclusions; processes in interoperability mode.
	s1 := Vendor{ID: "sentinelone", Name: "SentinelOne Singularity",
		Where: "Management console: Sentinels > Exclusions > New exclusion > Path, scoped to the site or group with DSS One.",
		Notes: "Use mode \"Interoperability\" for the agent's programs (DSS One reads files other programs write, which looks like what S1 watches for); folders as \"Suppress alerts\" with subfolders included."}
	for _, f := range folders {
		s1.Entries = append(s1.Entries, VendorEntry{"path_folder_include_subfolders", folderSlash(os, f)})
	}
	for _, b := range progs {
		s1.Entries = append(s1.Entries, VendorEntry{"path_file_interoperability", b})
	}
	out = append(out, s1)

	// Sophos Central.
	so := Vendor{ID: "sophos", Name: "Sophos Central Endpoint / Intercept X",
		Where: "Sophos Central: Global settings > Global exclusions (or the threat protection policy) > Add exclusion.",
		Notes: "Folder exclusions end with a separator so everything below is included. Process exclusions stop Sophos from treating the agent's file reads as suspicious; exploit mitigation exclusions are not needed."}
	for _, f := range folders {
		so.Entries = append(so.Entries, VendorEntry{"file_or_folder", folderSlash(os, f)})
	}
	for _, b := range progs {
		so.Entries = append(so.Entries, VendorEntry{"process", b})
	}
	out = append(out, so)

	// Trend Micro. On Windows the same exclusions also go into Worry-Free
	// Business Security and the home products (Antivirus+), and the note
	// covers the download itself, which no exclusion here reaches.
	tm := Vendor{ID: "trendmicro", Name: "Trend Micro Apex One / Vision One Endpoint Security",
		Where: "Policy > Real-time scan settings > Scan exclusion (directories and files), and Behavior monitoring > Trusted programs.",
		Notes: "Trusted programs take the full path of each executable."}
	if os == Windows {
		tm.Name = "Trend Micro Apex One / Vision One Endpoint Security / Worry-Free Business Security / Trend Micro Antivirus+"
		tm.Where = "Apex One and Vision One: the agents' policy > Real-time scan settings > Scan exclusion (directories, then files), and Trusted programs. " +
			"Worry-Free Business Security: Devices > the group > Configure policy > Antivirus/Anti-spyware > Exclusions (directories, then files), and Behavior monitoring > Approved programs. " +
			"Trend Micro Antivirus+ on one PC: Settings > Exception lists > Files/Folders (the folders and the programs)."
		tm.Notes = "Folder and file exclusions take full paths; trusted (approved) programs take the full path of each executable, so their own file activity is not scanned or blocked. " +
			"These cover the installed agent, not the download: Trend Micro's machine-learning scan can flag the setup a person downloads (DSSOneSetup.exe, or DSSOneSetup-x64.exe) before it runs. " +
			"Each download carries your workspace's code, so its hash differs from one workspace to another: deploy DataspaceOneAgent-x64.msi through Intune, Configuration Manager or Group Policy instead (one file for every device), " +
			"or allow the hash of the setup you downloaded, and report the detection to Trend Micro as a false positive."
	}
	for _, f := range folders {
		tm.Entries = append(tm.Entries, VendorEntry{"scan_exclusion_directory", f})
	}
	if os == Windows {
		for _, b := range progs {
			tm.Entries = append(tm.Entries, VendorEntry{"scan_exclusion_file", b})
		}
	}
	for _, b := range progs {
		tm.Entries = append(tm.Entries, VendorEntry{"trusted_program", b})
	}
	out = append(out, tm)

	// Symantec Endpoint Protection.
	sy := Vendor{ID: "symantec", Name: "Symantec Endpoint Protection / Broadcom Endpoint Security",
		Where: "Exceptions policy > Add > Windows (or Mac/Linux) exceptions > Folder, and Application to monitor/exclude.",
		Notes: "Folder exceptions with \"Include subfolders\" and Security Risk plus SONAR scan types; Windows paths use the [PROGRAM_FILES] and [COMMON_APPDATA] prefix variables."}
	for _, f := range folders {
		v := f
		if os == Windows {
			v = symantecPath(f)
		}
		sy.Entries = append(sy.Entries, VendorEntry{"folder_include_subfolders", v})
	}
	for _, b := range progs {
		v := b
		if os == Windows {
			v = symantecPath(b)
		}
		sy.Entries = append(sy.Entries, VendorEntry{"application", v})
	}
	out = append(out, sy)

	return out
}

// JSON is one OS's list as indented JSON.
func JSON(os string) ([]byte, error) {
	l, ok := For(os)
	if !ok {
		return nil, fmt.Errorf("avexclusions: unknown OS %q", os)
	}
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
