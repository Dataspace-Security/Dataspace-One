// Package baseline is the configuration baseline model shared by the server
// and the agent (PRD 7.20).
//
// A baseline is a named set of rules for one OS. A rule names a check from
// the fixed catalogue below: the agent knows how to read each one, and for
// some how to change the setting and put it back. The server never sends a
// command, only rule ids and a threshold; an id the agent does not know is
// reported as an error and nothing runs.
//
// Baselines are configuration, never patches (Rule 12). A failing rule is a
// configuration finding with its own compliance view, and its remediation is
// a configuration change an administrator approves for named devices -- not
// a package, not a deployment, not part of patch compliance.
//
// The built-in Level 1 sets are a small subset in the spirit of the CIS
// Level 1 benchmarks for each OS, chosen because each can be read reliably
// without user context. They are not a complete or certified CIS benchmark.
package baseline

import "sort"

// OS names, as devices report them.
const (
	Windows = "windows"
	Linux   = "linux"
	MacOS   = "macos"
)

// Check is one rule the agent can evaluate.
type Check struct {
	ID    string `json:"id"`
	OS    string `json:"os"`
	Title string `json:"title"`
	// Why: what the setting protects against, for the console.
	Why string `json:"why"`
	// Value is the default threshold, ValueLabel what it means ("" when the
	// rule has none); Min and Max bound what a baseline may set.
	Value      int    `json:"value,omitempty"`
	ValueLabel string `json:"value_label,omitempty"`
	Min        int    `json:"min,omitempty"`
	Max        int    `json:"max,omitempty"`
	// Remediable: the agent can change the setting to pass, and RollBack:
	// it can put back the value it found.
	Remediable bool `json:"remediable"`
	RollBack   bool `json:"roll_back"`
	// NoRemediation says why there is none, when Remediable is false.
	NoRemediation string `json:"no_remediation,omitempty"`
	// Level1 puts the check in the built-in Level 1 baseline for its OS.
	Level1 bool `json:"level1"`
}

var catalog = []Check{
	// Windows.
	{ID: "win.firewall.enabled", OS: Windows, Title: "Windows Defender Firewall is on for every profile",
		Why:        "A profile with the firewall off accepts every inbound connection on that network type.",
		Remediable: true, RollBack: true, Level1: true},
	{ID: "win.smbv1.disabled", OS: Windows, Title: "SMBv1 server is disabled",
		Why:        "SMBv1 has no modern protections and carried WannaCry and NotPetya.",
		Remediable: true, RollBack: true, Level1: true},
	{ID: "win.screenlock.timeout", OS: Windows, Title: "The machine locks after inactivity",
		Why:   "An unlocked, unattended session gives anyone at the keyboard the user's access.",
		Value: 900, ValueLabel: "seconds of inactivity, at most", Min: 60, Max: 3600,
		Remediable: true, RollBack: true, Level1: true},
	{ID: "win.password.min_length", OS: Windows, Title: "Local accounts need a password of at least the minimum length",
		Why:   "Short passwords fall to guessing and offline cracking.",
		Value: 14, ValueLabel: "characters, at least", Min: 8, Max: 128,
		Remediable: true, RollBack: true, Level1: true},
	{ID: "win.bitlocker.os_volume", OS: Windows, Title: "The system drive is encrypted with BitLocker",
		Why:           "An unencrypted disk can be read by anyone who takes the machine.",
		NoRemediation: "Turning BitLocker on needs a recovery key held safely first; the agent reports the state only.", Level1: true},
	{ID: "win.autoupdate.enabled", OS: Windows, Title: "Automatic Updates are not turned off by policy",
		Why:        "With Automatic Updates off, Windows does not fetch security updates on its own.",
		Remediable: true, RollBack: true, Level1: true},

	// Linux.
	{ID: "linux.ssh.root_login_disabled", OS: Linux, Title: "SSH does not accept root logins",
		Why:        "Root logins over SSH make the most powerful account a remote target and leave no named user in the logs.",
		Remediable: true, RollBack: true, Level1: true},
	{ID: "linux.firewall.enabled", OS: Linux, Title: "A host firewall is active (ufw, firewalld or nftables rules)",
		Why:           "Without a host firewall every listening service is reachable from the network.",
		NoRemediation: "Turning a firewall on remotely can cut off the access used to manage the machine; the agent reports the state only."},
	{ID: "linux.password.min_length", OS: Linux, Title: "pam_pwquality requires a minimum password length",
		Why:   "Short passwords fall to guessing and offline cracking.",
		Value: 14, ValueLabel: "characters, at least", Min: 8, Max: 128,
		Remediable: true, RollBack: true, Level1: true},
	{ID: "linux.disk.encryption", OS: Linux, Title: "The root file system is on an encrypted (dm-crypt) volume",
		Why:           "An unencrypted disk can be read by anyone who takes the machine.",
		NoRemediation: "Encrypting an existing root file system needs a reinstall or an offline conversion; the agent reports the state only.", Level1: true},
	{ID: "linux.autoupdate.enabled", OS: Linux, Title: "Automatic security updates are on (unattended-upgrades or dnf-automatic)",
		Why:        "Without automatic updates a machine nobody logs into stays unpatched.",
		Remediable: true, RollBack: true, Level1: true},

	// macOS.
	{ID: "mac.firewall.enabled", OS: MacOS, Title: "The macOS application firewall is on",
		Why:        "With the firewall off every listening service is reachable from the network.",
		Remediable: true, RollBack: true, Level1: true},
	{ID: "mac.gatekeeper.enabled", OS: MacOS, Title: "Gatekeeper is on",
		Why:        "Gatekeeper refuses unsigned and unnotarised software.",
		Remediable: true, RollBack: true, Level1: true},
	{ID: "mac.filevault.enabled", OS: MacOS, Title: "FileVault is on",
		Why:           "An unencrypted disk can be read by anyone who takes the machine.",
		NoRemediation: "Turning FileVault on needs a user's credentials and a recovery key held safely; the agent reports the state only.", Level1: true},
	{ID: "mac.autoupdate.enabled", OS: MacOS, Title: "Software Update checks automatically",
		Why:        "Without automatic checks the Mac does not learn of security updates.",
		Remediable: true, RollBack: true, Level1: true},
	{ID: "mac.ssh.root_login_disabled", OS: MacOS, Title: "SSH does not accept root logins",
		Why:           "Root logins over SSH make the most powerful account a remote target.",
		NoRemediation: "macOS manages sshd's configuration; the agent reports the state only.", Level1: true},
}

var byID = func() map[string]Check {
	m := make(map[string]Check, len(catalog))
	for _, c := range catalog {
		m[c.ID] = c
	}
	return m
}()

// Catalog lists every check, by OS then id.
func Catalog() []Check {
	out := append([]Check(nil), catalog...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].OS != out[j].OS {
			return out[i].OS < out[j].OS
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Lookup finds a check by id.
func Lookup(id string) (Check, bool) {
	c, ok := byID[id]
	return c, ok
}

// Rule is one rule of a baseline: a check and its threshold.
type Rule struct {
	ID    string `json:"id"`
	Value int    `json:"value,omitempty"`
}

// Level1 is the built-in Level 1 baseline for an OS.
func Level1(os string) []Rule {
	var out []Rule
	for _, c := range Catalog() {
		if c.OS == os && c.Level1 {
			out = append(out, Rule{ID: c.ID, Value: c.Value})
		}
	}
	return out
}

// ValueFor is the threshold to use: the rule's, clamped, or the default.
func (c Check) ValueFor(v int) int {
	if c.ValueLabel == "" {
		return 0
	}
	if v == 0 {
		return c.Value
	}
	if v < c.Min {
		return c.Min
	}
	if v > c.Max {
		return c.Max
	}
	return v
}
