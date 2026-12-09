package manifest

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The patch record (schema 2): what a package fixes, whether installing it
// restarts the machine, and how it can be undone. These are part of the
// signed manifest, so the approver sees what the bundle's author stated and
// nobody between the acquisition zone and the console can change it.
//
// Schema 1 manifests carry none of them and still verify and validate: the
// signature is over their exact bytes, and the fields are simply absent.
// For them the server shows the recovery the agent would attempt (derived
// from the kind, see DefaultRecovery) and labels it as not declared.
//
// Rule 6 of the PRD, "never assume rollback": a schema 2 package must say
// how it is recovered, even if the answer is "none" or "unknown", and the
// approval screen shows that answer and its limitations before anyone
// approves it.

// SchemaVersionLegacy is the original schema, without the patch record. It is
// still accepted everywhere, and is what an agent older than schema 2
// understands: bundles that must reach such agents (an agent self-upgrade,
// above all) are built with it.
const SchemaVersionLegacy = 1

// Reboot requirement of a package.
const (
	RebootNone    = "none"    // installing never restarts the machine
	RebootMay     = "may"     // the installer may ask for a restart
	RebootAlways  = "always"  // the install completes only after a restart
	RebootUnknown = "unknown" // the source did not say
)

// ValidReboot reports whether r is a reboot requirement value.
func ValidReboot(r string) bool {
	switch r {
	case RebootNone, RebootMay, RebootAlways, RebootUnknown:
		return true
	}
	return false
}

// Recovery methods: how a package, once installed, is undone.
const (
	// RecoveryUninstall: the agent removes the package (msiexec /x, wusa
	// /uninstall, apt/dnf remove, the vendor uninstaller, the folder).
	RecoveryUninstall = "uninstall"
	// RecoveryReinstallPrevious: the previous version is installed again
	// over it (a downgrade); the earlier package must still be available.
	RecoveryReinstallPrevious = "reinstall_previous"
	// RecoveryVendor: only the vendor's own procedure undoes it (a firmware
	// rollback tool, the Windows feature-update rollback window).
	RecoveryVendor = "vendor"
	// RecoveryReimage: only restoring the machine from an image or backup.
	RecoveryReimage = "reimage"
	// RecoveryNone: it cannot be undone.
	RecoveryNone = "none"
	// RecoveryUnknown: the source did not say. Treated as "none" for
	// planning: nothing is assumed.
	RecoveryUnknown = "unknown"
)

// Recovery is the declared way back from an installed package.
type Recovery struct {
	Method string `json:"method"`
	// Limitations is plain text shown to the approver: what the method
	// does not undo, when it fails, what it needs.
	Limitations string `json:"limitations,omitempty"`
}

// ValidRecoveryMethod reports whether m is a recovery method value.
func ValidRecoveryMethod(m string) bool {
	switch m {
	case RecoveryUninstall, RecoveryReinstallPrevious, RecoveryVendor, RecoveryReimage, RecoveryNone, RecoveryUnknown:
		return true
	}
	return false
}

const (
	maxCVEs           = 500
	maxLimitationsLen = 1000
)

var cveIDRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)

// ValidCVE reports whether s is a CVE id in canonical form (CVE-2026-12345).
func ValidCVE(s string) bool { return cveIDRe.MatchString(s) }

// NormalizeCVEs upper-cases, trims, de-duplicates and drops anything that is
// not a CVE id, keeping the first-seen order.
func NormalizeCVEs(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range in {
		c = strings.ToUpper(strings.TrimSpace(c))
		if ValidCVE(c) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// plainText: bounded, valid UTF-8, no control characters but newlines. The
// console renders it as text, never as markup.
func plainText(s string, max int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' {
			return false
		}
	}
	return true
}

// validateRecord checks the schema 2 fields of one package, or their absence
// in schema 1.
func validateRecord(p *Package, schema int, pfx string, add func(string, ...any)) {
	if schema == SchemaVersionLegacy {
		if len(p.CVEs) > 0 || p.Reboot != "" || p.Recovery != nil {
			add("%s: cves, reboot and recovery need schema_version %d", pfx, SchemaVersion)
		}
		return
	}
	if len(p.CVEs) > maxCVEs {
		add("%s: at most %d cves", pfx, maxCVEs)
	}
	seen := map[string]bool{}
	for _, c := range p.CVEs {
		if !ValidCVE(c) {
			add("%s.cves entry %q is not a CVE id (CVE-YYYY-NNNN)", pfx, c)
		} else if seen[c] {
			add("%s.cves entry %q duplicated", pfx, c)
		}
		seen[c] = true
	}
	if !ValidReboot(p.Reboot) {
		add("%s.reboot must be none, may, always or unknown", pfx)
	}
	switch {
	case p.Recovery == nil:
		add("%s.recovery is required (method none or unknown when there is no way back)", pfx)
	case !ValidRecoveryMethod(p.Recovery.Method):
		add("%s.recovery.method must be uninstall, reinstall_previous, vendor, reimage, none or unknown", pfx)
	case !plainText(p.Recovery.Limitations, maxLimitationsLen):
		add("%s.recovery.limitations must be plain text of at most %d characters", pfx, maxLimitationsLen)
	case p.Recovery.Method == RecoveryUninstall && (!p.RollbackSupported() || p.Kind == "pkg" || p.Kind == "agent"):
		// A declaration the agent cannot honour would be the very
		// assumption Rule 6 forbids.
		add("%s.recovery.method uninstall is declared, but the agent cannot uninstall a %s package like this one", pfx, p.Kind)
	}
}

// DefaultReboot is the reboot requirement of a kind when the source says
// nothing: feature upgrades and firmware always restart; for everything else
// it is unknown.
func DefaultReboot(p *Package) string {
	switch p.Kind {
	case KindFeature, KindFirmware:
		return RebootAlways
	}
	return RebootUnknown
}

// DefaultRecovery is the recovery the agent can actually perform for p, with
// the limitations of that method stated. Bundle tools use it when the source
// declares nothing; the server uses it to describe schema 1 packages.
func DefaultRecovery(p *Package) Recovery {
	switch p.Kind {
	case KindNative:
		return nativeRecovery(p.Native)
	case KindFeature:
		return Recovery{Method: RecoveryVendor, Limitations: "Windows keeps the previous version for a limited time (10 days by default) and can go back to it from Settings > Recovery; after that, or once disk cleanup removes it, only a reimage undoes the upgrade. The agent does not roll feature upgrades back."}
	case KindFirmware:
		if p.Firmware != nil && p.Firmware.VendorRecovery {
			return Recovery{Method: RecoveryVendor, Limitations: "Only the vendor's firmware recovery procedure restores the previous firmware. The agent does not roll firmware back."}
		}
		return Recovery{Method: RecoveryReimage, Limitations: "Firmware cannot be rolled back by the agent and no vendor recovery is declared."}
	case KindDriver:
		return Recovery{Method: RecoveryNone, Limitations: "The agent does not roll drivers back; Device Manager's Roll Back Driver may work while the previous driver is still in the driver store."}
	case KindMsix:
		return Recovery{Method: RecoveryNone, Limitations: "The agent does not remove MSIX apps from user profiles."}
	}
	if !p.RollbackSupported() {
		return Recovery{Method: RecoveryNone, Limitations: "The agent cannot uninstall this package (per-user install, or no quiet uninstaller)."}
	}
	switch p.Kind {
	case "msu":
		return Recovery{Method: RecoveryUninstall, Limitations: "wusa /uninstall removes the update. Windows refuses to remove some cumulative updates (their servicing stack part is permanent), and removal needs a restart."}
	case "msi":
		return Recovery{Method: RecoveryUninstall, Limitations: "msiexec /x removes this version; the version it replaced is not put back."}
	case KindExe:
		return Recovery{Method: RecoveryUninstall, Limitations: "The vendor's quiet uninstaller removes the application; the version it replaced is not put back, and settings it migrated may stay migrated."}
	case KindPortable:
		return Recovery{Method: RecoveryUninstall, Limitations: "The agent removes the folder it wrote; files the application created elsewhere stay."}
	case "deb", "rpm", KindApk, KindPacman:
		return Recovery{Method: RecoveryUninstall, Limitations: "The package manager removes the package; the version it replaced is not put back, and removing a library other packages need may be refused."}
	case "pkg":
		return Recovery{Method: RecoveryReinstallPrevious, Limitations: "macOS .pkg installers have no uninstall; deploy the previous version's .pkg over it. Changes made by its install scripts stay."}
	case "agent":
		return Recovery{Method: RecoveryReinstallPrevious, Limitations: "The previous agent version must be installed again from its own bundle."}
	}
	return Recovery{Method: RecoveryUnknown}
}

// DeclaredRecovery is p's recovery and whether the bundle declared it
// (schema 2) or it was derived here (schema 1).
func (p *Package) DeclaredRecovery() (Recovery, bool) {
	if p.Recovery != nil {
		return *p.Recovery, true
	}
	return DefaultRecovery(p), false
}

// FillRecord sets reboot and recovery on a package that has none, from the
// kind's defaults, and normalises its CVE list. Bundle tools call it before
// signing a schema 2 manifest.
func FillRecord(p *Package) {
	p.CVEs = NormalizeCVEs(p.CVEs)
	if p.Reboot == "" {
		p.Reboot = DefaultReboot(p)
	}
	if p.Recovery == nil {
		r := DefaultRecovery(p)
		p.Recovery = &r
	}
}

// StripRecord removes the schema 2 fields, for a schema 1 build.
func StripRecord(p *Package) {
	p.CVEs, p.Reboot, p.Recovery = nil, "", nil
}

func (r Recovery) String() string {
	if r.Limitations == "" {
		return r.Method
	}
	return fmt.Sprintf("%s (%s)", r.Method, r.Limitations)
}
