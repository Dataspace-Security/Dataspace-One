package patch

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// Verification by inventory/evidence (ported from internal/patch/store
// presence.go, windows.go, exe.go, formats.go, safety.go). The question every
// caller shares is "what does package p mean for endpoint e?", answered from
// the endpoint's reported inventory. An install the inventory never confirms is
// not a success: it counts as a failure for the auto-pause threshold, which is
// the tamper/verification check the rollout engine relies on.
//
// One simplification from the SQLite original: application-name matching here
// is exact (case-insensitive) rather than going through the update-intelligence
// normaliser (intel.Normalize). The normaliser, and the acquisition/update
// intelligence it belongs to, are deferred to a later phase; exact-name
// matching preserves the per-architecture and per-version safety that
// verification depends on, and never counts a different app as proof.

// OSFacts is what verification needs about a Windows endpoint besides
// inventory: the build and its revision (UBR), and the architecture/edition
// used to resolve a KB's revision.
type OSFacts struct {
	Build, UBR int
	Arch       string
	Server     bool
}

var ubrRe = regexp.MustCompile(`\((\d{4,6})\.(\d+)\)`)

// osFacts parses the UBR out of an os_version like "Windows 11 Pro (26300.9711)".
func osFacts(osVersion string, build int) OSFacts {
	f := OSFacts{Build: build}
	if m := ubrRe.FindStringSubmatch(osVersion); m != nil {
		if b, _ := strconv.Atoi(m[1]); b == build || build == 0 {
			f.UBR, _ = strconv.Atoi(m[2])
		}
	}
	f.Server = strings.Contains(strings.ToLower(osVersion), "server")
	return f
}

// VersionAtLeast compares dotted versions numerically segment by segment.
// Non-numeric suffixes are compared as strings when numeric parts are equal.
func VersionAtLeast(have, want string) bool {
	have = strings.TrimPrefix(strings.TrimPrefix(have, "v"), "V")
	want = strings.TrimPrefix(strings.TrimPrefix(want, "v"), "V")
	split := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool {
			return r == '.' || r == '-' || r == '+' || r == '~' || r == ':'
		})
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

// RollbackUnsupported returns why a package cannot be rolled back, or "".
func RollbackUnsupported(p Package) string {
	// Rule 6: when the signed manifest declares how the package is
	// recovered and that is not an uninstall, a rollback deployment is not
	// offered, whatever the agent could technically attempt.
	if p.RecoveryDeclared && p.Recovery.Method != manifest.RecoveryUninstall {
		return "the bundle declares recovery " + strings.ReplaceAll(p.Recovery.Method, "_", " ") + ", not an uninstall"
	}
	switch p.Kind {
	case "msu":
		if p.KB == "" {
			return "the package has no KB number"
		}
	case "msi":
		if p.ProductCode == "" {
			return "the package has no MSI product code"
		}
	case "deb", "rpm", manifest.KindApk, manifest.KindPacman:
		if p.PackageName == "" {
			return "the package has no package name"
		}
	case manifest.KindExe:
		if perUserExe(p) {
			return "rollback not supported for per-user installers (each user removes the app in Apps & features)"
		}
		if p.Exe == nil || !p.Exe.Uninstall.QuietUninstall {
			return "rollback not supported for this installer (no silent uninstall)"
		}
	case manifest.KindPortable:
		if p.Portable == nil {
			return "the package has no portable block"
		}
	case manifest.KindMsix:
		return "rollback not supported for MSIX packages (remove with Remove-AppxProvisionedPackage and Remove-AppxPackage)"
	case "pkg":
		return "macOS .pkg installers have no uninstall; deploy the previous version's .pkg instead"
	case "agent":
		return "the agent cannot be rolled back by a deployment; reinstall the previous agent version"
	case manifest.KindDriver:
		return "a driver added with pnputil is not removed by a deployment"
	case manifest.KindFirmware:
		return "firmware is applied by the vendor command and is not rolled back by this agent"
	case manifest.KindFeature:
		return "a Windows feature upgrade is not rolled back by a deployment; deploy the previous build's setup instead"
	case manifest.KindNative:
		return "a native-source install is not rolled back by a deployment; pin the previous version as a new native package"
	default:
		return "unknown package kind " + p.Kind
	}
	return ""
}

// evidenceLine renders the inventory line that proved an install.
func evidenceLine(it InventoryItem) string {
	s := it.Kind + " " + it.ID
	if it.Name != "" && it.Name != it.ID {
		s += " \"" + it.Name + "\""
	}
	if it.Version != "" {
		s += " " + it.Version
	}
	if it.Scope != "" {
		s += " (" + it.Scope + ")"
	}
	return s
}

// presentIn reports whether inventory shows p (or a superseding KB, or a
// same-or-newer version) installed, without the OS revision path.
func presentIn(inv []InventoryItem, p Package, sup map[string]bool) (bool, string) {
	ok, why, _ := presentOn(inv, OSFacts{}, p, sup)
	return ok, why
}

// presentOn is presentIn plus the endpoint's OS revision, and returns the
// evidence: the matching inventory line, or the OS revision for a Windows
// cumulative update verified by build revision. Windows app packages (MSI,
// EXE, portable, MSIX) are decided from every copy of their app (appPresentOn).
func presentOn(inv []InventoryItem, os OSFacts, p Package, sup map[string]bool) (bool, string, string) {
	if windowsAppKind(p.Kind) {
		return appPresentOn(inv, p)
	}
	if p.Kind == manifest.KindDriver {
		return driverPresentOn(inv, p)
	}
	if p.Kind == manifest.KindNative {
		return nativePresentOn(inv, p)
	}
	for _, it := range inv {
		switch {
		case p.Kind == "agent" && it.Kind == "agent" && VersionAtLeast(it.Version, p.Version):
			return true, "agent version " + it.Version, evidenceLine(it)
		case p.Kind == "pkg" && it.Kind == "app" && it.ID == p.PackageName && VersionAtLeast(it.Version, p.Version):
			return true, "inventory shows app " + it.Name + " " + it.Version, evidenceLine(it)
		case (manifest.IsLinuxPackage(p.Kind) || p.Kind == "pkg") && it.Kind == "pkg" && it.ID == p.PackageName && VersionAtLeast(it.Version, p.Version):
			return true, "inventory shows " + p.PackageName + " " + it.Version, evidenceLine(it)
		case it.Kind == "kb" && p.KB != "" && strings.EqualFold(it.ID, p.KB):
			return true, "inventory shows " + p.KB, evidenceLine(it)
		case it.Kind == "kb" && sup[strings.ToUpper(it.ID)]:
			return true, "inventory shows superseding " + it.ID, evidenceLine(it)
		case it.Kind == "product" && p.ProductCode != "" && strings.EqualFold(it.ID, p.ProductCode) &&
			(p.Version == "" || it.Version == "" || VersionAtLeast(it.Version, p.Version)):
			return true, "inventory shows product " + p.ProductCode, evidenceLine(it)
		// P3: a driver or firmware is present only at the package's version
		// or later. The ID alone matches an older copy too, and a package
		// with no version cannot be proven.
		case p.Kind == manifest.KindDriver && p.Driver != nil && it.Kind == "driver" && strings.EqualFold(it.ID, p.Driver.InfName) && channelVersionOK(it, p):
			return true, "inventory shows driver " + p.Driver.InfName + " " + it.Version, evidenceLine(it)
		case p.Kind == manifest.KindFirmware && p.Firmware != nil && it.Kind == "firmware" && strings.EqualFold(it.ID, p.Firmware.DetectID) && channelVersionOK(it, p):
			return true, "inventory shows firmware " + p.Firmware.DetectID + " " + it.Version, evidenceLine(it)
		// The feature item's version is the build revision (UBR): an older
		// revision of the target build is not the upgrade.
		case p.Kind == manifest.KindFeature && p.Feature != nil && it.Kind == "feature" && it.ID == fmt.Sprint(p.Feature.TargetBuild) &&
			(p.Feature.TargetUBR == 0 || VersionAtLeast(it.Version, fmt.Sprint(p.Feature.TargetUBR))):
			return true, "inventory shows feature build " + it.ID, evidenceLine(it)
		}
	}
	if p.Kind == manifest.KindFeature && featureReached(os, p.Feature) {
		rev := fmt.Sprintf("%d.%d", os.Build, os.UBR)
		return true, fmt.Sprintf("Windows reports build %s, at or past %d.%d", rev, p.Feature.TargetBuild, p.Feature.TargetUBR), "os_version build " + rev
	}
	if p.Kind == "msu" && os.UBR > 0 {
		if want := kbUBR(p, os); want > 0 && os.UBR >= want {
			rev := fmt.Sprintf("%d.%d", os.Build, os.UBR)
			return true, fmt.Sprintf("Windows reports build %s, at or past %d.%d (%s)", rev, os.Build, want, p.KB), "os_version build " + rev
		}
	}
	return false, "", ""
}

// channelVersionOK: P3, a driver or firmware inventory line is at p's
// version or later. Both versions must be known.
func channelVersionOK(it InventoryItem, p Package) bool {
	return p.Version != "" && it.Version != "" && VersionAtLeast(it.Version, p.Version)
}

// windowsAppKind: Windows app packages, decided from every copy of the app.
func windowsAppKind(kind string) bool {
	return kind == "msi" || kind == manifest.KindExe || kind == manifest.KindPortable || kind == manifest.KindMsix
}

// appPresentOn: Windows app package p is present when some copy of its app
// proves the version and no copy with a known version is older.
func appPresentOn(inv []InventoryItem, p Package) (bool, string, string) {
	var proof *InventoryItem
	for i, it := range inv {
		if !presenceCopy(p, it) {
			continue
		}
		if copyCurrent(p, it) {
			if proof == nil {
				proof = &inv[i]
			}
			continue
		}
		if it.Version != "" {
			return false, "", "" // an older copy: the package is still needed
		}
	}
	if proof == nil {
		return false, "", ""
	}
	why := "inventory shows " + firstNonEmpty(proof.Name, proof.ID) + " " + proof.Version
	if msiCodeMatch(p, *proof) && (proof.Version == "" || p.Version == "") {
		why = "inventory shows product " + p.ProductCode
	}
	return true, why, evidenceLine(*proof)
}

// presenceCopy: it is a copy of p's app that decides presence.
func presenceCopy(p Package, it InventoryItem) bool {
	switch p.Kind {
	case "msi":
		if it.Scope == "user" {
			return false
		}
		return msiCodeMatch(p, it) || (p.Version != "" && p.PackageName != "" && msiAppMatch(Package{Kind: "msi", PackageName: p.PackageName}, it))
	case manifest.KindExe:
		return exeAppMatch(p, it)
	case manifest.KindPortable, manifest.KindMsix:
		return formatAppMatch(p, it)
	}
	return false
}

// copyCurrent: copy it of p's app is at p's version or later.
func copyCurrent(p Package, it InventoryItem) bool {
	switch p.Kind {
	case "msi":
		if msiCodeMatch(p, it) && (p.Version == "" || it.Version == "" || VersionAtLeast(it.Version, p.Version)) {
			return true
		}
		return p.Version != "" && it.Version != "" && VersionAtLeast(it.Version, p.Version)
	case manifest.KindExe:
		return exePresent(p, it)
	}
	return formatPresent(p, it)
}

// --- application matching -------------------------------------------------

var exeArchTagRe = regexp.MustCompile(`(?i)\b(x64|x86|amd64|arm64|64-bit|32-bit|ia64)\b`)

// exeArchTag is the architecture an app name mentions ("" if none).
func exeArchTag(name string) string {
	m := exeArchTagRe.FindString(name)
	switch strings.ToLower(m) {
	case "x64", "amd64", "64-bit":
		return "x64"
	case "x86", "32-bit":
		return "x86"
	}
	return strings.ToLower(m)
}

// archCompatible: a name that mentions an architecture only matches a name
// that mentions the same one or none.
func archCompatible(a, b string) bool {
	ta, tb := exeArchTag(a), exeArchTag(b)
	return ta == tb || ta == "" || tb == ""
}

// itemArchCompatible is archCompatible for an inventory item and a package
// name, using the item's registry view when its name mentions no architecture.
func itemArchCompatible(it InventoryItem, name string) bool {
	if !archCompatible(it.Name, name) {
		return false
	}
	pt := exeArchTag(name)
	if pt == "" || exeArchTag(it.Name) != "" {
		return true
	}
	switch it.View {
	case "32":
		return pt == "x86"
	case "64":
		return pt != "x86"
	}
	return true
}

// sameAppName: exact (case-insensitive) display-name match. The SQLite
// original also accepted an intel-normalised match; that nuance is deferred
// with the acquisition/update-intelligence phase.
func sameAppName(installed, packageName string) bool {
	return strings.EqualFold(strings.TrimSpace(installed), strings.TrimSpace(packageName))
}

func exeDetect(p Package) manifest.ExeDetect { return manifest.DetectFor(p.Exe, p.PackageName) }

func perUserExe(p Package) bool {
	return p.Kind == manifest.KindExe && p.Exe != nil && p.Exe.Scope == manifest.ExeScopeUser
}

// exeAppMatch: inventory item it is the app EXE package p installs.
func exeAppMatch(p Package, it InventoryItem) bool {
	if p.Kind != manifest.KindExe || it.Kind != "product" || (it.Scope == "user") != perUserExe(p) {
		return false
	}
	d := exeDetect(p)
	if d.ProductCode != "" && strings.EqualFold(it.ID, d.ProductCode) {
		return strings.TrimSpace(it.Name) == "" || strings.TrimSpace(d.DisplayName) == "" || itemArchCompatible(it, d.DisplayName)
	}
	if strings.TrimSpace(d.DisplayName) == "" || strings.TrimSpace(it.Name) == "" {
		return false
	}
	return sameAppName(it.Name, d.DisplayName) && itemArchCompatible(it, d.DisplayName)
}

func exeWantVersion(p Package) string {
	if d := exeDetect(p); d.DisplayVersion != "" {
		return d.DisplayVersion
	}
	return p.Version
}

func exePresent(p Package, it InventoryItem) bool {
	want := exeWantVersion(p)
	return exeAppMatch(p, it) && want != "" && it.Version != "" && VersionAtLeast(it.Version, want)
}

func msiCodeMatch(p Package, it InventoryItem) bool {
	if p.Kind != "msi" || it.Kind != "product" || it.Scope == "user" {
		return false
	}
	if p.ProductCode != "" && strings.EqualFold(it.ID, p.ProductCode) {
		return true
	}
	// A later MSI of the same product gets a new ProductCode and keeps the
	// UpgradeCode. Both sides must carry it; an older agent that omits the
	// field still matches by ProductCode above.
	return p.UpgradeCode != "" && it.UpgradeCode != "" && strings.EqualFold(it.UpgradeCode, p.UpgradeCode)
}

func msiAppMatch(p Package, it InventoryItem) bool {
	if p.Kind != "msi" || it.Kind != "product" {
		return false
	}
	if p.ProductCode != "" && strings.EqualFold(it.ID, p.ProductCode) {
		return true
	}
	return p.PackageName != "" && strings.TrimSpace(it.Name) != "" && sameAppName(it.Name, p.PackageName) && itemArchCompatible(it, p.PackageName)
}

func portableMatch(p Package, it InventoryItem) bool {
	if p.Kind != manifest.KindPortable || p.Portable == nil || it.Kind != "product" || it.Scope == "user" {
		return false
	}
	if strings.EqualFold(it.ID, p.Portable.ARPKey) {
		return true
	}
	n := p.Portable.DisplayName
	return strings.TrimSpace(it.Name) != "" && sameAppName(it.Name, n) && itemArchCompatible(it, n)
}

func portableWantVersion(p Package) string {
	if p.Portable != nil && p.Portable.DisplayVersion != "" {
		return p.Portable.DisplayVersion
	}
	return p.Version
}

func msixMatch(p Package, it InventoryItem) bool {
	return p.Kind == manifest.KindMsix && p.Msix != nil && it.Kind == "appx" && it.Scope != "user" && strings.EqualFold(it.ID, p.Msix.PackageFamilyName)
}

func msixWantVersion(p Package) string {
	if p.Msix != nil && p.Msix.Version != "" {
		return p.Msix.Version
	}
	return p.Version
}

func formatAppMatch(p Package, it InventoryItem) bool {
	return portableMatch(p, it) || msixMatch(p, it)
}

func formatWantVersion(p Package) string {
	if p.Kind == manifest.KindMsix {
		return msixWantVersion(p)
	}
	return portableWantVersion(p)
}

func formatPresent(p Package, it InventoryItem) bool {
	want := formatWantVersion(p)
	return formatAppMatch(p, it) && want != "" && it.Version != "" && VersionAtLeast(it.Version, want)
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// --- Windows build revision -----------------------------------------------

var checkpointUBR = map[string]map[int]int{
	"KB5043080": {26100: 1742, 26200: 1742},
}

// titleUBR is the revision a catalog title names for build, 0 if none.
func titleUBR(title string, build int) int {
	for _, m := range ubrRe.FindAllStringSubmatch(title, -1) {
		if b, _ := strconv.Atoi(m[1]); b == build {
			u, _ := strconv.Atoi(m[2])
			return u
		}
	}
	return 0
}

// kbUBR is the revision a Windows cumulative update brings the build to, 0 when
// unknown: the package's expected_ubr (for its min_build), the known checkpoint
// updates, then the catalog title. The update-intelligence hint the SQLite
// store consulted after these is deferred with the acquisition phase.
//
// A zero result is intentional. When this build's UBR is newer than the table,
// the "already at this revision" shortcut is skipped and the device counts as
// missing until inventory names the KB or a superseding one. That over-reports
// missing on a build the table has not caught up with; it does not report a
// missing patch as installed. Refreshing the checkpoint table is how the
// shortcut comes back. Inventing a UBR that is not in the table is not.

// featureReached reports whether the device's Windows build is already
// the feature upgrade's target, or newer. A target UBR of 0 means any
// revision of that build counts.
func featureReached(os OSFacts, f *manifest.FeatureUpgrade) bool {
	if f == nil || os.Build <= 0 {
		return false
	}
	if os.Build > f.TargetBuild {
		return true
	}
	return os.Build == f.TargetBuild && (f.TargetUBR == 0 || os.UBR >= f.TargetUBR)
}

func kbUBR(p Package, os OSFacts) int {
	if os.Build <= 0 || p.KB == "" {
		return 0
	}
	if p.ExpectedUBR > 0 && p.Applicability.MinBuild > 0 && os.Build == p.Applicability.MinBuild {
		return p.ExpectedUBR
	}
	if u := checkpointUBR[strings.ToUpper(p.KB)][os.Build]; u > 0 {
		return u
	}
	return titleUBR(p.Title, os.Build)
}

// applicable reports whether package p applies to endpoint e and, if not, why.
func applicable(p Package, e Endpoint) (bool, string) {
	a := p.Applicability
	if !strings.EqualFold(e.OS, a.OS) {
		return false, fmt.Sprintf("os %s != %s", e.OS, a.OS)
	}
	if a.Arch != "any" && a.Arch != e.Arch {
		return false, fmt.Sprintf("arch %s != %s", e.Arch, a.Arch)
	}
	if a.MinBuild > 0 && e.Build < a.MinBuild {
		return false, fmt.Sprintf("build %d < %d", e.Build, a.MinBuild)
	}
	if a.MaxBuild > 0 && e.Build > a.MaxBuild {
		return false, fmt.Sprintf("build %d > %d", e.Build, a.MaxBuild)
	}
	if len(a.Editions) > 0 && e.Edition != "" {
		ok := false
		for _, ed := range a.Editions {
			if strings.EqualFold(ed, e.Edition) {
				ok = true
			}
		}
		if !ok {
			return false, fmt.Sprintf("edition %s not in %v", e.Edition, a.Editions)
		}
	}
	return true, ""
}

// driverPresentOn: a driver is present when some device on the machine runs
// p's INF at p's version or later and none still runs an older version of
// it. One INF can bind several devices; pnputil updates every device it
// matches, so an older copy left behind means the install did not take.
func driverPresentOn(inv []InventoryItem, p Package) (bool, string, string) {
	if p.Driver == nil {
		return false, "", ""
	}
	var proof *InventoryItem
	for i, it := range inv {
		if it.Kind != "driver" || !strings.EqualFold(it.ID, p.Driver.InfName) {
			continue
		}
		if !channelVersionOK(it, p) {
			return false, "", ""
		}
		if proof == nil {
			proof = &inv[i]
		}
	}
	if proof == nil {
		return false, "", ""
	}
	return true, "inventory shows driver " + p.Driver.InfName + " " + proof.Version, evidenceLine(*proof)
}
