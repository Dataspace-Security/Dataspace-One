package patch

import "strings"

// CatalogueMethods is how a catalogue row is found, installed, and checked.
// Recovery is "none" when this agent does not keep a copy to put back.
// An empty Verify means the row cannot be approved.
type CatalogueMethods struct {
	Discovery string `json:"discovery"`
	Deploy    string `json:"deploy"`
	Verify    string `json:"verify"`
	Recovery  string `json:"recovery"`
}

// catalogueMethods is set for a driver or a runtime the inventory can
// already read. BIOS, motherboard firmware and GPU firmware are not rows.
func catalogueMethods(p Package) (CatalogueMethods, bool) {
	if firmwareExcluded(p) {
		return CatalogueMethods{}, false
	}
	if strings.EqualFold(p.Kind, "driver") {
		return CatalogueMethods{
			Discovery: "The agent records the INF name when it installs the driver. It does not list the driver store on its own.",
			Deploy:    "pnputil /add-driver /install",
			Verify:    "The inventory item of kind driver has the same INF name. The installer's exit code is not the check.",
			Recovery:  "none",
		}, true
	}
	if runtimeName(p) != "" {
		return CatalogueMethods{
			Discovery: "Windows uninstall registry (DisplayName and DisplayVersion), or the Linux package list (dpkg or rpm name and version).",
			Deploy:    "The package's own installer: msi, exe, deb, or rpm.",
			Verify:    "Read the installed version back from that same inventory. The installer's exit code is not the check.",
			Recovery:  "none",
		}, true
	}
	return CatalogueMethods{}, false
}

func runtimeName(p Package) string {
	s := strings.ToLower(p.Title + " " + p.PackageName + " " + p.ProductCode)
	switch {
	case strings.Contains(s, ".net") || strings.Contains(s, "dotnet"):
		return ".NET runtime"
	case strings.Contains(s, "openjdk") || strings.Contains(s, "jre") || strings.Contains(s, "jdk"):
		return "Java runtime"
	case strings.Contains(s, "visual c++") || strings.Contains(s, "vc_redist"):
		return "Visual C++ runtime"
	case strings.Contains(s, "python"):
		return "Python runtime"
	case strings.Contains(s, "node.js") || strings.Contains(s, "nodejs"):
		return "Node.js runtime"
	default:
		return ""
	}
}

// firmwareExcluded reports a title this item does not catalogue: BIOS,
// motherboard firmware, or GPU firmware. A driver INF is not one of these.
func firmwareExcluded(p Package) bool {
	s := strings.ToLower(p.Title + " " + p.Kind + " " + p.PackageName)
	for _, w := range []string{"bios", "uefi", "motherboard", "gpu firmware", "graphics firmware"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// refuseCatalogue blocks approval of a row this catalogue does not verify.
func refuseCatalogue(p Package) error {
	if firmwareExcluded(p) {
		return errf(ErrInvalid, "BIOS, motherboard firmware and GPU firmware are not catalogue rows")
	}
	if m, ok := catalogueMethods(p); ok && m.Verify == "" {
		return errf(ErrInvalid, "approval needs a verification method")
	}
	return nil
}
