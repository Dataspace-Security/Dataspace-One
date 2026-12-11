package agentversion

import "regexp"

// The installer packages an agent update may be delivered as, for an agent
// that a package was used to install: the platform's own installer then puts
// the new version in place, so its records (dpkg/rpm database, Programs and
// Features, pkgutil receipts) stay true and every file the package ships
// (browser host, session helper, unit) moves with the agent.
const (
	PackageDeb = "deb"
	PackageRPM = "rpm"
	PackageMSI = "msi"
	PackagePkg = "pkg"
)

// Package is what an installer package's file name says about it.
type Package struct {
	Kind string
	// GOOS and GOARCH are Go's names; GOARCH is "" for a universal package
	// (the macOS .pkg).
	GOOS, GOARCH string
	// Version is the version in the name, "" when the name carries none
	// (the MSI, whose name is the same for every release).
	Version string
}

// The names the build gives packages (scripts/build-linux-packages.sh,
// scripts/build-msi.sh via the workflows, scripts/build-macos-pkg.sh). The
// same patterns as internal/installers, which lists them for the console.
var (
	pkgDebRe = regexp.MustCompile(`^dssone-agent_([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+_(amd64|arm64)\.deb$`)
	pkgRPMRe = regexp.MustCompile(`^dssone-agent-([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+\.(x86_64|aarch64)\.rpm$`)
	pkgMSIRe = regexp.MustCompile(`^DataspaceOneAgent-(x64|arm64)\.msi$`)
	pkgPkgRe = regexp.MustCompile(`^DataspaceOneAgent-([0-9]+\.[0-9]+\.[0-9]+)\.pkg$`)
)

// ParsePackage reads an installer package's file name; ok is false for any
// other name.
func ParsePackage(name string) (Package, bool) {
	if m := pkgDebRe.FindStringSubmatch(name); m != nil {
		return Package{Kind: PackageDeb, GOOS: "linux", GOARCH: m[2], Version: m[1]}, true
	}
	if m := pkgRPMRe.FindStringSubmatch(name); m != nil {
		arch := map[string]string{"x86_64": "amd64", "aarch64": "arm64"}[m[2]]
		return Package{Kind: PackageRPM, GOOS: "linux", GOARCH: arch, Version: m[1]}, true
	}
	if m := pkgMSIRe.FindStringSubmatch(name); m != nil {
		arch := map[string]string{"x64": "amd64", "arm64": "arm64"}[m[1]]
		return Package{Kind: PackageMSI, GOOS: "windows", GOARCH: arch}, true
	}
	if m := pkgPkgRe.FindStringSubmatch(name); m != nil {
		return Package{Kind: PackagePkg, GOOS: "darwin", Version: m[1]}, true
	}
	return Package{}, false
}

// ReleasePackage reports whether name is an installer package that belongs to
// release version: a package whose name carries a version must carry this
// one, so a stray older .deb left in a release directory is never offered as
// the new version.
func ReleasePackage(name, version string) bool {
	p, ok := ParsePackage(name)
	if !ok {
		return false
	}
	if p.Version == "" {
		return true
	}
	c, ok := Compare(p.Version, version)
	return ok && c == 0
}

// ChoosePackage picks, from a release's files (name to SHA-256), the package
// of kind for goarch and version. "" when the release has none: the caller
// decides whether that means "no update" (a deb or rpm install) or "take the
// plain binary" (an MSI or pkg install, which can still swap it).
func ChoosePackage(files map[string]string, kind, goarch, version string) string {
	best := ""
	for name := range files {
		p, ok := ParsePackage(name)
		if !ok || p.Kind != kind {
			continue
		}
		if p.GOARCH != "" && p.GOARCH != goarch {
			continue
		}
		if p.Version != "" {
			if c, ok := Compare(p.Version, version); !ok || c != 0 {
				continue
			}
		}
		// Deterministic when a release somehow lists two (two package
		// revisions, -1 and -2): the later name sorts last.
		if best == "" || name > best {
			best = name
		}
	}
	return best
}
