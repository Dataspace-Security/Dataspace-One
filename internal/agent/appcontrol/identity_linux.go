//go:build linux

package appcontrol

import (
	"context"
	"os/exec"
)

// lookupIdentity names the package that owns exe, and its vendor (RPM) or
// maintainer (Debian). Linux executables are not code-signed the way
// Windows and macOS ones are; "who published it" is the package manager's
// record, which says which package installed the file, not where that
// package was downloaded from (dpkg does not keep the origin repository).
func lookupIdentity(exe string) Identity {
	ctx, cancel := context.WithTimeout(context.Background(), identityTimeout)
	defer cancel()
	if p, err := exec.LookPath("dpkg-query"); err == nil {
		out, _ := exec.CommandContext(ctx, p, "-S", exe).Output() // #nosec G204 -- dpkg-query with the executable path as one argument, no shell
		if pkg := ParseDpkgSearch(string(out)); pkg != "" {
			m, _ := exec.CommandContext(ctx, p, "-W", "-f", "${Maintainer}", pkg).Output() // #nosec G204 -- package name from dpkg's own answer
			return Identity{Package: pkg, Publisher: MaintainerName(string(m))}
		}
	}
	if p, err := exec.LookPath("rpm"); err == nil {
		out, _ := exec.CommandContext(ctx, p, "-qf", "--qf", "%{NAME}\t%{VENDOR}\n", exe).Output() // #nosec G204 -- rpm query with the executable path as one argument
		if pkg, vendor := ParseRPMOwner(string(out)); pkg != "" {
			return Identity{Package: pkg, Publisher: vendor}
		}
	}
	return Identity{}
}
