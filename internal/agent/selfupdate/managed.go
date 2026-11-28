package selfupdate

import (
	"bufio"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// The deb and rpm install the agent at /usr/bin/dssone-agent and run it
// under a unit with ProtectSystem=strict (deploy/linux), so the one place
// the service may write is its data directory. A swap there cannot work:
// staging the new binary beside the old one fails, every heartbeat, and the
// device would be reported as a failed update -- enough of them halt a
// rollout that is fine everywhere else. And it should not work: the package
// manager owns that file, and an agent that replaced it would leave dpkg or
// rpm verifying against bytes it never installed. Such a device reports
// protocol.UpdateManaged instead and takes new versions from the package
// repository.

// managedDirs are where only a package manager puts a system binary.
// /usr/local is deliberately not here: it is where an administrator puts a
// program by hand.
var managedDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}

// dpkgInfoDir is where dpkg lists every file a package installed. A
// variable so a test can point it elsewhere.
var dpkgInfoDir = "/var/lib/dpkg/info"

// dpkgPackage is the package the deb installs (deploy/linux/nfpm.yaml).
const dpkgPackage = "dssone-agent"

// PackageManaged reports whether exe was installed by the system's package
// manager, which then also updates it. Linux only: the Windows MSI and the
// macOS package install where the agent can replace its own binary.
//
// Cheap on purpose: a directory check, and a read of dpkg's file list for
// the agent's own package. rpm's database is not read; an rpm installs to
// /usr/bin, which the directory check already covers.
func PackageManaged(goos, exe string) bool {
	if goos != "linux" || exe == "" {
		return false
	}
	exe = filepath.Clean(exe)
	if InManagedDir(exe) {
		return true
	}
	return dpkgOwns(exe)
}

// InManagedDir reports whether a Linux exe path is in a directory only a
// package manager puts system binaries in. Pure, with slash-separated paths
// whatever the host, so the systemd unit renderer can use it (a unit for
// /usr/bin/dssone-agent leaves /usr/bin read-only) and its tests agree on
// every developer's machine.
func InManagedDir(exe string) bool {
	dir := path.Dir(path.Clean(exe))
	for _, d := range managedDirs {
		if dir == d {
			return true
		}
	}
	return false
}

// dpkgOwns reports whether dpkg's list for the agent's package names path.
func dpkgOwns(path string) bool {
	f, err := os.Open(filepath.Join(dpkgInfoDir, dpkgPackage+".list"))
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == path {
			return true
		}
	}
	return false
}
