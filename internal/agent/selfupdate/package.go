package selfupdate

// An agent that a package installed (the .deb or .rpm on Linux, the MSI on
// Windows, the .pkg on macOS) takes a new version the way it was installed:
//
//  1. The offer is verified exactly as for a binary (verify.go). The signed
//     descriptor lists the release's packages with their SHA-256 beside the
//     binaries, and agentversion.ChoosePackage picks this machine's.
//  2. The package is downloaded into the data directory and checked against
//     that SHA-256 (the same download as a binary's). Bytes that do not match
//     are deleted and never reach an installer.
//  3. A pending record is written, then the platform's installer is started
//     outside the agent's own service, because the installer stops and
//     restarts that service: a transient systemd unit (systemd-run), a
//     detached msiexec, or a one-shot launchd job. Each writes the
//     installer's exit status to a result file in the data directory.
//  4. The package's own scripts restart the agent (deb/rpm postinst `try-
//     restart`, the MSI's StopServices and `install`, the pkg postinstall),
//     and the new version confirms itself as a swapped binary does
//     (startup.go). An installer that fails leaves the old agent running:
//     it reads the result, reports "failed" with the installer's reason, and
//     holds that offer for retryAfterFailure, also across a restart.
//
// Nothing here runs a program from the data directory: the installers are
// the system's own (/usr/bin, %SystemRoot%\System32, /usr/sbin), which the
// Linux app gate never asks about (verdict/execignore_linux.go).

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
)

// SystemPackage reports whether kind is a package whose files the agent must
// never replace itself: the deb and rpm, whose package manager verifies the
// files it installed and whose unit keeps /usr/bin read-only. An MSI or pkg
// install can still swap its binary when a release has no package.
func SystemPackage(kind string) bool {
	return kind == agentversion.PackageDeb || kind == agentversion.PackageRPM
}

// Job is one package install, handed to the platform's launcher.
type Job struct {
	// Kind is the package kind, Package the verified package's path.
	Kind    string
	Package string
	Version string
	// Rollback asks the installer to accept an older version.
	Rollback bool
	// Name names the transient unit, launchd job or log; safe in each.
	Name string
	// Log receives the installer's output, Result its exit status.
	Log    string
	Result string
}

// newJob lays out a job's files in the update directory.
func newJob(dataDir, kind, pkg, version string, rollback bool) Job {
	dir := Dir(dataDir)
	return Job{Kind: kind, Package: pkg, Version: version, Rollback: rollback,
		Name:   "dssone-agent-upgrade-" + unitSafe(version),
		Log:    filepath.Join(dir, "install.log"),
		Result: filepath.Join(dir, "install-result"),
	}
}

// unitSafe keeps the characters a systemd unit name, a launchd label and a
// file name all accept. A version is already ValidName; '+' is the one
// character in it a unit name does not take.
func unitSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// LookPath finds a program; exec.LookPath outside tests.
type LookPath func(string) (string, error)

// ErrNoInstaller is a machine without the program that installs its package.
var ErrNoInstaller = errors.New("selfupdate: no package installer found")

// LinuxInstallerArgv is the command that installs a verified .deb or .rpm:
//
//   - .deb: apt-get, which also brings in any dependency the new version
//     added; dpkg -i where there is no apt-get. Non-interactive, keeping
//     the administrator's changed configuration files, and waiting up to
//     five minutes for a dpkg lock that unattended-upgrades holds.
//   - .rpm: dnf, then yum, then zypper, then rpm -U. A rollback asks for a
//     downgrade explicitly. GPG checking of the local file is off: the bytes
//     were already checked against the SHA-256 in the Ed25519-signed
//     descriptor, a stronger statement than the repository key (which a
//     build without LINUX_GPG_KEY does not sign with at all).
//
// Each program is looked up and named by its full path.
func LinuxInstallerArgv(kind, pkg string, rollback bool, look LookPath) ([]string, error) {
	if !filepath.IsAbs(pkg) {
		return nil, fmt.Errorf("selfupdate: package path %q is not absolute", pkg)
	}
	switch kind {
	case agentversion.PackageDeb:
		if p, err := look("apt-get"); err == nil {
			return []string{p, "install", "-y", "--allow-downgrades",
				"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
				"-o", "DPkg::Lock::Timeout=300", pkg}, nil
		}
		if p, err := look("dpkg"); err == nil {
			return []string{p, "--force-confdef", "--force-confold", "-i", pkg}, nil
		}
		return nil, fmt.Errorf("%w: neither apt-get nor dpkg is on this machine", ErrNoInstaller)
	case agentversion.PackageRPM:
		verb := "install"
		if rollback {
			verb = "downgrade"
		}
		if p, err := look("dnf"); err == nil {
			return []string{p, "-y", "--nogpgcheck", verb, pkg}, nil
		}
		if p, err := look("yum"); err == nil {
			return []string{p, "-y", "--nogpgcheck", verb, pkg}, nil
		}
		if p, err := look("zypper"); err == nil {
			return []string{p, "--non-interactive", "install", "--oldpackage", "--allow-unsigned-rpm", pkg}, nil
		}
		if p, err := look("rpm"); err == nil {
			return []string{p, "-U", "--oldpackage", "--replacepkgs", pkg}, nil
		}
		return nil, fmt.Errorf("%w: none of dnf, yum, zypper or rpm is on this machine", ErrNoInstaller)
	}
	return nil, fmt.Errorf("selfupdate: %q is not a Linux package", kind)
}

// resultScript runs the installer given as its arguments after the log and
// result paths, and records its exit status atomically. Everything variable
// is an argument, so nothing is ever quoted into the script.
const resultScript = `log=$1; res=$2; shift 2; "$@" >"$log" 2>&1; rc=$?; ` +
	`echo "$rc" >"$res.tmp" && mv -f "$res.tmp" "$res"`

// SystemdRunArgv is the systemd-run command that runs a Linux job as a
// transient service of its own: not in the agent's cgroup, so the package's
// postinst restarting the agent does not stop it, and without the agent
// unit's sandbox (ProtectSystem=strict), which would leave /usr read-only to
// the installer. --no-block returns as soon as the unit is queued.
func SystemdRunArgv(systemdRun, sh string, j Job, installer []string) []string {
	argv := []string{systemdRun,
		"--unit=" + j.Name, "--collect", "--no-block", "--quiet",
		"--description=DSS One agent upgrade to " + j.Version,
		"--property=Type=oneshot", "--property=TimeoutStartSec=30min",
		"--setenv=DEBIAN_FRONTEND=noninteractive",
		"--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--", sh, "-c", resultScript, "sh", j.Log, j.Result}
	return append(argv, installer...)
}

// WindowsInstallerCmdLine is the command line, run by cmd.exe, that installs
// a verified MSI as a major upgrade, quietly, without a reboot, logging to
// the data directory and recording msiexec's exit status. The MSI's own
// StopServices stops the agent service and its `install` action starts the
// new one. cmd.exe /s takes the outer quotes off and runs the rest as is;
// !ERRORLEVEL! (delayed expansion, /v:on) is read after msiexec returns.
func WindowsInstallerCmdLine(systemRoot string, j Job) (string, error) {
	for _, p := range []string{systemRoot, j.Package, j.Log, j.Result} {
		if p == "" || strings.ContainsAny(p, "\"%!^&|<>\r\n") {
			return "", fmt.Errorf("selfupdate: %q cannot be put on a command line safely", p)
		}
	}
	sys := strings.TrimRight(systemRoot, `\`) + `\System32\`
	inner := fmt.Sprintf(`"%smsiexec.exe" /i "%s" /qn /norestart REBOOT=ReallySuppress /l*v "%s" & echo !ERRORLEVEL!>"%s"`,
		sys, j.Package, j.Log, j.Result)
	return fmt.Sprintf(`"%scmd.exe" /d /v:on /s /c "%s"`, sys, inner), nil
}

// DarwinJobPlist is a one-shot launchd daemon that installs a verified .pkg
// with /usr/sbin/installer and removes itself. launchd runs it apart from
// the agent's own job, so the pkg's postinstall restarting the agent does
// not stop it.
func DarwinJobPlist(j Job) []byte {
	args := []string{"/bin/sh", "-c", resultScript + `; /bin/launchctl remove "` + j.Name + `"`, "sh",
		j.Log, j.Result, "/usr/sbin/installer", "-pkg", j.Package, "-target", "/"}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + xmlEscape(j.Name) + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range args {
		b.WriteString("\t\t<string>" + xmlEscape(a) + "</string>\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LaunchOnlyOnce</key>
	<true/>
	<key>KeepAlive</key>
	<false/>
</dict>
</plist>
`)
	return []byte(b.String())
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(s)
}

// installerSucceeded reads an installer's exit status: msiexec's 3010 and
// 1641 are success with a reboot wanted (or started), which the agent does
// not need.
func installerSucceeded(kind string, code int) bool {
	if code == 0 {
		return true
	}
	return kind == agentversion.PackageMSI && (code == 3010 || code == 1641)
}

// readResult reads a job's result file: done is false while there is none.
func readResult(path string) (code int, done bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	code, err = strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0, true, fmt.Errorf("selfupdate: unreadable installer result %q", strings.TrimSpace(string(b)))
	}
	return code, true, nil
}

// logTail is the end of an installer's log, for a failure's detail.
func logTail(path string, max int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(strings.ToValidUTF8(string(b), ""))
	// MSI logs are UTF-16 on Windows; drop the NULs rather than show them.
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) > max {
		s = "…" + s[len(s)-max:]
	}
	return s
}

// installFailure describes a failed install for the console.
func installFailure(j Job, code int) string {
	what := map[string]string{
		agentversion.PackageDeb: "apt/dpkg", agentversion.PackageRPM: "the rpm installer",
		agentversion.PackageMSI: "msiexec", agentversion.PackagePkg: "installer",
	}[j.Kind]
	msg := fmt.Sprintf("%s exited with status %d installing %s; the previous version keeps running", what, code,
		filepath.Base(j.Package))
	if tail := logTail(j.Log, 400); tail != "" {
		msg += ": " + tail
	}
	return msg
}

// pollEvery is how often a running install's result file is read.
const pollEvery = 5 * time.Second

// packageWait is how long the agent waits for an installer it started to
// finish before it reports the install as failed.
const packageWait = 30 * time.Minute
