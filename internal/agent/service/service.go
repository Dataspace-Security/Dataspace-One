// Package service generates the operating system's definition of the agent as
// a background service, and installs it.
//
// # Why the generation is separated from the installation
//
// Registering a service is three syscalls on Windows, a file plus launchctl on
// macOS, and a file plus systemctl on Linux -- none of which can be executed
// here, and two of which need root. What *can* be tested is everything that
// decides what gets registered: the paths, the argument vector, the restart
// policy, and the XML and unit text those turn into. That is also where the
// mistakes are. A plist with the wrong key does not fail to install; it installs
// and never starts, and the endpoint reports nothing while the console shows a
// device that was enrolled and then went quiet.
//
// So this file is pure and exhaustively tested, and the per-platform files
// beside it are the thin part that calls the OS. Same split as the USB device
// identity in internal/agent/collectors, and for the same reason.
//
// # Why the service runs the agent with no arguments
//
// Every definition here is `dssone-agent run` and nothing else. The control plane
// address, the data directory and everything else came from enrollment and live
// in the agent's own config file. A service definition carrying a second copy of
// the server URL is a second place for it to be wrong, and the failure is
// invisible: the service starts, talks to the wrong host, and the only symptom
// is a device that never checks in.
package service

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/selfupdate"
)

// Name is the Windows service identifier, UnitName the systemd unit's, and
// Label the launchd job's; DisplayName is what a person sees in Services.
// Fixed rather than configurable: an operator's runbook and every support
// article name them, and a customer who renamed the service would be the only
// one who could find it. Tamper protection (harden_windows.go), doctor and the
// installers all find the service by these names.
const (
	Name        = "DSSOneAgent"
	DisplayName = "DSS One Agent"
	UnitName    = "dssone-agent"
	Label       = "com.dataspace.dssone.agent"
	// Description is shown in the Windows services list. Written for the
	// administrator who is deciding whether it is safe to stop.
	Description = "DSS One Agent. Watches for sensitive data " +
		"leaving this device and reports to the control plane. Stopping it " +
		"removes data-loss protection from this machine."
)

// LegacyName and LegacyLabel are what agents released before the DSS One
// name registered as: the Windows service and systemd unit DataspaceDLPAgent,
// the launchd job com.dataspace.dlp.agent. Install removes them (an upgrade
// must not leave two agents on one machine), and nothing else uses them.
const (
	LegacyName  = "DataspaceDLPAgent"
	LegacyLabel = "com.dataspace.dlp.agent"
)

// RuntimeDirectory is the systemd RuntimeDirectory= name, under /run. It must
// match browser.SystemRuntimeDir on Linux; service_test.go checks they agree.
const RuntimeDirectory = "dssone"

// Definition is everything an init system needs to run the agent.
type Definition struct {
	// Executable is the absolute path to the installed binary.
	Executable string
	// DataDir is passed so the service reads the same state the installer
	// enrolled into. It is the one argument worth being explicit about: the
	// default differs by platform and by whether the process is a service, and
	// a service that picked a different directory would be permanently
	// unenrolled.
	DataDir string
	// LogPath is where stdout and stderr go on the platforms whose init system
	// does not capture them. Empty means the platform default.
	LogPath string
	// User registers the agent for the signed-in user instead of as a system
	// service, for machines where nobody can get administrator rights: a
	// LaunchAgent on macOS, a systemd user unit on Linux, a Run entry in the
	// user's registry on Windows. It runs as that user, only while they are
	// signed in, sees only what they can read, and they can stop it.
	User bool
}

// ErrNotAbsolute is returned for a relative executable or data directory.
//
// Every init system here resolves a relative path against a working directory
// the installer does not control -- `/` for launchd, the systemd unit's
// WorkingDirectory, `C:\Windows\system32` for the service control manager. A
// relative path installs cleanly and then fails to start, which is the failure
// this package exists to avoid.
var ErrNotAbsolute = errors.New("service: paths must be absolute")

func (d Definition) Validate() error {
	if d.Executable == "" || d.DataDir == "" {
		return errors.New("service: executable and data directory are required")
	}
	if !filepath.IsAbs(d.Executable) || !filepath.IsAbs(d.DataDir) {
		return fmt.Errorf("%w: got %q and %q", ErrNotAbsolute, d.Executable, d.DataDir)
	}
	return nil
}

// validatePOSIX is Validate for a definition rendered for launchd or systemd.
// Those files are read by a Unix init system whatever machine writes them, so
// a path is absolute when it starts with a slash, not by the host's rules.
func (d Definition) validatePOSIX() error {
	if d.Executable == "" || d.DataDir == "" {
		return errors.New("service: executable and data directory are required")
	}
	if !path.IsAbs(d.Executable) || !path.IsAbs(d.DataDir) {
		return fmt.Errorf("%w: got %q and %q", ErrNotAbsolute, d.Executable, d.DataDir)
	}
	return nil
}

// Args is the command line the init system runs.
func (d Definition) Args() []string {
	return []string{d.Executable, "run", "-data-dir", d.DataDir}
}

// LaunchdPlist renders the macOS daemon definition.
//
// A LaunchDaemon rather than a LaunchAgent: the agent must run without anybody
// logged in, and must not be one process per session. KeepAlive restarts it if
// it exits for any reason, which is the behaviour a security control needs --
// an agent that crashed once and stayed down is a machine with no protection
// and no signal that it has none.
//
// A per-user install (d.User) registers the same plist as a LaunchAgent in the
// user's own Library: the one case where no administrator is available to
// install a daemon.
func (d Definition) LaunchdPlist() (string, error) {
	if err := d.validatePOSIX(); err != nil {
		return "", err
	}
	logPath := d.LogPath
	if logPath == "" {
		logPath = filepath.Join(d.DataDir, "agent.log")
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" ` +
		`"http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	b.WriteString("  <key>Label</key>\n  <string>" + escapeXML(Label) + "</string>\n")

	b.WriteString("  <key>ProgramArguments</key>\n  <array>\n")
	for _, a := range d.Args() {
		b.WriteString("    <string>" + escapeXML(a) + "</string>\n")
	}
	b.WriteString("  </array>\n")

	b.WriteString("  <key>RunAtLoad</key>\n  <true/>\n")
	b.WriteString("  <key>KeepAlive</key>\n  <true/>\n")
	b.WriteString("  <key>StandardOutPath</key>\n  <string>" + escapeXML(logPath) + "</string>\n")
	b.WriteString("  <key>StandardErrorPath</key>\n  <string>" + escapeXML(logPath) + "</string>\n")
	b.WriteString("</dict>\n</plist>\n")
	return b.String(), nil
}

// SystemdUnit renders the Linux unit.
//
// Restart=always with a delay, for the same reason as KeepAlive above. After=network
// rather than network-online: the agent spools locally and uploads when it can,
// so waiting for a route would delay protection to buy nothing.
func (d Definition) SystemdUnit() (string, error) {
	if err := d.validatePOSIX(); err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=" + Description + "\n")
	b.WriteString("After=network.target\n\n")

	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("ExecStart=" + quoteUnit(d.Args()) + "\n")
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=10\n")
	if d.User {
		// A user unit runs as the user already, and the sandboxing options
		// below need privileges a user's systemd instance usually lacks: on
		// many distributions they make the unit fail to start.
		b.WriteString("\n[Install]\n")
		b.WriteString("WantedBy=default.target\n")
		return b.String(), nil
	}
	// The agent reads files the user it is watching can write. Running as root
	// is what lets it see them; these confine what that root can reach.
	b.WriteString("NoNewPrivileges=true\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("ReadWritePaths=" + quoteUnit([]string{d.DataDir}) + "\n")
	// The shared git hooks (internal/agent/githook), which the agent keeps
	// current on each start. "-": no error when git hooks were never
	// installed (install -no-git-hook).
	b.WriteString("ReadWritePaths=-" + GitHooksParent + "\n")
	// The directory holding the agent, when the agent updates itself there:
	// the swap writes dssone-agent.new and .prev beside it and renames, so
	// under ProtectSystem=strict it fails without this. Not for a deb or rpm
	// install in /usr/bin, which the package manager updates (and where the
	// unit must stay exactly deploy/linux/dssone-agent.service). The
	// agent is root either way; this widens what its sandbox lets it write
	// by the one directory it was installed into by hand.
	if dir := path.Dir(d.Executable); dir != d.DataDir && dir != "/" &&
		!selfupdate.InManagedDir(d.Executable) {
		b.WriteString("ReadWritePaths=" + quoteUnit([]string{dir}) + "\n")
	}
	// /run/dssone, where a system agent serves the browser channel (see
	// internal/agent/browser/listener_other.go): the state directory is root's
	// alone, and the browser's host runs as the signed-in user. Under
	// ProtectSystem=strict /run is read-only to the unit, so systemd has to
	// create this for it -- root-owned, 0755, emptied when the agent stops,
	// which also clears the socket a crash would otherwise leave behind.
	b.WriteString("RuntimeDirectory=" + RuntimeDirectory + "\n")
	b.WriteString("RuntimeDirectoryMode=0755\n\n")

	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")
	return b.String(), nil
}

// GitHooksParent is the directory holding the Linux git hooks
// (githook.DefaultDir's parent), writable to the sandboxed agent.
const GitHooksParent = "/usr/local/lib/dssone"

// quoteUnit renders an argument vector for ExecStart.
//
// systemd splits ExecStart on whitespace unless arguments are quoted, and both
// the executable path and the data directory routinely contain spaces --
// "Program Files", "Application Support". An unquoted path installs and then
// fails to start with an error naming a file nobody has heard of.
func quoteUnit(args []string) string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if strings.ContainsAny(a, " \t\"\\") {
			a = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(a) + `"`
		}
		out = append(out, a)
	}
	return strings.Join(out, " ")
}

// escapeXML escapes the five characters that matter in a plist.
//
// Paths on macOS may contain & and < in a directory name. An unescaped one
// produces a plist launchd refuses to parse, and the service silently never
// registers.
func escapeXML(s string) string {
	return strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	).Replace(s)
}
