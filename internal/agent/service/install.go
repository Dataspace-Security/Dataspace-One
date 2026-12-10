package service

// Install registers the agent with the platform's init system and starts it.
//
// Uninstall is the reverse, and is deliberately idempotent: an installer that
// fails halfway must be re-runnable, and "it was not installed" is the state the
// caller asked for rather than an error.
//
// Both are thin wrappers over a per-platform implementation. Everything that
// decides *what* gets registered is in service.go, which is pure and tested;
// these two call the operating system and have never been executed on any of
// the three. See the verification note at the top of each install_*.go.
func Install(d Definition) error {
	if d.User {
		return installUser(d)
	}
	return install(d)
}

// Uninstall deregisters the agent. It does not remove the agent's state: the
// enrolled identity is what lets the device come back as itself rather than as a
// new row, and a reinstall that consumed a second licence seat and orphaned the
// device's history would be a worse default than leaving a directory behind.
func Uninstall() error { return uninstall() }

// UninstallUser removes a per-user registration (see Definition.User) and stops
// the agent it started. Idempotent like Uninstall. dataDir is the agent's state
// directory, where a running agent records its process.
func UninstallUser(dataDir string) error { return uninstallUser(dataDir) }

// RemoveLegacy stops and deletes the system service an agent from before the
// DSS One name registered: the DataspaceDLPAgent Windows service or systemd
// unit, or the com.dataspace.dlp.agent LaunchDaemon. Nothing to do when there
// is none. Install calls it too; the agent calls it first, before moving the
// data folder, because a running old agent holds files in it (Windows will
// not rename a folder with open files).
func RemoveLegacy() error { return removeLegacy() }
