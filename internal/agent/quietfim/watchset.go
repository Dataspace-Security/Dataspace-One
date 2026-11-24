// Package quietfim is file-integrity monitoring that does not shout.
//
// A tripwire over the files an intruder edits to stay -- hosts, sudoers,
// cron, systemd units, launch daemons, the Startup folder -- is worth having
// only if someone reads it, and nobody reads a thousand critical alerts a
// day. So this monitor:
//
//   - watches a small built-in set per OS (WatchSet), plus what the tenant
//     adds, and nothing until the tenant switches FIM on;
//   - baselines silently on first sight: installing the agent is not a
//     finding;
//   - groups changes per file, kind and UTC day -- one row that says "sudoers
//     changed 3 times today", never three alerts;
//   - counts changes made while a package manager was running, or by the
//     agent's own update, as suppressed rather than reported (the count is
//     kept, so suppression hides nothing);
//   - sends the day's roll-up to the control plane at most hourly, where the
//     console shows a daily summary.
//
// It does not replace the FIM channel of the decision loop: paths an
// administrator configures in the agent's own config (fim_paths) are still
// watched by collectors.FIMCollector and still reach policy as observations.
//
// Windows Run keys live in the registry, not in files, and are not covered;
// the file-based autostart locations (the all-users Startup folder and the
// scheduled-task store) are.
package quietfim

import (
	"strings"
)

// Watch is one path to watch. A directory is watched one level deep.
type Watch struct {
	Path     string
	Dir      bool
	Category string
}

// Categories.
const (
	CatHosts   = "hosts"
	CatSudoers = "sudoers"
	CatCron    = "cron"
	CatSystemd = "systemd"
	CatLaunchd = "launchd"
	CatStartup = "startup"
	CatTasks   = "tasks"
	CatSSH     = "ssh"
	CatPAM     = "pam"
	CatLoader  = "loader"
	CatCustom  = "custom"
)

// WatchSet is the built-in set for goos. getenv reads the environment (for
// the Windows locations); nil means none set, and the defaults apply.
func WatchSet(goos string, getenv func(string) string) []Watch {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	f := func(p, c string) Watch { return Watch{Path: p, Category: c} }
	d := func(p, c string) Watch { return Watch{Path: p, Dir: true, Category: c} }
	switch goos {
	case "linux":
		return []Watch{
			f("/etc/hosts", CatHosts),
			f("/etc/sudoers", CatSudoers),
			d("/etc/sudoers.d", CatSudoers),
			f("/etc/crontab", CatCron),
			d("/etc/cron.d", CatCron),
			d("/etc/cron.hourly", CatCron),
			d("/etc/cron.daily", CatCron),
			d("/etc/cron.weekly", CatCron),
			d("/etc/cron.monthly", CatCron),
			d("/var/spool/cron/crontabs", CatCron),
			d("/etc/systemd/system", CatSystemd),
			f("/etc/ld.so.preload", CatLoader),
			f("/etc/ssh/sshd_config", CatSSH),
			f("/root/.ssh/authorized_keys", CatSSH),
			d("/etc/pam.d", CatPAM),
		}
	case "darwin":
		return []Watch{
			f("/etc/hosts", CatHosts),
			f("/etc/sudoers", CatSudoers),
			d("/etc/sudoers.d", CatSudoers),
			d("/Library/LaunchDaemons", CatLaunchd),
			d("/Library/LaunchAgents", CatLaunchd),
			d("/usr/lib/cron/tabs", CatCron),
			f("/etc/ssh/sshd_config", CatSSH),
			d("/etc/pam.d", CatPAM),
		}
	case "windows":
		root := orDefault(getenv("SystemRoot"), `C:\Windows`)
		data := orDefault(getenv("ProgramData"), `C:\ProgramData`)
		return []Watch{
			f(winJoin(root, `System32\drivers\etc\hosts`), CatHosts),
			d(winJoin(data, `Microsoft\Windows\Start Menu\Programs\StartUp`), CatStartup),
			d(winJoin(root, `System32\Tasks`), CatTasks),
		}
	}
	return nil
}

// Watches is the built-in set plus the tenant's extra paths. An extra path
// ending in a separator is a directory; anything else is decided when it is
// first seen. Duplicates of a built-in path are dropped.
func Watches(goos string, getenv func(string) string, extra []string) []Watch {
	out := WatchSet(goos, getenv)
	seen := map[string]bool{}
	for _, w := range out {
		seen[key(goos, w.Path)] = true
	}
	for _, p := range extra {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		dir := strings.HasSuffix(p, "/") || strings.HasSuffix(p, `\`)
		if len(p) > 1 {
			p = strings.TrimRight(p, `/\`)
		}
		if seen[key(goos, p)] {
			continue
		}
		seen[key(goos, p)] = true
		out = append(out, Watch{Path: p, Dir: dir, Category: CatCustom})
	}
	return out
}

func key(goos, p string) string {
	if goos == "windows" || goos == "darwin" {
		return strings.ToLower(p)
	}
	return p
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return strings.TrimRight(v, `\`)
}

func winJoin(a, b string) string { return a + `\` + b }

// PackageManagerMarkers are files a package manager touches while it runs:
// their modification times say when one last did.
func PackageManagerMarkers(goos string, getenv func(string) string) []string {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	switch goos {
	case "linux":
		return []string{
			"/var/lib/dpkg/status", "/var/log/dpkg.log", "/var/log/apt/history.log",
			"/var/log/dnf.rpm.log", "/var/log/yum.log", "/var/lib/rpm", "/var/lib/rpm/rpmdb.sqlite",
			"/var/log/pacman.log", "/var/log/zypp/history", "/var/log/apk.log",
		}
	case "darwin":
		return []string{"/var/log/install.log", "/Library/Receipts/InstallHistory.plist"}
	case "windows":
		root := orDefault(getenv("SystemRoot"), `C:\Windows`)
		return []string{
			winJoin(root, `Logs\CBS\CBS.log`),
			winJoin(root, `SoftwareDistribution\ReportingEvents.log`),
			winJoin(root, `Logs\WindowsUpdate`),
			winJoin(root, `Installer`),
		}
	}
	return nil
}
