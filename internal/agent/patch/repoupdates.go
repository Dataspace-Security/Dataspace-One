package agent

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"time"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// RepoUpdateKind is an inventory item for an update the machine's own
// package repositories offer: ID the package, Version the candidate, Source
// the manager that offers it. It proves nothing installed; it is what an
// operator may bring into the internal repository.
const RepoUpdateKind = "repo_update"

type repoScanner struct {
	manager string
	args    []string
	parse   func(string) []repoUpdate
}

// ref is the source's own id when it differs from the name (the Windows
// Update update id).
type repoUpdate struct{ name, version, ref string }

// repoScanners read each manager's local cache only: no refresh, no network,
// nothing installed. The first manager present answers.
var repoScanners = []repoScanner{
	{"apt", []string{"list", "--upgradable"}, parseAptUpgradable},
	{"dnf", []string{"-C", "-q", "check-update"}, parseCheckUpdate},
	{"yum", []string{"-C", "-q", "check-update"}, parseCheckUpdate},
	{"zypper", []string{"--non-interactive", "--no-refresh", "-q", "list-updates"}, parseZypper},
	{"apk", []string{"-q", "version", "-l", "<"}, parseApkVersion},
	{"pacman", []string{"-Qu"}, parsePacmanQu},
}

var lookPath = exec.LookPath

func availableUpdates(ctx context.Context) []patchtypes.InventoryItem {
	for _, s := range repoScanners {
		if _, err := lookPath(s.manager); err != nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, time.Minute)
		// dnf/yum check-update exits 100 when updates exist, so the output is
		// read whatever the exit status.
		out, _ := exec.CommandContext(cctx, s.manager, s.args...).Output() // #nosec G204 -- fixed package-manager commands from the repoScanners table
		cancel()
		return repoItems(s.manager, s.parse(string(out)))
	}
	return nil
}

// maxRepoUpdates keeps a machine far behind its repositories from crowding
// the inventory the server accepts (20,000 items in all).
const maxRepoUpdates = 2000

func repoItems(manager string, ups []repoUpdate) []patchtypes.InventoryItem {
	if len(ups) > maxRepoUpdates {
		ups = ups[:maxRepoUpdates]
	}
	items := make([]patchtypes.InventoryItem, 0, len(ups))
	for _, u := range ups {
		if u.name == "" || u.version == "" {
			continue
		}
		items = append(items, patchtypes.InventoryItem{Kind: RepoUpdateKind, ID: u.name, Name: u.name, Version: u.version, Source: manager, Ref: u.ref})
	}
	return items
}

// "openssl/jammy-updates 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]"
func parseAptUpgradable(out string) []repoUpdate {
	var ups []repoUpdate
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "[upgradable from") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		name, _, _ := strings.Cut(f[0], "/")
		ups = append(ups, repoUpdate{name: name, version: f[1]})
	}
	return ups
}

// "openssl-libs.x86_64   1:3.0.7-27.el9   baseos"
func parseCheckUpdate(out string) []repoUpdate {
	var ups []repoUpdate
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || strings.HasPrefix(line, " ") || strings.EqualFold(f[0], "Obsoleting") {
			continue
		}
		name := f[0]
		if i := strings.LastIndex(name, "."); i > 0 {
			name = name[:i]
		}
		ups = append(ups, repoUpdate{name: name, version: f[1]})
	}
	return ups
}

// "v | Repo-Update | openssl | 3.0.8-1.1 | 3.0.8-1.2 | x86_64"
func parseZypper(out string) []repoUpdate {
	var ups []repoUpdate
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "|")
		if len(f) < 5 || strings.TrimSpace(f[0]) != "v" {
			continue
		}
		ups = append(ups, repoUpdate{name: strings.TrimSpace(f[2]), version: strings.TrimSpace(f[4])})
	}
	return ups
}

// "musl-1.2.4-r1 < 1.2.4-r2"
var apkVersionLine = regexp.MustCompile(`^(.+)-[0-9][^-]*-r[0-9]+\s+<\s+(\S+)`)

func parseApkVersion(out string) []repoUpdate {
	var ups []repoUpdate
	for _, line := range strings.Split(out, "\n") {
		if m := apkVersionLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			ups = append(ups, repoUpdate{name: m[1], version: m[2]})
		}
	}
	return ups
}

// "openssl 3.1.4-1 -> 3.2.0-1"
func parsePacmanQu(out string) []repoUpdate {
	var ups []repoUpdate
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 4 && f[2] == "->" {
			ups = append(ups, repoUpdate{name: f[0], version: f[3]})
		}
	}
	return ups
}
