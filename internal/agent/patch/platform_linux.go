//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// Linux installs .deb (dpkg), .rpm (rpm; also SUSE), .apk (Alpine) and
// pacman (Arch) packages from the internal repository only. It never calls apt/dnf against network repositories, so
// dependencies must already be present (or shipped as prerequisites).
type Linux struct{ LogDir string }

func NativePlatform(logDir string) (Platform, error) { return &Linux{LogDir: logDir}, nil }

func (l *Linux) Name() string { return "linux" }

func osRelease() map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return m
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok {
			m[k] = strings.Trim(v, `"`)
		}
	}
	return m
}

func goArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	case "386":
		return "x86"
	default:
		return runtime.GOARCH
	}
}

func (l *Linux) Facts() (Facts, error) {
	r := osRelease()
	host, _ := os.Hostname()
	name := r["PRETTY_NAME"]
	if name == "" {
		name = "Linux"
	}
	// Edition carries the distribution ID (debian, ubuntu, rhel, rocky…) so
	// packages can be restricted with applicability.editions.
	return Facts{Hostname: host, OS: "linux", OSVersion: name, Arch: goArch(), Edition: r["ID"]}, nil
}

func have(cmd string) bool { _, err := exec.LookPath(cmd); return err == nil }

func (l *Linux) Inventory() ([]patchtypes.InventoryItem, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var items []patchtypes.InventoryItem
	var err error
	switch {
	case have("dpkg-query"):
		items, err = runInventory(ctx, parseTabbed, "dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\t${Version}\n")
	case have("rpm"):
		// RHEL, Fedora and SUSE (zypper installs through rpm).
		items, err = runInventory(ctx, parseTabbed, "rpm", "-qa", "--qf", "ii \t%{NAME}\t%{VERSION}-%{RELEASE}\n")
	case have("apk"):
		items, err = runInventory(ctx, parseApk, "apk", "info", "-v")
	case have("pacman"):
		items, err = runInventory(ctx, parsePacman, "pacman", "-Q")
	default:
		return nil, false, errors.New("no supported package manager (dpkg, rpm, apk or pacman) found")
	}
	if err != nil {
		return nil, false, err
	}
	// Snaps and flatpaks sit beside the system packages; their own kinds so
	// a name never collides with a system package's.
	if have("snap") {
		if more, err := runInventory(ctx, parseSnap, "snap", "list"); err == nil {
			items = append(items, more...)
		}
	}
	if have("flatpak") {
		if more, err := runInventory(ctx, parseFlatpak, "flatpak", "list", "--app", "--system", "--columns=application,version,active"); err == nil {
			items = append(items, more...)
		}
	}
	// Updates the machine's own repositories offer, read from their local
	// cache (no refresh, nothing installed): what an operator may want to
	// bring into the internal repository.
	items = append(items, availableUpdates(ctx)...)
	// Live patching, fwupd firmware, kernel modules and DKMS
	// (osinventory.go): local reads, best effort.
	items = append(items, linuxExtraInventory(ctx, execRunner{}, os.ReadFile)...)
	// Databases, web servers and middleware, microcode and a Proxmox node
	// (infrainv.go): local, read-only, best effort.
	items = append(items, linuxInfraInventory(ctx, infraEnv{run: execRunner{}, readFile: os.ReadFile, glob: filepath.Glob})...)
	return items, rebootRequired(ctx), nil
}

func runInventory(ctx context.Context, parse func(string) []patchtypes.InventoryItem, name string, args ...string) ([]patchtypes.InventoryItem, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output() // #nosec G204 -- fixed package-manager inventory commands
	if err != nil {
		return nil, fmt.Errorf("package inventory (%s): %w", name, err)
	}
	return parse(string(out)), nil
}

func pkgItem(name, version string) patchtypes.InventoryItem {
	return patchtypes.InventoryItem{Kind: "pkg", ID: name, Name: name, Version: version}
}

// parseTabbed reads "<status>\t<name>\t<version>" lines (dpkg-query, rpm);
// only fully installed packages ("ii") count.
func parseTabbed(out string) []patchtypes.InventoryItem {
	items := []patchtypes.InventoryItem{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || !strings.HasPrefix(f[0], "ii") {
			continue
		}
		items = append(items, pkgItem(f[1], f[2]))
	}
	return items
}

// apkVersion splits an "apk info -v" entry, "musl-1.2.4-r2": the version is
// the last two dash-separated fields.
var apkEntry = regexp.MustCompile(`^(.+)-([0-9][^-]*-r[0-9]+)$`)

func parseApk(out string) []patchtypes.InventoryItem {
	items := []patchtypes.InventoryItem{}
	for _, line := range strings.Split(out, "\n") {
		if m := apkEntry.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			items = append(items, pkgItem(m[1], m[2]))
		}
	}
	return items
}

// parsePacman reads "name version" lines (pacman -Q).
func parsePacman(out string) []patchtypes.InventoryItem {
	items := []patchtypes.InventoryItem{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			items = append(items, pkgItem(f[0], f[1]))
		}
	}
	return items
}

// parseSnap reads "snap list": a header, then "Name Version Rev ...".
func parseSnap(out string) []patchtypes.InventoryItem {
	items := []patchtypes.InventoryItem{}
	for i, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 2 {
			continue
		}
		it := patchtypes.InventoryItem{Kind: "snap", ID: f[0], Name: f[0], Version: f[1], Source: "snap"}
		if len(f) >= 3 {
			it.Ref = f[2] // the revision a native snap package pins
		}
		items = append(items, it)
	}
	return items
}

// parseFlatpak reads "application<TAB>version" lines.
func parseFlatpak(out string) []patchtypes.InventoryItem {
	items := []patchtypes.InventoryItem{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), "\t")
		if len(f) == 0 || f[0] == "" {
			continue
		}
		v, ref := "", ""
		if len(f) > 1 {
			v = strings.TrimSpace(f[1])
		}
		if len(f) > 2 {
			ref = strings.TrimSpace(f[2]) // the deployed commit (short form)
		}
		items = append(items, patchtypes.InventoryItem{Kind: "flatpak", ID: f[0], Name: f[0], Version: v, Source: "flatpak", Ref: ref})
	}
	return items
}

func rebootRequired(ctx context.Context) bool {
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		return true // Debian/Ubuntu
	}
	if have("needs-restarting") {
		// RHEL family: exit 1 means a reboot is required.
		err := exec.CommandContext(ctx, "needs-restarting", "-r").Run()
		var ee *exec.ExitError
		return errors.As(err, &ee) && ee.ExitCode() == 1
	}
	return false
}

func (l *Linux) Install(ctx context.Context, p manifest.Package, file string) Result {
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	var cmd *exec.Cmd
	switch p.Kind {
	case "deb":
		cmd = exec.CommandContext(ctx, "dpkg", "--force-confold", "-i", file) // #nosec G204 -- an absolute path to a staged package whose hash the signed ticket proved
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	case "rpm":
		cmd = exec.CommandContext(ctx, "rpm", "-U", "--replacepkgs", file) // #nosec G204 -- an absolute path to a staged package whose hash the signed ticket proved
	case manifest.KindApk:
		// The file's hash was proven against the signed ticket; apk's own key
		// check is for repository indexes, which this install never reads.
		cmd = exec.CommandContext(ctx, "apk", "add", "--no-network", "--allow-untrusted", file) // #nosec G204 -- an absolute path to a staged package whose hash the signed ticket proved
	case manifest.KindPacman:
		cmd = exec.CommandContext(ctx, "pacman", "-U", "--noconfirm", "--needed", file) // #nosec G204 -- an absolute path to a staged package whose hash the signed ticket proved
	default:
		return Result{State: "not_applicable", Detail: "kind " + p.Kind + " is not installable on Linux"}
	}
	out, err := cmd.CombinedOutput()
	tail := lastLines(string(out), 6)
	if err != nil {
		code := -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		if p.Kind == "deb" {
			// Leave dpkg consistent: unpacked-but-unconfigured packages block later installs.
			repairDpkg(ctx)
		}
		return Result{State: "failed", ExitCode: code, Detail: tail}
	}
	if rebootRequired(ctx) {
		return Result{State: "pending_reboot", Detail: "installed; reboot required. " + tail}
	}
	return Result{State: "installed", Detail: tail}
}

// dpkgConfigureTimeout bounds the `dpkg --configure -a` clean-up after a
// failed .deb install. P9: a maintainer script waiting on a lock or a
// prompt must not hang the install loop.
var dpkgConfigureTimeout = 10 * time.Minute

// dpkgConfigureCmd builds the clean-up command (a test substitutes it).
var dpkgConfigureCmd = func(ctx context.Context) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "dpkg", "--configure", "-a")
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	return cmd
}

// repairDpkg runs `dpkg --configure -a` with its own timeout. It runs even
// when the install's own context has expired (that is when it is needed),
// but never longer than dpkgConfigureTimeout (P9).
func repairDpkg(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dpkgConfigureTimeout)
	defer cancel()
	cmd := dpkgConfigureCmd(ctx)
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

// Uninstall removes the package (dpkg -r keeps conffiles; rpm -e). dpkg and
// rpm refuse when other installed packages depend on it, which is reported
// as a failure rather than forced.
func (l *Linux) Uninstall(ctx context.Context, p manifest.Package) Result {
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	if !debName.MatchString(p.PackageName) {
		return Result{State: "failed", ExitCode: -1, Detail: "invalid package name " + p.PackageName}
	}
	var cmd *exec.Cmd
	switch p.Kind {
	case "deb":
		cmd = exec.CommandContext(ctx, "dpkg", "-r", p.PackageName) // #nosec G204 -- package name validated by debName (cannot start with -)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	case "rpm":
		cmd = exec.CommandContext(ctx, "rpm", "-e", p.PackageName) // #nosec G204 -- package name validated by debName (cannot start with -)
	case manifest.KindApk:
		cmd = exec.CommandContext(ctx, "apk", "del", "--no-network", p.PackageName) // #nosec G204 -- package name validated by debName (cannot start with -)
	case manifest.KindPacman:
		cmd = exec.CommandContext(ctx, "pacman", "-R", "--noconfirm", p.PackageName) // #nosec G204 -- package name validated by debName (cannot start with -)
	default:
		return Result{State: "failed", ExitCode: -1, Detail: "rollback is not supported for kind " + p.Kind + " on Linux"}
	}
	out, err := cmd.CombinedOutput()
	tail := lastLines(string(out), 6)
	if err != nil {
		code := -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		return Result{State: "failed", ExitCode: code, Detail: tail}
	}
	if rebootRequired(ctx) {
		return Result{State: "pending_reboot", Detail: "removed; reboot required. " + tail}
	}
	return Result{State: "installed", Detail: "removed. " + tail}
}

// debName: Debian/RPM package names (no options or paths can be smuggled in).
var debName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,200}$`)

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

func (l *Linux) Reboot(ctx context.Context, reason string) error {
	out, err := exec.CommandContext(ctx, "shutdown", "-r", "+10", "offpatch: restarting in 10 minutes to finish installing updates. "+reason).CombinedOutput() // #nosec G204 -- shutdown with a message as one argument, no shell
	if err != nil {
		return fmt.Errorf("shutdown: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (l *Linux) Health(ctx context.Context, checks []patchtypes.HealthCheck) (bool, string) {
	return runHealth(checks, func(name string) (bool, error) {
		if !have("systemctl") {
			return false, errors.New("systemctl not available")
		}
		return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", name).Run() == nil, nil // #nosec G204 -- systemctl is-active with a health-check unit from the signed ticket
	})
}

// BootTime is the kernel's boot time (btime in /proc/stat).
func (l *Linux) BootTime() (time.Time, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}, err
	}
	return parseProcStatBtime(b)
}
