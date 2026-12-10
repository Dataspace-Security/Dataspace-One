// Package githook installs the system-wide git hook that puts `git push` on
// the code_push channel.
//
// # How
//
// `git config --system core.hooksPath <dir>` points every repository on the
// machine at one directory of hooks. That directory holds a small shell
// script under every hook name git knows. Under pre-push it first asks the
// agent about the outgoing diff (dssone-browser-host git-pre-push, which
// speaks the browser channel's protocol over the agent's local socket), then
// runs the repository's own pre-push hook; under every other name it only
// runs the repository's own hook. Setting core.hooksPath stops git running
// .git/hooks itself, so the chaining is what keeps every existing hook
// working. Where the machine already had a system core.hooksPath, that
// directory is chained to instead, and restored on uninstall.
//
// # Never break a developer's git
//
//   - No agent, no host binary, any error talking to it: the push goes ahead
//     (fail open, ADR-0004).
//   - Install is idempotent: files are rewritten only when they differ, and
//     the setting is written only when it is not already ours.
//   - Uninstall puts back exactly what was there: the previous system
//     core.hooksPath, or none.
//
// # What it does not cover
//
// `git push --no-verify` skips pre-push hooks altogether. A repository or a
// user that sets its own core.hooksPath (local or global config wins over
// system) is not seen; Husky and similar tools do exactly that. Code that
// leaves by any route but git push -- pasted into an AI coding assistant, a
// CLI uploader, an MCP tool -- needs network interception to see, which this
// product does not do; docs/features/02-data-channels.md says what is and is
// not covered. This is a guard rail for the accidental push of a secret or a
// customer file, not a control a determined developer cannot step around.
package githook

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Marker is in every hook this package writes, so Uninstall and a reviewer
// can tell them from anybody else's.
const Marker = "DSS ONE managed git hook (dssone-githook v1)"

// previousFile records the system core.hooksPath found at install, for the
// hooks to chain to and Uninstall to restore.
const previousFile = "previous-hooks-path"

// HookNames are the hooks git runs from core.hooksPath. Every one gets a
// script, because once core.hooksPath is set git looks nowhere else: a hook
// left out here is a repository hook that silently stops running.
var HookNames = []string{
	"applypatch-msg", "pre-applypatch", "post-applypatch",
	"pre-commit", "pre-merge-commit", "prepare-commit-msg", "commit-msg", "post-commit",
	"pre-rebase", "post-checkout", "post-merge", "pre-push",
	"pre-receive", "update", "proc-receive", "post-receive", "post-update",
	"reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite",
	"sendemail-validate", "post-index-change",
	"p4-changelist", "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit",
}

// DefaultDir is where the hooks live: readable and executable by everyone,
// writable only by an administrator.
func DefaultDir() string {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "Dataspace", "githooks")
	case "darwin":
		return "/Library/Application Support/Dataspace/githooks"
	default:
		return "/usr/local/lib/dssone/githooks"
	}
}

// legacyDir is where agents before the DSS One rename kept the hooks on
// Linux. Install moves the system core.hooksPath off it and removes it.
const legacyDir = "/usr/local/lib/dataspace-dlp/githooks"

// Options say where things are.
type Options struct {
	// Dir is the hooks directory; DefaultDir when empty.
	Dir string
	// HostPath is dssone-browser-host, which pre-push runs.
	HostPath string
	// Git runs git with the arguments and returns its standard output. Nil
	// runs the git found on the machine (FindGit). A test passes one with
	// GIT_CONFIG_SYSTEM pointed at a scratch file.
	Git func(args ...string) (string, error)
}

// ErrNoGit is Install finding no git to configure. The hooks are still
// written, so a git installed later is covered on the agent's next start.
var ErrNoGit = errors.New("githook: git is not installed")

// errUnset is git config --get's exit status 1: the key is not set.
var errUnset = errors.New("githook: not set")

func (o Options) dir() string {
	if o.Dir != "" {
		return o.Dir
	}
	return DefaultDir()
}

func (o Options) git() (func(args ...string) (string, error), error) {
	if o.Git != nil {
		return o.Git, nil
	}
	path := FindGit()
	if path == "" {
		return nil, ErrNoGit
	}
	return func(args ...string) (string, error) {
		cmd := exec.Command(path, args...) // #nosec G204 -- the hook the repository already had, chained as git would run it
		var out, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &stderr
		err := cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 && len(args) > 0 && contains(args, "--get") {
			return "", errUnset
		}
		if err != nil {
			return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
		}
		return strings.TrimSpace(out.String()), nil
	}, nil
}

// FindGit locates git: on PATH, or where Git for Windows installs it, which
// is not on the service account's PATH.
func FindGit() string {
	if p, err := exec.LookPath("git"); err == nil {
		return p
	}
	if runtime.GOOS == "windows" {
		for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), `C:\Program Files`} {
			if base == "" {
				continue
			}
			p := filepath.Join(base, "Git", "cmd", "git.exe")
			if _, err := os.Stat(p); err == nil { // #nosec G703 -- the git hook path the agent manages
				return p
			}
		}
	}
	return ""
}

// Script is the hook written under every name.
func Script(hostPath string) string {
	// Git for Windows runs hooks in its own sh, which reads C:/x paths.
	host := filepath.ToSlash(hostPath)
	return `#!/bin/sh
# ` + Marker + `.
# Written by the DSS ONE agent; edits are overwritten. Chains to this
# repository's own hook of the same name, so existing hooks keep working.
hook_name=$(basename "$0")
hooks_dir=$(dirname "$0")
own=""
if [ -f "$hooks_dir/` + previousFile + `" ]; then
	prev=$(cat "$hooks_dir/` + previousFile + `")
	[ -n "$prev" ] && own="$prev/$hook_name"
else
	common=$(git rev-parse --git-common-dir 2>/dev/null)
	[ -n "$common" ] && own="$common/hooks/$hook_name"
fi
run_own() {
	if [ -n "$own" ] && [ -f "$own" ] && [ -x "$own" ]; then
		"$own" "$@"
		return $?
	fi
	return 0
}
if [ "$hook_name" = "pre-push" ]; then
	refs=$(cat)
	feed() { if [ -n "$refs" ]; then printf '%s\n' "$refs"; fi; }
	host='` + strings.ReplaceAll(host, "'", `'\''`) + `'
	if [ -n "$refs" ] && [ -f "$host" ]; then
		feed | "$host" git-pre-push "$1" "$2"
		status=$?
		# 1 is the agent's refusal. Anything else -- the host crashing, a
		# signal -- is not a verdict, and the push goes ahead.
		[ "$status" -eq 1 ] && exit 1
	fi
	feed | run_own "$@"
	exit $?
fi
run_own "$@"
exit $?
`
}

// Status is what is installed.
type Status struct {
	Dir string
	// Configured is whether the system core.hooksPath points at Dir.
	Configured bool
	// Previous is the system core.hooksPath that was there before, if any.
	Previous string
}

// Install writes the hooks and points the system git configuration at them.
// Safe to run on every agent start.
func Install(o Options) (Status, error) {
	dir := o.dir()
	st := Status{Dir: dir}
	if err := SecureHooksDir(dir); err != nil {
		return st, fmt.Errorf("githook: %w", err)
	}
	script := []byte(Script(o.HostPath))
	for _, name := range HookNames {
		if err := writeIfChanged(filepath.Join(dir, name), script, 0o755); err != nil {
			return st, err
		}
	}

	git, err := o.git()
	if err != nil {
		return st, err
	}
	current, err := git("config", "--system", "--get", "core.hooksPath")
	if err != nil && !errors.Is(err, errUnset) {
		return st, err
	}
	if prev, err := os.ReadFile(filepath.Join(dir, previousFile)); err == nil {
		st.Previous = strings.TrimSpace(string(prev))
	}
	// Our own hooks from before the rename are not someone else's to chain
	// to: replace them, and remove them once git points here.
	legacy := runtime.GOOS == "linux" && o.Dir == "" && samePath(current, legacyDir)
	if legacy {
		current = ""
	}
	if samePath(current, dir) {
		st.Configured = true
		// Repair a system config an earlier agent left readable only by
		// root (see keepSystemConfigReadable).
		keepSystemConfigReadable(git)
		return st, nil
	}
	if current != "" {
		// Someone else's hooks directory: chain to it, and put it back on
		// uninstall.
		if err := writeIfChanged(filepath.Join(dir, previousFile), []byte(current+"\n"), 0o644); err != nil {
			return st, err
		}
		st.Previous = current
	} else {
		_ = os.Remove(filepath.Join(dir, previousFile))
		st.Previous = ""
	}
	if _, err := git("config", "--system", "core.hooksPath", configPath(dir)); err != nil {
		return st, err
	}
	keepSystemConfigReadable(git)
	st.Configured = true
	if legacy {
		removeLegacyDir()
	}
	return st, nil
}

// removeLegacyDir deletes the pre-rename hooks: only files carrying our
// marker (and the chaining note), then the directories if that empties them.
func removeLegacyDir() {
	for _, name := range HookNames {
		p := filepath.Join(legacyDir, name)
		if data, err := os.ReadFile(p); err == nil && bytes.Contains(data, []byte(Marker)) {
			_ = os.Remove(p)
		}
	}
	_ = os.Remove(filepath.Join(legacyDir, previousFile))
	_ = os.Remove(legacyDir)
	_ = os.Remove(filepath.Dir(legacyDir))
}

// keepSystemConfigReadable makes the system git config readable by everyone,
// as git expects. The agent writes it as root under the service's tight
// umask, which created /etc/gitconfig as 0600 and broke git for every other
// user on the machine ("unable to access '/etc/gitconfig': Permission
// denied"). Only read permission is added; nothing else changes. Best
// effort: a config file git does not report, or one on Windows (ACLs, not
// mode bits), is left alone.
func keepSystemConfigReadable(git func(args ...string) (string, error)) {
	if runtime.GOOS == "windows" {
		return
	}
	origin, err := git("config", "--system", "--show-origin", "--get", "core.hooksPath")
	if err != nil {
		return
	}
	// "file:/etc/gitconfig	/usr/local/lib/..."
	path, _, _ := strings.Cut(strings.TrimPrefix(origin, "file:"), "\t")
	path = strings.TrimSpace(path)
	if path == "" || !filepath.IsAbs(path) {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if mode := info.Mode().Perm(); mode&0o044 != 0o044 {
		_ = os.Chmod(path, mode|0o044)
	}
}

// Uninstall restores the system core.hooksPath that was there before and
// removes the hooks. A core.hooksPath somebody has since pointed elsewhere
// is left alone.
func Uninstall(o Options) error {
	dir := o.dir()
	if git, err := o.git(); err == nil {
		current, err := git("config", "--system", "--get", "core.hooksPath")
		if err != nil && !errors.Is(err, errUnset) {
			return err
		}
		if samePath(current, dir) {
			prev := ""
			if raw, err := os.ReadFile(filepath.Join(dir, previousFile)); err == nil {
				prev = strings.TrimSpace(string(raw))
			}
			if prev != "" {
				_, err = git("config", "--system", "core.hooksPath", prev)
			} else {
				_, err = git("config", "--system", "--unset", "core.hooksPath")
			}
			if err != nil {
				return err
			}
		}
	}
	return removeOurs(dir)
}

// Installed reports whether the hooks directory exists: the agent keeps the
// configuration in place on start only where install put it there.
func Installed(dir string) bool {
	if dir == "" {
		dir = DefaultDir()
	}
	data, err := os.ReadFile(filepath.Join(dir, "pre-push"))
	return err == nil && bytes.Contains(data, []byte(Marker))
}

// removeOurs deletes the hooks this package wrote and the directory if that
// leaves it empty; nothing it did not write.
func removeOurs(dir string) error {
	for _, name := range HookNames {
		p := filepath.Join(dir, name)
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if bytes.Contains(data, []byte(Marker)) {
			if err := os.Remove(p); err != nil {
				return fmt.Errorf("githook: %w", err)
			}
		}
	}
	_ = os.Remove(filepath.Join(dir, previousFile))
	if entries, err := os.ReadDir(dir); err == nil && len(entries) == 0 {
		_ = os.Remove(dir)
	}
	return nil
}

func writeIfChanged(path string, data []byte, mode os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		// Unchanged: touch nothing when the mode is right too. The agent's
		// systemd sandbox makes this directory read-only on most starts, and
		// a no-op chmod there fails with EROFS.
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm() == mode.Perm() {
			return nil
		}
		return os.Chmod(path, mode)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return fmt.Errorf("githook: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("githook: %w", err)
	}
	return os.Chmod(path, mode)
}

// configPath is how the directory is written into git's configuration:
// forward slashes, which Git for Windows reads everywhere.
func configPath(dir string) string { return filepath.ToSlash(dir) }

func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ca, cb := filepath.Clean(filepath.FromSlash(a)), filepath.Clean(filepath.FromSlash(b))
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
