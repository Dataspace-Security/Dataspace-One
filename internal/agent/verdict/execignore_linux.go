package verdict

import (
	"errors"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/sys/unix"
)

// Why the app gate never asks about system program files
//
// Go starts every child process with vfork: the thread calling exec stays
// inside a raw clone syscall, where the scheduler cannot stop it, until the
// child has opened its program (and the ELF interpreter) and switched to it.
// On a machine whose home folders sit on the root filesystem the app gate's
// FAN_OPEN_PERM mount mark covers /usr/bin too, so that open waits for this
// process's own reader to answer. If the garbage collector starts a
// stop-the-world pause in that window, it waits for the vforking thread while
// the reader -- the only thing that can release it -- is held by the pause:
// the whole agent stops for good (seen live: dpkg-query for the software
// inventory, no heartbeat after start).
//
// The gate exists for people's files opened by Bluetooth and messaging apps;
// program and library files are never that. Ignore marks on the directories
// that hold them let the kernel answer those opens itself, so no exec the
// agent starts can wait on the agent.

// execDirCandidates are the directories programs and their loaders live in.
// Symlinked forms (/bin, /lib64 on merged-/usr systems) resolve to the same
// directory and are marked once.
var execDirCandidates = []string{
	"/usr/bin", "/usr/sbin", "/bin", "/sbin",
	"/usr/local/bin", "/usr/local/sbin",
	"/usr/libexec", "/usr/lib", "/lib", "/lib64", "/usr/lib64", "/usr/lib32",
}

// execDirGlobs add the multiarch library directories (ld-linux and libc live
// in /usr/lib/x86_64-linux-gnu on Debian and Ubuntu).
var execDirGlobs = []string{"/usr/lib/*-linux-gnu*", "/lib/*-linux-gnu*"}

// systemExecDirs resolves the candidates to existing, distinct directories.
func systemExecDirs(resolve func(string) (string, error), glob func(string) ([]string, error), isDir func(string) bool) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		r, err := resolve(p)
		if err != nil || seen[r] || !isDir(r) {
			return
		}
		seen[r] = true
		out = append(out, r)
	}
	for _, p := range execDirCandidates {
		add(p)
	}
	for _, g := range execDirGlobs {
		matches, _ := glob(g)
		for _, m := range matches {
			add(m)
		}
	}
	sort.Strings(out)
	return out
}

func isDirectory(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// maxPerFileIgnores bounds the fallback for kernels without FAN_MARK_IGNORE.
const maxPerFileIgnores = 20000

// ignoreSystemExecs adds ignore marks for mask on the system program and
// library directories. Kernels from 6.0 take one directory mark that covers
// every file in it, including ones installed later. Older kernels only honour
// ignore masks on the file itself, so each file present now is marked; one
// replaced by a later package upgrade loses its mark until the agent restarts.
// Returns how many marks were added.
func ignoreSystemExecs(fd int, mask uint64) int {
	dirs := systemExecDirs(filepath.EvalSymlinks, filepath.Glob, isDirectory)
	n := 0
	perFile := false
	for _, d := range dirs {
		if !perFile {
			err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_IGNORE_SURV, mask|unix.FAN_EVENT_ON_CHILD, unix.AT_FDCWD, d)
			if err == nil {
				n++
				continue
			}
			if !errors.Is(err, unix.EINVAL) {
				continue
			}
			perFile = true // pre-6.0 kernel: no directory ignore marks
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if n >= maxPerFileIgnores {
				return n
			}
			if !e.Type().IsRegular() {
				continue
			}
			if unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_IGNORED_MASK|unix.FAN_MARK_IGNORED_SURV_MODIFY, mask, unix.AT_FDCWD, filepath.Join(d, e.Name())) == nil {
				n++
			}
		}
	}
	return n
}
