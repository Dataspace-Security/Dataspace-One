package appcontrol

import (
	"os"
	"runtime"
	"strings"
)

// System trust for allow lists.
//
// An allow list that named only the tenant's applications would stop the
// operating system itself: the shell, the package manager, the service
// host. AppLocker solves this with its default rules (everything under the
// Windows folder and Program Files runs); this is the same idea for every
// platform, and it is always on in allow-list mode:
//
//   - Windows: %SystemRoot% and the Program Files folders, except the
//     subfolders of the Windows folder that ordinary users can write to
//     (Temp, Tasks, tracing, the spool, Registration\CRMLog), the well-known
//     AppLocker bypasses.
//   - macOS: /System, /usr (not /usr/local), /bin, /sbin and /Library/Apple.
//   - Linux: /usr, /bin, /sbin and /lib*.
//
// On Linux and macOS the file must also be owned by root and writable by
// nobody else: a world-writable file under /usr is not "the system's". A
// Windows ACL is not inspected; the paths above are writable only by
// administrators on a default installation, which is AppLocker's own
// assumption.

// SystemTrusted reports whether exe is one of the operating system's own
// programs, on this platform.
func SystemTrusted(exe string) bool {
	return systemTrusted(runtime.GOOS, exe, rootOwnedNotShared, windowsDirs())
}

func windowsDirs() []string {
	var out []string
	for _, v := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if d := os.Getenv(v); d != "" {
			out = append(out, d)
		}
	}
	if len(out) == 0 {
		out = []string{`C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`}
	}
	return out
}

// windowsWritable are user-writable folders under the Windows folder.
var windowsWritable = []string{`\temp\`, `\tasks\`, `\tracing\`, `\system32\spool\`, `\registration\crmlog\`,
	`\system32\tasks\`, `\syswow64\tasks\`, `\debug\`}

var unixTrusted = map[string][]string{
	"linux":  {"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/libx32/"},
	"darwin": {"/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/"},
}

func systemTrusted(goos, exe string, ownedByRoot func(string) bool, winDirs []string) bool {
	if goos == "windows" {
		p := strings.ToLower(strings.ReplaceAll(exe, "/", `\`))
		if strings.Contains(p, `\..\`) {
			return false
		}
		for _, d := range winDirs {
			d = strings.ToLower(strings.TrimRight(d, `\`)) + `\`
			if !strings.HasPrefix(p, d) {
				continue
			}
			rest := `\` + p[len(d):]
			for _, w := range windowsWritable {
				if strings.HasPrefix(rest, w) {
					return false
				}
			}
			return true
		}
		return false
	}
	if strings.Contains(exe, "/../") {
		return false
	}
	for _, prefix := range unixTrusted[goos] {
		if strings.HasPrefix(exe, prefix) {
			if goos == "darwin" && strings.HasPrefix(exe, "/usr/local/") {
				return false
			}
			return ownedByRoot == nil || ownedByRoot(exe)
		}
	}
	return false
}
