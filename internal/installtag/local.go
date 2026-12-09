package installtag

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// FromFile finds the code for an installer file on this machine: what the
// browser recorded about its download (downloadRecord), then its name.
func FromFile(path string) string {
	for _, rec := range downloadRecord(path) {
		if c := CodeIn(rec); c != "" {
			return c
		}
	}
	return CodeIn([]byte(filepath.Base(path)))
}

// packageName matches the agent's installers as browsers save them,
// including a "(1)" added to a second copy.
var packageName = regexp.MustCompile(`(?i)^(dssone-agent|DataspaceOneAgent|DSS-ONE-Agent)[^/]*\.(deb|rpm|pkg|dmg)$`)

// ScanDownloads looks for the newest agent package downloaded in the last
// six hours in people's Downloads folders under homes (and in tmp), and
// returns the code it carries. For a package manager that installed a file
// without saying which (a Linux software centre).
func ScanDownloads(homes []string, now time.Time) string {
	type cand struct {
		path string
		mod  time.Time
	}
	var found []cand
	dirs := []string{os.TempDir()}
	for _, h := range homes {
		dirs = append(dirs, filepath.Join(h, "Downloads"), filepath.Join(h, "downloads"))
	}
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !packageName.MatchString(e.Name()) {
				continue
			}
			fi, err := e.Info()
			if err != nil || now.Sub(fi.ModTime()) > 6*time.Hour {
				continue
			}
			found = append(found, cand{filepath.Join(d, e.Name()), fi.ModTime()})
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].mod.After(found[j].mod) })
	for _, c := range found {
		if code := FromFile(c.path); code != "" {
			return code
		}
	}
	return ""
}

// Homes lists the home folders in an /etc/passwd (uid 1000 and up), and /root.
func Homes(passwd string) []string {
	out := []string{"/root"}
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		if len(f[2]) >= 4 && strings.HasPrefix(f[5], "/") {
			out = append(out, f[5])
		}
	}
	if fi, err := os.Stat("/Users"); err == nil && fi.IsDir() {
		if entries, err := os.ReadDir("/Users"); err == nil {
			for _, e := range entries {
				if e.IsDir() && e.Name() != "Shared" {
					out = append(out, filepath.Join("/Users", e.Name()))
				}
			}
		}
	}
	return out
}
