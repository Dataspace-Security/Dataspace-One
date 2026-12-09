package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/installtag"
)

// runFindDownloadCode prints the enrolment code that came with a downloaded
// installer, for the package's install step (deploy/unix/postinstall.sh):
// the person double-clicked a .pkg, .deb or .rpm and typed nothing.
//
//	find-download-code -package <path>   macOS: the .pkg Installer is running
//	find-download-code                   Linux: look at recent downloads
//
// The code is looked for in the browser's record of the download and in the
// file's name; for a .pkg opened from a mounted .dmg, in the .dmg's.
func runFindDownloadCode(args []string) error {
	fs := flag.NewFlagSet("find-download-code", flag.ExitOnError)
	pkg := fs.String("package", "", "the installer package being installed")
	_ = fs.Parse(args)

	code := ""
	if *pkg != "" {
		code = installtag.FromFile(*pkg)
		if code == "" && runtime.GOOS == "darwin" && strings.HasPrefix(*pkg, "/Volumes/") {
			if out, err := exec.Command("/usr/bin/hdiutil", "info", "-plist").Output(); err == nil { // #nosec G204 -- a fixed command
				if img := installtag.ImageFor(string(out), *pkg); img != "" {
					code = installtag.FromFile(img)
				}
			}
		}
	}
	if code == "" {
		passwd, _ := os.ReadFile("/etc/passwd")
		code = installtag.ScanDownloads(installtag.Homes(string(passwd)), time.Now())
	}
	if code == "" {
		return errors.New("no enrolment code came with this installer")
	}
	fmt.Println(code)
	return nil
}
