//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
)

// launchFile opens path in its usual application: xdg-open on Linux, open
// on macOS.
func launchFile(path string) error {
	tool := "xdg-open"
	if runtime.GOOS == "darwin" {
		tool = "open"
	}
	return exec.Command(tool, path).Start() // #nosec G204 -- a fixed opener and the file just written
}

// showOpenError shows the reason where a double-click can see it: a desktop
// dialog when zenity or kdialog is installed, else a notification, and
// always on standard error.
func showOpenError(err error) {
	msg := err.Error()
	fmt.Fprintln(os.Stderr, "dssone-agent open:", msg)
	for _, c := range [][]string{
		{"zenity", "--warning", "--title=DSS ONE could not open this file", "--text=" + msg},
		{"kdialog", "--title", "DSS ONE could not open this file", "--sorry", msg},
		{"notify-send", "DSS ONE could not open this file", msg},
	} {
		if p, lerr := exec.LookPath(c[0]); lerr == nil {
			_ = exec.Command(p, c[1:]...).Run() // #nosec G204 -- fixed tools; the message is an argument, not a shell string
			return
		}
	}
}
