//go:build darwin

package main

import (
	"errors"
	"os/exec"
	"os/user"
	"strings"
)

// consoleUser is the person at the Mac's screen (owner of /dev/console).
func consoleUser() (name, uid string, err error) {
	out, err := exec.Command("/usr/bin/stat", "-f%Su", "/dev/console").Output()
	if err != nil {
		return "", "", errNoDesktop
	}
	name = strings.TrimSpace(string(out))
	if name == "" || name == "root" || name == "loginwindow" {
		return "", "", errNoDesktop
	}
	u, err := user.Lookup(name)
	if err != nil {
		return "", "", errNoDesktop
	}
	return name, u.Uid, nil
}

// applescript quotes s as an AppleScript string.
func applescript(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// asConsoleUser runs osascript in the console user's session: the
// installer's step runs as root, which has no window of its own.
func asConsoleUser(script string) (string, error) {
	name, uid, err := consoleUser()
	if err != nil {
		return "", err
	}
	out, err := exec.Command("/bin/launchctl", "asuser", uid, "/usr/bin/sudo", "-u", name, "/usr/bin/osascript", "-e", script).Output() // #nosec G204 -- fixed programs; the text is quoted
	if err != nil {
		return "", errors.New("cancelled")
	}
	return strings.TrimSpace(string(out)), nil
}

func askConsoleUser(title, text string) (string, error) {
	return asConsoleUser(`text returned of (display dialog ` + applescript(text) +
		` default answer "" with title ` + applescript(title) +
		` buttons {"Cancel", "Connect"} default button "Connect" giving up after 600)`)
}

func tellConsoleUser(title, text string) error {
	_, err := asConsoleUser(`display dialog ` + applescript(text) + ` with title ` + applescript(title) + ` buttons {"OK"} default button "OK" giving up after 120`)
	return err
}

func askSelf(title, text string) (string, error) { return askConsoleUser(title, text) }
func tellSelf(title, text string) error          { return tellConsoleUser(title, text) }

func installAsAdmin(string) error {
	return errors.New("on a Mac, open the DSS ONE installer again")
}
