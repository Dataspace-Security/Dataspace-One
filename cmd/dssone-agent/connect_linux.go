//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/dataspace-security/dssone/internal/desktop"
)

// findDesktop is the first person signed in to a desktop.
func findDesktop() (desktop.Session, error) {
	if all := desktop.Sessions(); len(all) > 0 {
		return all[0], nil
	}
	return desktop.Session{}, errNoDesktop
}

// dialog runs zenity or kdialog; as is the person to run it as (root asks
// in their session), "" for this process.
func dialog(as *desktop.Session, ask bool, title, text string) (string, error) {
	var cmds [][]string
	if ask {
		cmds = [][]string{
			{"zenity", "--entry", "--title=" + title, "--text=" + text, "--width=520", "--timeout=600"},
			{"kdialog", "--title", title, "--inputbox", text},
		}
	} else {
		cmds = [][]string{
			{"zenity", "--info", "--title=" + title, "--text=" + text, "--width=420"},
			{"kdialog", "--title", title, "--msgbox", text},
		}
	}
	for _, c := range cmds {
		path, err := exec.LookPath(c[0])
		if err != nil {
			continue
		}
		var cmd *exec.Cmd
		if as != nil {
			cmd = as.Command(context.Background(), append([]string{path}, c[1:]...)...)
		} else {
			cmd = exec.Command(path, c[1:]...) // #nosec G204 -- a fixed dialog program
		}
		out, err := cmd.Output()
		if err != nil {
			return "", errors.New("cancelled")
		}
		return strings.TrimSpace(string(out)), nil
	}
	return "", errors.New("no dialog program (zenity or kdialog) is installed")
}

func askConsoleUser(title, text string) (string, error) {
	s, err := findDesktop()
	if err != nil {
		return "", err
	}
	return dialog(&s, true, title, text)
}

func tellConsoleUser(title, text string) error {
	s, err := findDesktop()
	if err != nil {
		return err
	}
	_, err = dialog(&s, false, title, text)
	return err
}

func askSelf(title, text string) (string, error) { return dialog(nil, true, title, text) }

func tellSelf(title, text string) error {
	_, err := dialog(nil, false, title, text)
	return err
}

// installAsAdmin runs `install -token-stdin` as root through the desktop's
// administrator prompt (pkexec), with the code on standard input.
func installAsAdmin(code string) error {
	pk, err := exec.LookPath("pkexec")
	if err != nil {
		return errors.New("this system has no administrator prompt (pkexec)")
	}
	cmd := exec.Command(pk, executable(), "install", "-token-stdin") // #nosec G204 -- this agent's own binary
	cmd.Stdin = strings.NewReader(code + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return fmt.Errorf("%s", lines[len(lines)-1])
	}
	return nil
}
