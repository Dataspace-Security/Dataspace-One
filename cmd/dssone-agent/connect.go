package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/enrolcode"
	"github.com/dataspace-security/dssone/internal/installtag"
)

// The "enter your organisation link" window (ADR 0024). An installer that
// lost the code it came with (a macOS or .rpm file renamed and copied through
// a file share) asks the person at the computer for the link their IT team
// sent, the one place anything is ever typed. A link or a bare code both
// work.

const linkPrompt = "This installer does not say which organisation to join.\n\n" +
	"Paste the DSS ONE link your IT team sent you (or the code in it):"

// linkCode is the enrolment code in what the person entered, checked.
func linkCode(text string) (string, error) {
	code := installtag.CodeIn([]byte(strings.TrimSpace(text)))
	if code == "" {
		return "", errors.New("that is not a DSS ONE link; copy the whole link your IT team sent and try again")
	}
	if _, _, err := enrolcode.Decode(code); err != nil {
		return "", fmt.Errorf("that link is incomplete (%v); copy it again in full", err)
	}
	return code, nil
}

// runPromptOrganisationLink asks the person signed in at this computer for
// the link and prints the code, for the package's install step, which runs
// as root with no window of its own (macOS Installer, a Linux software
// centre). Fails, printing nothing, when nobody is signed in to a desktop or
// they cancel.
func runPromptOrganisationLink(args []string) error {
	fs := flag.NewFlagSet("prompt-organisation-link", flag.ExitOnError)
	_ = fs.Parse(args)
	for attempt := 0; attempt < 3; attempt++ {
		text, err := askConsoleUser("Connect this computer — DSS ONE", linkPrompt)
		if err != nil {
			return err
		}
		code, err := linkCode(text)
		if err == nil {
			fmt.Println(code)
			return nil
		}
		_ = tellConsoleUser("DSS ONE", err.Error())
	}
	return errors.New("no organisation link was entered")
}

// runConnect is the Linux "Connect to your organisation" window: opened from
// the application menu, or at sign-in while the machine is not connected
// (-if-not-enrolled). It asks for the link as the signed-in person, then
// installs with it as root through the desktop's administrator prompt
// (pkexec), passing the code on standard input.
func runConnect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	quiet := fs.Bool("if-not-enrolled", false, "do nothing when this machine is already connected (the sign-in check)")
	_ = fs.Parse(args)
	if config.EnrolledIn(config.SystemDataDir()) {
		if *quiet {
			return nil
		}
		_ = tellSelf("DSS ONE", "This computer is already connected to your organisation.")
		return nil
	}
	for attempt := 0; attempt < 3; attempt++ {
		text, err := askSelf("Connect this computer — DSS ONE", strings.Replace(linkPrompt,
			"This installer does not say which organisation to join.", "DSS ONE is installed but not connected to your organisation yet.", 1))
		if err != nil {
			return nil // cancelled: ask again at the next sign-in
		}
		code, err := linkCode(text)
		if err != nil {
			_ = tellSelf("DSS ONE", err.Error())
			continue
		}
		if err := installAsAdmin(code); err != nil {
			_ = tellSelf("DSS ONE", "This computer could not be connected: "+err.Error())
			return err
		}
		_ = tellSelf("DSS ONE", "This computer is connected to your organisation and protected.")
		return nil
	}
	return nil
}

// errNoDesktop: nobody is signed in to a desktop that can show the window.
var errNoDesktop = errors.New("nobody is signed in to a desktop to ask")

// executable is this binary's path, for the administrator re-run.
func executable() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/usr/bin/dssone-agent"
}
