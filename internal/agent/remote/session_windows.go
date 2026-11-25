//go:build windows

package remote

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// ActiveSessionUser reports the account signed in to the active desktop
// session, from the computer-system object: the user at the screen, whose
// helper a remote session should reach. Not the service account the agent
// runs as. Empty when the lookup fails, and then the helper channel is left
// open to every local user, as before.
//
// Not verified on Windows: compiles and vets, never executed. See docs/AGENT.md.
func ActiveSessionUser() (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell",
		"-NoProfile", "-NonInteractive", "-Command",
		"(Get-CimInstance -ClassName Win32_ComputerSystem).UserName").Output()
	if err != nil {
		return "", false
	}
	name := strings.TrimSpace(string(out))
	if name == "" || name == "0" || strings.EqualFold(name, "0") {
		return "", false
	}
	return name, true
}
