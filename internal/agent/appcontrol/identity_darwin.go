//go:build darwin

package appcontrol

import (
	"context"
	"os/exec"
	"strings"
)

// lookupIdentity reads the code signature with codesign(1). An app bundle's
// executable carries its bundle's signature; codesign reports the leaf
// authority (Developer ID Application: Name (TEAMID)) and the team. It
// does not ask Gatekeeper whether the signature is still trusted
// (notarisation, revocation); that is spctl's job and the operating
// system's, at first launch.
func lookupIdentity(exe string) Identity {
	ctx, cancel := context.WithTimeout(context.Background(), identityTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "-dvv", exe) // #nosec G204 -- codesign with the executable path as one argument
	out, err := cmd.CombinedOutput()
	if err != nil && !strings.Contains(string(out), "Authority=") {
		return Identity{}
	}
	return ParseCodesign(string(out))
}
