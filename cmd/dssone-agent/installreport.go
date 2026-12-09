package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

// installErrorFile is where a failed install leaves its reason, in the
// system data directory: C:\ProgramData\Dataspace\DLP\install-error.txt on
// Windows. A package manager or the MSI shows only that the step failed; the
// agent's own message -- "an enrolment code is required", "enrollment is
// paused for this account" -- is what tells a person what to do.
const installErrorFile = "install-error.txt"

// installHint is the next step after the reason, for the common cases.
const installHint = `To install with your enrolment code, copy the command from the console
(Devices -> Add devices) and run it as administrator, for example:

  msiexec /i DataspaceOneAgent-x64.msi TOKEN=dsone1.<your code>

If the console says enrollment is paused, the account needs an active plan
before new devices can join.`

// reportInstallFailure writes the reason for a failed install to the data
// directory's install-error.txt and, on Windows, to the Application event
// log. Best effort: reporting must never hide the failure itself.
func reportInstallFailure(err error) {
	msg := fmt.Sprintf("%s  Dataspace One agent install failed: %v\n\n%s\n",
		time.Now().UTC().Format(time.RFC3339), err, installHint)
	dir := config.SystemDataDir()
	if mkErr := os.MkdirAll(dir, 0o755); mkErr == nil { // #nosec G301 G306 -- the agent data directory as the installer makes it, and an install error for administrators that holds no secret
		_ = os.WriteFile(filepath.Join(dir, installErrorFile), []byte(msg), 0o644)
	}
	writeEventLog(fmt.Sprintf("Dataspace One agent install failed: %v. %s", err, installHint))
}

// clearInstallFailure removes a report a later successful install makes
// stale.
func clearInstallFailure() {
	_ = os.Remove(filepath.Join(config.SystemDataDir(), installErrorFile))
}
