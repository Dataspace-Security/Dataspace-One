//go:build darwin

package selfupdate

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// launchInstaller writes a one-shot launchd daemon (DarwinJobPlist) into the
// update directory and bootstraps it into the system domain, where it runs
// /usr/sbin/installer apart from the agent's own job.
//
// Compiled for darwin on every build; not run here (no Mac).
func launchInstaller(j Job) error {
	plist := filepath.Join(filepath.Dir(j.Result), j.Name+".plist")
	if err := os.WriteFile(plist, DarwinJobPlist(j), 0o644); err != nil { // #nosec G306 -- launchd requires a plist others may read; root owns it
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// A job of the same name left from an earlier attempt would make the
	// bootstrap fail.
	_ = exec.CommandContext(ctx, "/bin/launchctl", "bootout", "system/"+j.Name).Run()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, "/bin/launchctl", "bootstrap", "system", plist)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("selfupdate: launchctl could not start the install: %v: %s", err,
			strings.TrimSpace(out.String()))
	}
	return nil
}
