//go:build linux

package selfupdate

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// launchInstaller starts a .deb or .rpm install as a transient systemd
// service (SystemdRunArgv) and returns once systemd has queued it. The agent
// runs systemd-run and nothing else; it is in /usr/bin, which the app gate
// never asks about. systemd-run reaches systemd over its private socket in
// /run/systemd, which the agent unit's ProtectSystem=strict leaves reachable
// (a socket is connected to, not written).
func launchInstaller(j Job) error {
	installer, err := LinuxInstallerArgv(j.Kind, j.Package, j.Rollback, exec.LookPath)
	if err != nil {
		return err
	}
	run, err := exec.LookPath("systemd-run")
	if err != nil {
		return fmt.Errorf("selfupdate: systemd-run is not on this machine, so the package cannot be installed "+
			"outside the agent's service: %w", err)
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	argv := SystemdRunArgv(run, sh, j, installer)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- system programs found by LookPath; every variable part is a separate argument
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("selfupdate: systemd-run could not start the install: %v: %s", err,
			strings.TrimSpace(out.String()))
	}
	return nil
}
