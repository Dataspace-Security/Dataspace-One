//go:build linux

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// A per-user install on Linux: a systemd user unit, which the user's own
// systemd instance starts when they sign in. No root needed.

func userUnitPath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("service: find the user's config directory: %w", err)
	}
	return filepath.Join(base, "systemd", "user", UnitName+".service"), nil
}

// removeLegacyUser stops and deletes the user unit an agent from before the
// DSS One name registered (DataspaceDLPAgent.service). Nothing to do, and no
// error, when there is none.
func removeLegacyUser() {
	base, err := os.UserConfigDir()
	if err != nil {
		return
	}
	path := filepath.Join(base, "systemd", "user", LegacyName+".service")
	if _, err := os.Stat(path); err != nil {
		return
	}
	_ = exec.Command("systemctl", "--user", "disable", "--now", LegacyName).Run()
	_ = os.Remove(path)
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
}

func installUser(d Definition) error {
	body, err := d.SystemdUnit()
	if err != nil {
		return err
	}
	path, err := userUnitPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- the per-user autostart directory, read by the desktop session
		return fmt.Errorf("service: create %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil { // #nosec G306 -- an autostart entry, read by the desktop session
		return fmt.Errorf("service: write %s: %w", path, err)
	}
	removeLegacyUser()
	if out, err := exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("service: systemctl --user daemon-reload: %w: %s "+
			"(a per-user install needs a systemd user session: sign in at the desktop or over SSH rather than with su)", err, out)
	}
	if out, err := exec.Command("systemctl", "--user", "enable", "--now", UnitName).CombinedOutput(); err != nil {
		return fmt.Errorf("service: systemctl --user enable: %w: %s", err, out)
	}
	return nil
}

func uninstallUser(string) error {
	_ = exec.Command("systemctl", "--user", "disable", "--now", UnitName).Run()
	removeLegacyUser()
	path, err := userUnitPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("service: remove %s: %w", path, err)
	}
	_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
	return nil
}
