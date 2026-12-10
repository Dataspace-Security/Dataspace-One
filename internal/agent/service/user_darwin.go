//go:build darwin

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

// A per-user install on macOS: the same plist as the daemon, as a LaunchAgent
// in the user's own Library, bootstrapped into their GUI session. No sudo.
//
// Never executed: there is no Mac here. See docs/AGENT.md#verification-status.

func userPlistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("service: find the home directory: %w", err)
	}
	return filepath.Join(home, "Library", "LaunchAgents", Label+".plist"), nil
}

// removeLegacyUser unloads and deletes the LaunchAgent an agent from before
// the DSS One name registered (com.dataspace.dlp.agent).
func removeLegacyUser() {
	_ = exec.Command("launchctl", "bootout", guiDomain()+"/"+LegacyLabel).Run()
	if home, err := os.UserHomeDir(); err == nil {
		_ = os.Remove(filepath.Join(home, "Library", "LaunchAgents", LegacyLabel+".plist"))
	}
}

func guiDomain() string { return "gui/" + strconv.Itoa(os.Getuid()) }

func installUser(d Definition) error {
	body, err := d.LaunchdPlist()
	if err != nil {
		return err
	}
	path, err := userPlistPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("service: create %s: %w", filepath.Dir(path), err)
	}
	// A re-run: unload the old job first, or bootstrap refuses a loaded label.
	_ = exec.Command("launchctl", "bootout", guiDomain()+"/"+Label).Run()
	removeLegacyUser()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		return fmt.Errorf("service: write %s: %w", path, err)
	}
	if out, err := exec.Command("launchctl", "bootstrap", guiDomain(), path).CombinedOutput(); err != nil {
		return fmt.Errorf("service: launchctl bootstrap %s: %w: %s", guiDomain(), err, out)
	}
	return nil
}

func uninstallUser(string) error {
	_ = exec.Command("launchctl", "bootout", guiDomain()+"/"+Label).Run()
	removeLegacyUser()
	path, err := userPlistPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("service: remove %s: %w", path, err)
	}
	return nil
}
