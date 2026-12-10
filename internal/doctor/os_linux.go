//go:build linux

package doctor

import (
	"os/exec"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/service"
)

func readService() (ServiceFact, bool) {
	out, err := exec.Command("systemctl", "is-enabled", service.UnitName).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil && (text == "" || strings.Contains(text, "not-found") || strings.Contains(text, "No such file")) {
		return ServiceFact{}, false
	}
	enabled := text == "enabled" || text == "static" || text == "indirect" || text == "generated" || text == "alias"
	activeOut, _ := exec.Command("systemctl", "is-active", service.UnitName).CombinedOutput()
	active := strings.TrimSpace(string(activeOut)) == "active"
	return ServiceFact{Installed: true, Enabled: enabled && text != "disabled" && text != "masked", Active: active, Detail: text}, true
}

func readTime() (TimeFact, bool) {
	if !commandExists("timedatectl") && !commandExists("systemctl") {
		return TimeFact{}, false
	}
	active := false
	if out, err := exec.Command("timedatectl", "show", "-p", "NTPSynchronized", "--value").Output(); err == nil {
		active = strings.TrimSpace(string(out)) == "yes"
	}
	for _, unit := range []string{"chronyd", "chrony", "ntp", "systemd-timesyncd"} {
		out, _ := exec.Command("systemctl", "is-active", unit).Output() // #nosec G204 -- systemctl with the agent's own unit name
		if strings.TrimSpace(string(out)) == "active" {
			active = true
		}
	}
	masked := false
	if out, err := exec.Command("systemctl", "is-enabled", "systemd-timesyncd").CombinedOutput(); err != nil {
		masked = strings.TrimSpace(string(out)) == "masked"
	}
	return TimeFact{Active: active, Masked: masked && !active}, true
}

func applyRepair(kind string) error {
	switch kind {
	case RepairService:
		out, err := exec.Command("systemctl", "enable", "--now", service.UnitName).CombinedOutput()
		if err != nil {
			return repairError(out, err)
		}
		return nil
	case RepairTime:
		if out, err := exec.Command("systemctl", "is-enabled", "systemd-timesyncd").CombinedOutput(); err != nil && strings.TrimSpace(string(out)) == "masked" {
			if out, err := exec.Command("systemctl", "unmask", "systemd-timesyncd").CombinedOutput(); err != nil {
				return repairError(out, err)
			}
			if out, err := exec.Command("systemctl", "enable", "--now", "systemd-timesyncd").CombinedOutput(); err != nil {
				return repairError(out, err)
			}
		}
		out, err := exec.Command("timedatectl", "set-ntp", "true").CombinedOutput()
		if err != nil {
			return repairError(out, err)
		}
		return nil
	default:
		return nil
	}
}

func commandExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
