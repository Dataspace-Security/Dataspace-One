//go:build !linux && !windows

package doctor

import (
	"os/exec"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/service"
)

func readService() (ServiceFact, bool) {
	out, err := exec.Command("launchctl", "print", "system/"+service.Label).CombinedOutput()
	if err != nil {
		return ServiceFact{}, false
	}
	text := string(out)
	disabled := strings.Contains(text, "disabled = 1") || strings.Contains(text, "state = not running")
	active := strings.Contains(text, "state = running")
	return ServiceFact{Installed: true, Enabled: !disabled, Active: active, Detail: "launchd"}, true
}

func readTime() (TimeFact, bool) {
	out, err := exec.Command("systemsetup", "-getusingnetworktime").CombinedOutput()
	if err != nil {
		return TimeFact{}, false
	}
	active := strings.Contains(strings.ToLower(string(out)), "on")
	return TimeFact{Active: active}, true
}

func applyRepair(kind string) error {
	switch kind {
	case RepairService:
		if out, err := exec.Command("launchctl", "enable", "system/"+service.Label).CombinedOutput(); err != nil {
			return repairError(out, err)
		}
		out, err := exec.Command("launchctl", "kickstart", "-k", "system/"+service.Label).CombinedOutput()
		if err != nil {
			return repairError(out, err)
		}
		return nil
	case RepairTime:
		out, err := exec.Command("systemsetup", "-setusingnetworktime", "on").CombinedOutput()
		if err != nil {
			return repairError(out, err)
		}
		return nil
	default:
		return nil
	}
}
