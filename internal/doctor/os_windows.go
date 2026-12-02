//go:build windows

package doctor

import (
	"os/exec"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/service"
)

func readService() (ServiceFact, bool) {
	out, err := exec.Command("sc.exe", "qc", service.Name).CombinedOutput()
	text := string(out)
	if err != nil && strings.Contains(strings.ToLower(text), "does not exist") {
		return ServiceFact{}, false
	}
	if err != nil && strings.TrimSpace(text) == "" {
		return ServiceFact{}, false
	}
	upper := strings.ToUpper(text)
	enabled := !strings.Contains(upper, "DISABLED")
	q, _ := exec.Command("sc.exe", "query", service.Name).CombinedOutput()
	active := strings.Contains(strings.ToUpper(string(q)), "RUNNING")
	detail := "installed"
	if !enabled {
		detail = "disabled"
	} else if !active {
		detail = "stopped"
	}
	return ServiceFact{Installed: true, Enabled: enabled, Active: active, Detail: detail}, true
}

func readTime() (TimeFact, bool) {
	out, err := exec.Command("w32tm", "/query", "/status").CombinedOutput()
	active := err == nil && !strings.Contains(strings.ToLower(string(out)), "the service has not been started")
	return TimeFact{Active: active}, true
}

func applyRepair(kind string) error {
	switch kind {
	case RepairService:
		// "start= auto" is parsed by sc as one argument; the space after
		// the equals sign is required by sc itself.
		if out, err := exec.Command("sc.exe", "config", service.Name, "start= auto").CombinedOutput(); err != nil {
			return repairError(out, err)
		}
		if out, err := exec.Command("sc.exe", "start", service.Name).CombinedOutput(); err != nil {
			if strings.Contains(strings.ToUpper(string(out)), "RUNNING") {
				return nil
			}
			return repairError(out, err)
		}
		return nil
	case RepairTime:
		_, _ = exec.Command("sc.exe", "config", "w32time", "start= auto").CombinedOutput()
		_, _ = exec.Command("sc.exe", "start", "w32time").CombinedOutput()
		out, err := exec.Command("w32tm", "/resync", "/nowait").CombinedOutput()
		if err != nil {
			return repairError(out, err)
		}
		return nil
	default:
		return nil
	}
}
