package patch

import "strings"

// Kernel live patching as a compliance input (PRD 7.6).
//
// A Linux agent reports Canonical Livepatch or kpatch as inventory: a
// "livepatch" item with the state ("applied", "nothing-to-apply", "none"...)
// and one "livepatch_cve" item per CVE the live patch applied to the running
// kernel fixes. A missing kernel package whose every CVE is so fixed counts
// like a compensating control: the device is protected now, the package is
// still shown as not installed, and the device page says it is live-patched.
// A package with no known CVEs is never covered: nothing proves the live
// patch addresses it.

const (
	livepatchKind    = "livepatch"
	livepatchCVEKind = "livepatch_cve"
)

// livepatchCovers: every CVE in cves is fixed by an applied live patch on e.
func livepatchCovers(e Endpoint, cves []string) bool {
	if len(cves) == 0 || !strings.EqualFold(e.OS, "linux") {
		return false
	}
	fixed := map[string]bool{}
	applied := false
	for _, it := range e.Inventory {
		switch it.Kind {
		case livepatchKind:
			applied = applied || it.Version == "applied"
		case livepatchCVEKind:
			fixed[strings.ToUpper(it.ID)] = true
		}
	}
	if !applied {
		return false
	}
	for _, c := range cves {
		if !fixed[strings.ToUpper(c)] {
			return false
		}
	}
	return true
}

// livepatchState is "<tool>: <state>" for the device page, "" when none.
func livepatchState(e Endpoint) string {
	for _, it := range e.Inventory {
		if it.Kind == livepatchKind {
			return it.ID + ": " + it.Version
		}
	}
	return ""
}
