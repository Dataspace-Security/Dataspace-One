//go:build windows

package agent

import (
	"strings"
	"testing"
)

// P1: every Windows machine has drivers bound to devices; inventory lists
// them by lowercase INF name with a version.
func TestDriverInventoryReadsTheMachine(t *testing.T) {
	items := driverInventory()
	if len(items) == 0 {
		t.Fatal("no drivers inventoried")
	}
	for _, it := range items {
		if it.Kind != "driver" || !strings.HasSuffix(it.ID, ".inf") || it.ID != strings.ToLower(it.ID) || it.Version == "" {
			t.Errorf("bad item %+v", it)
		}
		if strings.HasPrefix(it.ID, "oem") && strings.HasSuffix(it.ID, ".inf") && len(it.ID) <= len("oem1234.inf") {
			t.Logf("published name left unmapped: %s", it.ID)
		}
	}
}
