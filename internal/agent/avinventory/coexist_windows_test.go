//go:build windows

package avinventory

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// TestRealDefenderIsFoundAndRead runs against the machine's own Microsoft
// Defender, in CI's av-coexistence job (scripts/test-av-coexistence.ps1),
// which switches real-time protection on and adds no exclusion for DSS One.
// The probes must find Defender running and read its exclusions -- not be
// refused them -- and report the agent's folders as not excluded.
// Elsewhere it is skipped: a developer's Defender is not this test's to read.
func TestRealDefenderIsFoundAndRead(t *testing.T) {
	if os.Getenv("DSSONE_AV_COEXIST") != "1" {
		t.Skip("set DSSONE_AV_COEXIST=1 on a Windows machine with Defender on (CI's av-coexistence job)")
	}
	install, data := os.Getenv("DSSONE_INSTALL_DIR"), os.Getenv("DSSONE_DATA_DIR")
	if install == "" || data == "" {
		t.Fatal("DSSONE_INSTALL_DIR and DSSONE_DATA_DIR are required")
	}
	got := Detect(context.Background(), System(), "windows", []string{install, data})
	t.Logf("products: %+v", got)
	i := slices.IndexFunc(got, func(p protocol.SecurityProduct) bool { return p.ID == "defender" })
	if i < 0 {
		t.Fatal("Microsoft Defender was not found")
	}
	d := got[i]
	if !d.Running {
		t.Fatal("Defender was found but not running")
	}
	if d.Exclusions != protocol.ExclusionsMissing || len(d.Missing) != 2 {
		t.Fatalf("with no exclusion for DSS One, Defender must read as missing both folders: %+v", d)
	}
	for _, m := range d.Missing {
		if !strings.EqualFold(m, install) && !strings.EqualFold(m, data) {
			t.Fatalf("unexpected missing folder %q", m)
		}
	}
}
