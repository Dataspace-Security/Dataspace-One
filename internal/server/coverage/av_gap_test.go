package coverage

import (
	"slices"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Rule 22: a security product known not to exclude the agent is a warning
// gap naming what it scans; one whose exclusions cannot be read is not.
func TestAVExclusionMissingGap(t *testing.T) {
	d := healthy()
	d.SecurityProducts = []protocol.SecurityProduct{
		{ID: "crowdstrike", Name: "CrowdStrike Falcon", Running: true, Exclusions: protocol.ExclusionsUnknown},
	}
	if got := kinds(d, DefaultOptions()); slices.Contains(got, GapAVExclusionMissing) {
		t.Fatalf("unknown exclusions are not a gap: %v", got)
	}
	d.SecurityProducts = append(d.SecurityProducts, protocol.SecurityProduct{
		ID: "defender", Name: "Microsoft Defender Antivirus", Running: true,
		Exclusions: protocol.ExclusionsMissing, Missing: []string{`C:\ProgramData\DSSONE`},
	})
	gaps := Derive(d, now, DefaultOptions())
	var g *Gap
	for i := range gaps {
		if gaps[i].Kind == GapAVExclusionMissing {
			g = &gaps[i]
		}
	}
	if g == nil || g.Severity != "warning" || !strings.Contains(g.Detail, `C:\ProgramData\DSSONE`) ||
		!strings.Contains(g.Title, "Microsoft Defender") {
		t.Fatalf("gap = %+v", g)
	}
	if len(Actionable(gaps)) == 0 {
		t.Fatal("a missing exclusion is actionable")
	}
}
