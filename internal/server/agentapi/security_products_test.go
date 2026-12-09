package agentapi_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/coverage"
	"github.com/google/uuid"
)

// Rule 22: the antivirus list a heartbeat carries is stored bounded, a
// heartbeat without it keeps what was stored, and a Defender that does not
// exclude the agent becomes the av_exclusion_missing gap.
func TestHeartbeatStoresSecurityProducts(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "WIN-AV-1")
	id := uuid.MustParse(enrolled.DeviceID)
	beat := func(products []protocol.SecurityProduct) {
		t.Helper()
		hb := protocol.Heartbeat{Health: protocol.Health{SecurityProducts: products}}
		if resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", hb); resp.StatusCode != http.StatusOK {
			t.Fatalf("heartbeat = %d %s", resp.StatusCode, body)
		}
	}
	long := strings.Repeat("x", 500)
	beat([]protocol.SecurityProduct{
		{ID: "defender", Name: "Microsoft Defender Antivirus", Running: true, Exclusions: protocol.ExclusionsMissing,
			Missing: []string{`C:\ProgramData\DSSONE`}},
		{ID: "crowdstrike", Name: "CrowdStrike Falcon", Running: true, Exclusions: "bogus", Missing: []string{"x"}},
		{ID: "other", Name: long, Exclusions: protocol.ExclusionsUnknown},
	})
	d, err := f.env.DB.DeviceCoverageState(t.Context(), f.tenant.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.SecurityProducts) != 3 {
		t.Fatalf("products = %+v", d.SecurityProducts)
	}
	if cs := d.SecurityProducts[1]; cs.Exclusions != protocol.ExclusionsUnknown || cs.Missing != nil {
		t.Fatalf("an unknown state must be stored as unknown, without a missing list: %+v", cs)
	}
	if len(d.SecurityProducts[2].Name) != 100 {
		t.Fatalf("names are clipped: %d", len(d.SecurityProducts[2].Name))
	}
	gaps := coverage.KindsOf(coverage.Derive(d, *d.LastSeenAt, coverage.DefaultOptions()))
	if !slices.Contains(gaps, coverage.GapAVExclusionMissing) {
		t.Fatalf("gaps = %v", gaps)
	}

	// An agent that did not say keeps the stored list.
	beat(nil)
	if d, _ = f.env.DB.DeviceCoverageState(t.Context(), f.tenant.ID, id); len(d.SecurityProducts) != 3 {
		t.Fatalf("a beat without the field cleared the list: %+v", d.SecurityProducts)
	}
	// Exclusions added: the gap goes.
	beat([]protocol.SecurityProduct{{ID: "defender", Name: "Microsoft Defender Antivirus", Running: true, Exclusions: protocol.ExclusionsOK}})
	d, _ = f.env.DB.DeviceCoverageState(t.Context(), f.tenant.ID, id)
	if slices.Contains(coverage.KindsOf(coverage.Derive(d, *d.LastSeenAt, coverage.DefaultOptions())), coverage.GapAVExclusionMissing) {
		t.Fatal("the gap stayed after the exclusions were added")
	}
	// Looked and found none: stored as an empty list, not left as it was.
	beat([]protocol.SecurityProduct{})
	if d, _ = f.env.DB.DeviceCoverageState(t.Context(), f.tenant.ID, id); d.SecurityProducts == nil || len(d.SecurityProducts) != 0 {
		t.Fatalf("an empty list = %#v", d.SecurityProducts)
	}
}
