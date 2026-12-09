package agentapi_test

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/baseline"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The signed ops document carries the baseline rules for the device's OS
// and an approved remediation; the device's report records results and
// settles only its own order.
func TestBaselineTravelsInTheOpsDocumentAndTheReportIsRecorded(t *testing.T) {
	f := newFixture(t)
	f.server.SetITOps(itops.New(f.env.DB, f.sealer, f.bundles, nil, nil))
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	device := uuid.MustParse(enrolled.DeviceID)
	pinned := ed25519.PublicKey(enrolled.SigningPublicKey)
	ctx := context.Background()

	var osName string
	if err := f.env.DB.InTenant(ctx, f.tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select os from devices where id = $1`, device).Scan(&osName)
	}); err != nil {
		t.Fatal(err)
	}
	os := store.OSFamily(osName)
	if os == "other" {
		t.Skipf("enrolled OS %q has no baseline", osName)
	}
	if doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID); doc.Baseline != nil || doc.WUfB != nil {
		t.Fatalf("default document carries %+v / %+v", doc.Baseline, doc.WUfB)
	}
	if _, err := f.env.DB.CreateBaseline(ctx, f.tenant.ID, "alice", store.BaselineInput{Name: "L1", OS: os, Builtin: "level1"}); err != nil {
		t.Fatal(err)
	}
	var rule string
	for _, c := range baseline.Catalog() {
		if c.OS == os && c.Remediable {
			rule = c.ID
			break
		}
	}
	rs, err := f.env.DB.ApproveRemediation(ctx, f.tenant.ID, "alice", rule, protocol.BaselineRemediate, "fix", []uuid.UUID{device}, 0)
	if err != nil {
		t.Fatal(err)
	}
	doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID)
	if doc.Baseline == nil || len(doc.Baseline.Rules) != len(baseline.Level1(os)) || len(doc.Baseline.Orders) != 1 ||
		doc.Baseline.Orders[0].ID != rs[0].ID.String() {
		t.Fatalf("baseline in document = %+v", doc.Baseline)
	}

	now := time.Now().UTC()
	rep := protocol.BaselineReport{
		Results: []protocol.BaselineResult{{RuleID: rule, Status: protocol.BaselinePass, Observed: "ok", CheckedAt: now}},
		Orders:  []protocol.BaselineOrderResult{{OrderID: rs[0].ID.String(), RuleID: rule, State: protocol.BaselineOrderApplied, Previous: "x", At: now}},
	}
	if resp, body := f.post(t, f.client(cert), protocol.BaselineReportPath, rep); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report = %d %s", resp.StatusCode, body)
	}
	if doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID); len(doc.Baseline.Orders) != 0 {
		t.Fatalf("settled order still sent: %+v", doc.Baseline.Orders)
	}
	view, err := f.env.DB.BaselineComplianceView(ctx, f.tenant.ID)
	if err != nil || len(view.Results) != 1 || view.Results[0].Status != protocol.BaselinePass {
		t.Fatalf("compliance = %+v (%v)", view, err)
	}
	if resp, _ := f.post(t, f.client(cert), protocol.BaselineReportPath, map[string]any{"results": "nope"}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed = %d", resp.StatusCode)
	}
}
