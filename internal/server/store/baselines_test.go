package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/baseline"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func baselineDevice(t *testing.T, env *storetest.Env, tenant uuid.UUID, host, os string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if err := env.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into devices (id, tenant_id, machine_id, hostname, os) values ($1,$2,$3,$4,$5)`,
			id, tenant, "m-"+id.String(), host, os)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestBaselineLevel1AndValidation(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "baseline-l1").ID
	ctx := context.Background()

	b, err := env.DB.CreateBaseline(ctx, tenant, "alice", store.BaselineInput{Name: "Linux L1", OS: baseline.Linux, Builtin: "level1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Rules) != len(baseline.Level1(baseline.Linux)) || !b.Enabled {
		t.Fatalf("baseline = %+v", b)
	}
	for name, in := range map[string]store.BaselineInput{
		"unknown rule": {Name: "x", OS: baseline.Linux, Rules: []baseline.Rule{{ID: "linux.nope"}}},
		"other os":     {Name: "y", OS: baseline.Linux, Rules: []baseline.Rule{{ID: "win.smbv1.disabled"}}},
		"no rules":     {Name: "z", OS: baseline.Linux},
		"bad os":       {Name: "w", OS: "beos", Rules: []baseline.Rule{{ID: "linux.disk.encryption"}}},
		"same name":    {Name: "Linux L1", OS: baseline.Linux, Rules: []baseline.Rule{{ID: "linux.disk.encryption"}}},
	} {
		if _, err := env.DB.CreateBaseline(ctx, tenant, "alice", in); !errors.Is(err, store.ErrBaselineInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A threshold is clamped to what the catalogue allows.
	c, err := env.DB.CreateBaseline(ctx, tenant, "alice", store.BaselineInput{Name: "short", OS: baseline.Linux,
		Rules: []baseline.Rule{{ID: "linux.password.min_length", Value: 3}}})
	if err != nil || c.Rules[0].Value != 8 {
		t.Fatalf("clamped = %+v (%v)", c.Rules, err)
	}
	off := false
	if u, err := env.DB.UpdateBaseline(ctx, tenant, c.ID, store.BaselineInput{Name: "short", Enabled: &off}); err != nil || u.Enabled || len(u.Rules) != 1 {
		t.Fatalf("update = %+v (%v)", u, err)
	}
	if err := env.DB.DeleteBaseline(ctx, tenant, uuid.New()); !errors.Is(err, store.ErrBaselineNotFound) {
		t.Fatalf("delete unknown: %v", err)
	}
}

// The full loop: the ops document carries the rules for the device's OS,
// a report records results and drift, an approved remediation appears in
// the document until the device reports it, and a rollback needs an
// applied remediation.
func TestBaselineReportDriftAndRemediation(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "baseline-loop").ID
	ctx := context.Background()
	linux := baselineDevice(t, env, tenant, "web-1", "linux")
	win := baselineDevice(t, env, tenant, "desk-1", "windows")

	if _, err := env.DB.CreateBaseline(ctx, tenant, "alice", store.BaselineInput{Name: "Linux", OS: baseline.Linux,
		Rules: []baseline.Rule{{ID: "linux.ssh.root_login_disabled"}, {ID: "linux.disk.encryption"}}}); err != nil {
		t.Fatal(err)
	}
	doc, err := env.DB.BaselineFor(ctx, tenant, linux)
	if err != nil || doc == nil || len(doc.Rules) != 2 || len(doc.Orders) != 0 {
		t.Fatalf("linux document = %+v (%v)", doc, err)
	}
	if doc, err := env.DB.BaselineFor(ctx, tenant, win); err != nil || doc != nil {
		t.Fatalf("windows document = %+v (%v)", doc, err)
	}

	now := time.Now().UTC()
	report := func(ssh string, orders ...protocol.BaselineOrderResult) store.BaselineReportOutcome {
		t.Helper()
		out, err := env.DB.RecordBaselineReport(ctx, tenant, linux, protocol.BaselineReport{Results: []protocol.BaselineResult{
			{RuleID: "linux.ssh.root_login_disabled", Status: ssh, Observed: "PermitRootLogin x", CheckedAt: now},
			{RuleID: "linux.disk.encryption", Status: protocol.BaselinePass, CheckedAt: now},
			{RuleID: "not.a.rule", Status: protocol.BaselinePass, CheckedAt: now},
		}, Orders: orders})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := report(protocol.BaselinePass); out.Results != 2 || out.Drifted != 0 {
		t.Fatalf("first report = %+v", out)
	}
	if out := report(protocol.BaselineFail); out.Drifted != 1 || len(out.NewFailures) != 1 {
		t.Fatalf("drift report = %+v", out)
	}
	drift, err := env.DB.ListBaselineDrift(ctx, tenant, 10)
	if err != nil || len(drift) != 1 || drift[0].FromStatus != "pass" || drift[0].ToStatus != "fail" || drift[0].Hostname != "web-1" {
		t.Fatalf("drift = %+v (%v)", drift, err)
	}
	view, err := env.DB.BaselineComplianceView(ctx, tenant)
	if err != nil || view.Devices != 1 || view.Compliant != 0 || len(view.Results) != 2 || view.Rules[0].Fail != 1 {
		t.Fatalf("compliance = %+v (%v)", view, err)
	}

	// Remediation needs a remediable rule, the right OS, and one open order at a time.
	if _, err := env.DB.ApproveRemediation(ctx, tenant, "alice", "linux.disk.encryption", protocol.BaselineRemediate, "fix", []uuid.UUID{linux}, 0); !errors.Is(err, store.ErrBaselineInvalid) {
		t.Fatalf("report-only rule: %v", err)
	}
	if _, err := env.DB.ApproveRemediation(ctx, tenant, "alice", "linux.ssh.root_login_disabled", protocol.BaselineRemediate, "fix", []uuid.UUID{win}, 0); !errors.Is(err, store.ErrBaselineInvalid) {
		t.Fatalf("wrong os: %v", err)
	}
	if _, err := env.DB.ApproveRemediation(ctx, tenant, "alice", "linux.ssh.root_login_disabled", protocol.BaselineRollback, "undo", []uuid.UUID{linux}, 0); !errors.Is(err, store.ErrBaselineInvalid) {
		t.Fatalf("rollback with nothing applied: %v", err)
	}
	rs, err := env.DB.ApproveRemediation(ctx, tenant, "alice", "linux.ssh.root_login_disabled", protocol.BaselineRemediate, "CIS 5.2.10", []uuid.UUID{linux}, 0)
	if err != nil || len(rs) != 1 || rs[0].State != "approved" {
		t.Fatalf("approve = %+v (%v)", rs, err)
	}
	if _, err := env.DB.ApproveRemediation(ctx, tenant, "bob", "linux.ssh.root_login_disabled", protocol.BaselineRemediate, "again", []uuid.UUID{linux}, 0); !errors.Is(err, store.ErrBaselineInvalid) {
		t.Fatalf("second open order: %v", err)
	}
	doc, _ = env.DB.BaselineFor(ctx, tenant, linux)
	if len(doc.Orders) != 1 || doc.Orders[0].ID != rs[0].ID.String() || doc.Orders[0].ApprovedBy != "alice" {
		t.Fatalf("orders = %+v", doc.Orders)
	}
	// Another device cannot settle this device's order.
	if out, err := env.DB.RecordBaselineReport(ctx, tenant, win, protocol.BaselineReport{Orders: []protocol.BaselineOrderResult{
		{OrderID: rs[0].ID.String(), State: protocol.BaselineOrderApplied}}}); err != nil || out.Orders != 0 {
		t.Fatalf("foreign report = %+v (%v)", out, err)
	}
	report(protocol.BaselinePass, protocol.BaselineOrderResult{OrderID: rs[0].ID.String(), RuleID: "linux.ssh.root_login_disabled",
		State: protocol.BaselineOrderApplied, Previous: "yes", At: now})
	if doc, _ = env.DB.BaselineFor(ctx, tenant, linux); len(doc.Orders) != 0 {
		t.Fatalf("done order still sent: %+v", doc.Orders)
	}
	rb, err := env.DB.ApproveRemediation(ctx, tenant, "alice", "linux.ssh.root_login_disabled", protocol.BaselineRollback, "breaks backups", []uuid.UUID{linux}, 0)
	if err != nil || rb[0].RollsBack == nil || *rb[0].RollsBack != rs[0].ID {
		t.Fatalf("rollback = %+v (%v)", rb, err)
	}
	list, err := env.DB.ListRemediations(ctx, tenant, 10)
	if err != nil || len(list) != 2 || list[1].Previous != "yes" || list[1].State != "applied" {
		t.Fatalf("remediations = %+v (%v)", list, err)
	}
}
