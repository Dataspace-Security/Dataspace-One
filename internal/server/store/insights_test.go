package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// 0620: every EPSS import leaves a point of history (by trigger), the
// 30-day change is read from it, and deployment risk counts each target by
// its last finished state.
func TestEPSSHistoryAndVendorOutcomes(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()
	now := time.Now().UTC()
	put := func(cve string, epss float64, at time.Time) {
		t.Helper()
		if err := testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				insert into patch_cve_scores (tenant_id, cve_id, epss, scored_at) values ($1, $2, $3, $4)
				on conflict (tenant_id, cve_id) do update set epss = excluded.epss, scored_at = excluded.scored_at`,
				tenant.ID, cve, epss, at)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("CVE-2026-1000", 0.05, now.AddDate(0, 0, -40))
	put("CVE-2026-1000", 0.10, now.AddDate(0, 0, -20))
	put("CVE-2026-1000", 0.30, now)
	put("CVE-2026-2000", 0.50, now.AddDate(0, 0, -10))
	put("CVE-2026-2000", 0.20, now)
	put("CVE-2026-3000", 0.40, now) // one point: no change to report

	var n int
	if err := adminConn(t).QueryRow(ctx, `select count(*) from patch_cve_score_history where tenant_id = $1`, tenant.ID).Scan(&n); err != nil || n != 6 {
		t.Fatalf("history rows = %d %v", n, err)
	}
	deltas, err := testDB.EPSSDeltas(ctx, tenant.ID, now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	near := func(a, b float64) bool { return a-b < 1e-6 && b-a < 1e-6 }
	// From the point on or before the window's start (0.05, 40 days ago).
	if !near(deltas["CVE-2026-1000"], 0.25) {
		t.Errorf("1000 delta = %v", deltas["CVE-2026-1000"])
	}
	// No point before the window: from its first point in it.
	if !near(deltas["CVE-2026-2000"], -0.30) {
		t.Errorf("2000 delta = %v", deltas["CVE-2026-2000"])
	}
	if _, ok := deltas["CVE-2026-3000"]; ok {
		t.Error("a single point has no change")
	}

	// Another tenant reads none of it.
	other := newTenant(t, "beta")
	if d, err := testDB.EPSSDeltas(ctx, other.ID, now.AddDate(0, 0, -30)); err != nil || len(d) != 0 {
		t.Fatalf("other tenant = %v %v", d, err)
	}

	// Two vendors: Acme's target e1 failed then succeeded (one success),
	// e2 failed; Beta's one install verified.
	if err := testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into patch_bundles (id, tenant_id, bundle_id, state, filename, file_sha256, file_size, received_at)
			values ($1, $2, 'b', 'validated', 'b.pmb', '00000000', 1, now())`, store.NewID(), tenant.ID); err != nil {
			return err
		}
		for _, p := range []struct{ id, vendor string }{{"acme-1", "Acme"}, {"beta-1", "Beta"}} {
			if _, err := tx.Exec(ctx, `
				insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
					product_code, severity, release_date, file_name, size, sha256, source_url, quarantine_path, state, state_at, created_at)
				values ($1, $2, $3, 'b', 't', $4, 'msu', '1', '', '', 'important', '', 'f', 1, 'x', '', '', 'approved', 'now', 'now')`,
				store.NewID(), tenant.ID, p.id, p.vendor); err != nil {
				return err
			}
		}
		for i, h := range []struct{ ep, pkg, state string }{
			{"e1", "acme-1", "failed"}, {"e1", "acme-1", "installed"}, {"e2", "acme-1", "failed"},
			{"e3", "beta-1", "verified"}, {"e4", "beta-1", "downloading"},
		} {
			if _, err := tx.Exec(ctx, `insert into patch_endpoint_history (tenant_id, endpoint_id, package_id, state, reported_at)
				values ($1, $2, $3, $4, $5)`, tenant.ID, h.ep, h.pkg, h.state, now.Add(time.Duration(i)*time.Minute-time.Hour)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	out, err := testDB.VendorInstallOutcomes(ctx, tenant.ID, now.AddDate(0, 0, -180))
	if err != nil {
		t.Fatal(err)
	}
	if out["acme"] != (store.InstallOutcome{Installs: 2, Failures: 1}) || out["beta"] != (store.InstallOutcome{Installs: 1}) {
		t.Fatalf("outcomes = %+v", out)
	}
	last, err := testDB.LastSuccessfulInstalls(ctx, tenant.ID)
	if err != nil || len(last) != 2 {
		t.Fatalf("last installs = %v %v", last, err)
	}
	fails, err := testDB.InstallFailuresByPackageDay(ctx, tenant.ID, now.AddDate(0, 0, -15), now)
	if err != nil {
		t.Fatal(err)
	}
	var acme store.DailyCount
	for _, c := range fails {
		if c.Key == "acme-1" {
			acme.Count += c.Count
			acme.Total += c.Total
			if now.Sub(c.Day) < 0 || now.Sub(c.Day) > 24*time.Hour+time.Second {
				t.Errorf("bucket start %v is not the last 24 hours", c.Day)
			}
		}
	}
	if acme.Count != 2 || acme.Total != 3 {
		t.Fatalf("acme failures = %+v", acme)
	}
}

// Findings keep a person's status across passes; a pass that no longer
// raises one resolves it.
func TestInsightFindingsUpsertAndResolve(t *testing.T) {
	tenant := newTenant(t, "alpha")
	ctx := context.Background()
	now := time.Now().UTC()
	f := store.InsightFinding{Area: "platform", Kind: "checkin_drop", SubjectKind: "site", SubjectID: "Pune",
		Severity: "high", Title: "drop", DedupeKey: "k1"}
	var id = f.ID
	if err := testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		got, err := testDB.UpsertInsightFindingsTx(ctx, tx, tenant.ID, []store.InsightFinding{f}, now)
		if err != nil {
			return err
		}
		id = got[0].ID
		_, err = testDB.SetInsightFindingStatusTx(ctx, tx, id, "acknowledged", "looking", [16]byte{}, now)
		return err
	}); err == nil {
		t.Fatal("a status by no user should fail the foreign key")
	}
	if err := testDB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		got, err := testDB.UpsertInsightFindingsTx(ctx, tx, tenant.ID, []store.InsightFinding{f}, now)
		if err != nil {
			return err
		}
		id = got[0].ID
		f.Title = "drop, refreshed"
		again, err := testDB.UpsertInsightFindingsTx(ctx, tx, tenant.ID, []store.InsightFinding{f}, now.Add(time.Hour))
		if err != nil {
			return err
		}
		if again[0].ID != id || again[0].Title != "drop, refreshed" || !again[0].FirstSeen.Equal(got[0].FirstSeen) {
			t.Errorf("upsert = %+v", again[0])
		}
		claimed, err := testDB.ClaimInsightNotificationsTx(ctx, tx, "platform", now)
		if err != nil || len(claimed) != 1 {
			t.Errorf("claim = %v %v", claimed, err)
		}
		claimed, _ = testDB.ClaimInsightNotificationsTx(ctx, tx, "platform", now)
		if len(claimed) != 0 {
			t.Errorf("claimed twice: %v", claimed)
		}
		n, err := testDB.ResolveMissingInsightFindingsTx(ctx, tx, "platform", []string{}, now)
		if err != nil || n != 1 {
			t.Errorf("resolve = %d %v", n, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	open, err := testDB.ListInsightFindings(ctx, tenant.ID, store.InsightFilter{Area: "platform"})
	if err != nil || len(open) != 0 {
		t.Fatalf("open after resolve = %v %v", open, err)
	}
	resolved, _ := testDB.ListInsightFindings(ctx, tenant.ID, store.InsightFilter{Area: "platform", Status: "resolved"})
	if len(resolved) != 1 || resolved[0].StatusNote != "no longer observed" {
		t.Fatalf("resolved = %+v", resolved)
	}
}
