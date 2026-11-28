package store_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// TestCreateIncidentSaysWhatEachPolicyAlreadyDid: 0124 makes a policy's
// "Open an incident" choice the one that decides. The editor ticked it for
// every verdict, so a record-only policy stored before the upgrade says true
// and has never opened anything. After the upgrade its stored value must say
// false, the bundle live at the upgrade must keep the verdict rule, and
// neither that bundle nor the next publish may open an incident for it.
func TestCreateIncidentSaysWhatEachPolicyAlreadyDid(t *testing.T) {
	ctx := context.Background()
	sc := storetest.NewScratch(t, "createincident")
	mc := sc.Conn(t, "dlp_migrate")

	if err := store.MigrateThroughForTest(ctx, mc, "0123_custom_detector_rejections.sql"); err != nil {
		t.Fatalf("migrate to 0123: %v", err)
	}

	admin := sc.Conn(t, "")
	tenant, key := store.NewID(), store.NewID()
	logTrue, blockFalse, blockTrue, noAction := store.NewID(), store.NewID(), store.NewID(), store.NewID()
	doc := func(verdict string, create bool) string {
		b, _ := json.Marshal(map[string]any{
			"match":  map[string]any{"channel": []string{"usb"}},
			"action": map[string]any{"verdict": verdict, "notify_user": false, "create_incident": create},
		})
		return string(b)
	}
	// The bundle live at the upgrade: compiled from the old values, the way
	// the bundle service compiles an enabled policy (name, the default
	// severity and order of the rows seeded below, version 1, enforcing).
	compiled := func(id uuid.UUID, name, verdict string, create bool) policy.Policy {
		var d policy.PolicyDocument
		if err := json.Unmarshal([]byte(doc(verdict, create)), &d); err != nil {
			t.Fatal(err)
		}
		return policy.ApplyStage(policy.Policy{ID: id.String(), Version: 1, Name: name, Enabled: true,
			Severity: "medium", Order: 100, Match: d.Match, Action: d.Action, Exceptions: d.Exceptions},
			policy.StageEnforce)
	}
	manifest, err := json.Marshal(bundle.ManifestOf(policy.Bundle{Policies: []policy.Policy{
		compiled(logTrue, "record-usb", "log", true),
		compiled(blockFalse, "quiet-block", "block", false),
		compiled(blockTrue, "loud-block", "block", true),
	}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`insert into tenants (id, slug, name) values ($1, 'alpha', 'Alpha')`, []any{tenant}},
		{`insert into policies (id, tenant_id, name, enabled, current_version)
		  values ($2, $1, 'record-usb', true, 1), ($3, $1, 'quiet-block', true, 1),
		         ($4, $1, 'loud-block', true, 1), ($5, $1, 'odd', false, 1)`,
			[]any{tenant, logTrue, blockFalse, blockTrue, noAction}},
		{`insert into policy_versions (tenant_id, policy_id, version, document)
		  values ($1, $2, 1, $6::jsonb), ($1, $3, 1, $7::jsonb), ($1, $4, 1, $8::jsonb),
		         ($1, $5, 1, '{"match":{}}'::jsonb)`,
			[]any{tenant, logTrue, blockFalse, blockTrue, noAction,
				doc("log", true), doc("block", false), doc("block", true)}},
		// Retired, so a publish after the upgrade signs with a key of its own.
		{`insert into tenant_signing_keys (id, tenant_id, public_key, private_key, retired_at)
		  values ($2, $1, 'pub', 'sealed', now())`, []any{tenant, key}},
		{`insert into policy_bundles (id, tenant_id, version, payload, signature, signing_key_id,
		                              policy_count, manifest)
		  values ($3, $1, 1, '{}', 'sig', $2, 3, $4::jsonb)`,
			[]any{tenant, key, store.NewID(), string(manifest)}},
	} {
		if _, err := admin.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q.sql)
		}
	}

	migrateAll(t, mc)

	// Every stored version now says what the verdict rule did.
	for _, c := range []struct {
		name   string
		policy uuid.UUID
		want   *bool
	}{
		{"log stored with true", logTrue, ptr(false)},
		{"block stored with false", blockFalse, ptr(true)},
		{"block stored with true", blockTrue, ptr(true)},
		{"a document with no action", noAction, nil},
	} {
		var got *bool
		if err := admin.QueryRow(ctx, `
			select (document #>> '{action,create_incident}')::boolean
			from policy_versions where policy_id = $1`, c.policy).Scan(&got); err != nil {
			t.Fatal(err)
		}
		switch {
		case c.want == nil && got != nil:
			t.Errorf("%s: create_incident = %v, want it left absent", c.name, *got)
		case c.want != nil && (got == nil || *got != *c.want):
			t.Errorf("%s: create_incident = %v, want %v", c.name, deref(got), *c.want)
		}
	}
	// The rest of a document is untouched.
	var notify string
	if err := admin.QueryRow(ctx, `select (document #>> '{action,notify_user}') || (document #>> '{match,channel,0}')
		from policy_versions where policy_id = $1`, logTrue).Scan(&notify); err != nil || notify != "falseusb" {
		t.Errorf("the rest of the document changed: %q, %v", notify, err)
	}

	// The bundle live at the upgrade is before the cutover.
	var honours bool
	if err := admin.QueryRow(ctx,
		`select honours_create_incident from policy_bundles where tenant_id = $1 and version = 1`, tenant).Scan(&honours); err != nil {
		t.Fatal(err)
	}
	if honours {
		t.Error("a bundle published before the upgrade is marked as honouring create_incident")
	}

	// Row security on policy_versions is back on after the rewrite.
	var rls, force bool
	if err := admin.QueryRow(ctx,
		`select relrowsecurity, relforcerowsecurity from pg_class where relname = 'policy_versions'`).Scan(&rls, &force); err != nil {
		t.Fatal(err)
	}
	if !rls || !force {
		t.Errorf("policy_versions row security = %v, force = %v after 0124", rls, force)
	}

	// End to end on the upgraded database: neither the live bundle nor the
	// next publish opens an incident for the record-only policy.
	db, err := store.Open(ctx, store.Config{AppURL: sc.AppURL, SystemURL: sc.SystemURL, MaxConns: storetest.TestPoolCap()})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(db.Close)
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	bundles := bundle.New(db, sealer, time.Now)

	// Nothing is pending straight after the upgrade. The rewrite changed
	// the stored values the draft compiles from, so the raw manifests
	// differ for the two policies 0124 rewrote; the comparison the Policies
	// page and the pending count make (AlignPreCutover on a pre-cutover
	// bundle) must not call that a change, because it is what the live
	// bundle already does.
	draft, err := bundles.Draft(ctx, tenant)
	if err != nil {
		t.Fatalf("draft: %v", err)
	}
	liveRow, err := db.BundleByVersion(ctx, tenant, 1)
	if err != nil {
		t.Fatal(err)
	}
	live, ok := bundle.ManifestFor(liveRow)
	if !ok {
		t.Fatal("the live bundle's manifest does not read")
	}
	if raw := bundle.Diff(live, draft); len(raw) != 2 {
		t.Errorf("raw changes = %d, want the 2 policies 0124 rewrote: %+v", len(raw), raw)
	}
	if aligned := bundle.Diff(bundle.AlignPreCutover(live, draft), draft); len(aligned) != 0 {
		t.Errorf("straight after the upgrade, %d change(s) pending: %+v", len(aligned), aligned)
	}

	next, err := bundles.Publish(ctx, tenant, nil, nil)
	if err != nil {
		t.Fatalf("publish after the upgrade: %v", err)
	}
	if !next.HonoursCreateIncident {
		t.Fatal("the first publish after the upgrade does not honour create_incident")
	}

	dev, err := db.EnrollDevice(ctx, store.Device{TenantID: tenant, MachineID: "M-1", Hostname: "h", OS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	svc := ingest.New(db, func() time.Time { return now }, metrics.New())
	for _, version := range []int64{1, next.Version} {
		id := uuid.NewString()
		ack, err := svc.Ingest(ctx, tenancy.Device{TenantID: tenant, DeviceID: dev.ID}, protocol.EventBatch{
			Events: []protocol.Event{{
				Schema: protocol.Schema, EventID: id, OccurredAt: now, Channel: "usb", Operation: "file_copy",
				Actor:   protocol.Actor{User: "u@alpha.example"},
				Verdict: protocol.VerdictSummary{Action: "log", PolicyID: logTrue.String(), PolicyVersion: 1},
				Agent:   protocol.AgentInfo{Version: "1.0.0", BundleVersion: version},
			}},
		})
		if err != nil || len(ack.Accepted) != 1 {
			t.Fatalf("ingest under v%d: %v, %+v", version, err, ack)
		}
		var incident *uuid.UUID
		if err := admin.QueryRow(ctx, `select incident_id from events where event_id = $1`, id).Scan(&incident); err != nil {
			t.Fatal(err)
		}
		if incident != nil {
			t.Errorf("a record-only policy's event under v%d opened an incident", version)
		}
	}
}

func ptr(b bool) *bool { return &b }

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}
