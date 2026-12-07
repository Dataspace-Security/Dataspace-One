package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// N1: a kept AI transcript whose event retention has moved to the archive is
// still erased with the person, and so are their first-sight rows (0398).
func TestDSARErasesArchivedTranscriptsAndFirstSeen(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-ARCH-"+uuid.NewString())
	identifier, eventID, _ := dsarSubject(t, tenant, device)

	admin := adminConn(t)
	var rowID uuid.UUID
	if err := admin.QueryRow(ctx,
		`select id from events where tenant_id = $1 and event_id = $2`, tenant.ID, eventID).Scan(&rowID); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx,
		`insert into ai_transcripts (tenant_id, event_id, body) values ($1, $2, 'secret prompt')`,
		tenant.ID, rowID); err != nil {
		t.Fatal(err)
	}
	// Retention's move: the event leaves events for events_archive.
	if _, err := admin.Exec(ctx, `
		with moved as (delete from events where tenant_id = $1 and id = $2 returning *)
		insert into events_archive select * from moved`, tenant.ID, rowID); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.ClaimFirstSeen(ctx, tenant.ID, "channel", identifier, "browser_upload", time.Now()); err != nil {
		t.Fatal(err)
	}

	counts, err := testDB.EraseSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatalf("erase: %v", err)
	}
	if counts.AITranscripts != 1 {
		t.Errorf("erased %d transcripts, want the archived event's 1", counts.AITranscripts)
	}
	if counts.RiskFirstSeen != 1 {
		t.Errorf("erased %d first-seen rows, want 1", counts.RiskFirstSeen)
	}
	var left int
	if err := admin.QueryRow(ctx,
		`select (select count(*) from ai_transcripts where tenant_id = $1)
		      + (select count(*) from risk_first_seen where tenant_id = $1 and actor_user = $2)`,
		tenant.ID, identifier).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Errorf("%d rows still name the person after erasure", left)
	}
}
