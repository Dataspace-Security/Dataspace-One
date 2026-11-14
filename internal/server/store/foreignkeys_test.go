package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Composite foreign keys declared `on delete set null`.
//
// Every cross-entity key in this schema carries tenant_id, so that a row in one
// tenant cannot reference a row in another. That makes each of them a
// multi-column key, and `on delete set null` on a multi-column key nulls all of
// its columns unless told otherwise -- tenant_id included, which is not null. So
// the parent delete does not orphan the reference the way the schema comments
// promise; it fails outright.
//
// Nothing caught it because deleting a parent row is rare and the fixtures that
// delete users do it before anything references them. It was found by the
// retention sweep, which deletes incidents that still have events. 0018 fixes
// every one of them; these tests are what stops the next composite key from
// being added with the same mistake.

// TestNoCompositeKeyNullsItsTenant is the general form: any composite key that
// sets null on delete must name the columns it nulls, and tenant_id must not be
// among them. A new table with the old spelling fails here rather than in
// production the first time somebody deletes an account.
func TestNoCompositeKeyNullsItsTenant(t *testing.T) {
	conn := adminConn(t)
	rows, err := conn.Query(context.Background(), `
		select conrelid::regclass::text, conname, pg_get_constraintdef(oid)
		from pg_constraint
		where contype = 'f'
		  and confdeltype = 'n'
		  and array_length(conkey, 1) > 1
		  -- confdelsetcols lists the columns SET NULL touches. Empty means "all
		  -- of them", which for a key containing tenant_id is the defect.
		  and (confdelsetcols is null or confdelsetcols = '{}')
		order by 1, 2`)
	if err != nil {
		t.Fatalf("read constraints: %v", err)
	}
	defer rows.Close()

	var bad []string
	for rows.Next() {
		var table, name, def string
		if err := rows.Scan(&table, &name, &def); err != nil {
			t.Fatalf("scan: %v", err)
		}
		bad = append(bad, table+"."+name+": "+def)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	for _, b := range bad {
		t.Errorf("composite key nulls its whole key, tenant_id included: %s", b)
	}
}

// TestDeletingAUserOrphansWhatTheyTouched is the behaviour the constraints exist
// for: an account is removed and the records it left behind survive, having
// forgotten the account. Deleting a departing operator is the DPDP erasure path
// for our own staff, and until 0018 it failed for any operator who had done
// anything.
func TestDeletingAUserOrphansWhatTheyTouched(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "FK-2")
	conn := adminConn(t)

	user := newUser(t, tenant, "leaver@bank.example")
	if _, err := testDB.PutRetentionSettings(ctx, retentionFor(tenant.ID, user)); err != nil {
		t.Fatalf("put retention settings: %v", err)
	}

	// A note, which is the case incident_notes states in a comment: "a note still
	// says who wrote it after the account is deleted. The foreign key goes to
	// null; the name in the record does not." That could not happen once.
	ageEventInto(t, tenant, device, "note-source", time.Hour, nil, true)
	incidents, err := testDB.ListIncidents(ctx, tenant.ID, "", 10)
	if err != nil || len(incidents) == 0 {
		t.Fatalf("no incident to attach a note to: %v", err)
	}
	if _, err := testDB.AddIncidentNote(ctx, tenant.ID, incidents[0].ID, user,
		"leaver@bank.example", "Escalated to the branch manager."); err != nil {
		t.Fatalf("add note: %v", err)
	}

	if _, err := conn.Exec(ctx, `delete from users where id = $1`, user); err != nil {
		t.Fatalf("delete a user who had done things: %v", err)
	}

	settings, err := testDB.RetentionSettingsFor(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("read settings after the user was deleted: %v", err)
	}
	if settings.UpdatedBy != nil {
		t.Error("updated_by still points at a deleted user")
	}
	if settings.TenantID != tenant.ID {
		t.Fatalf("the settings row lost its tenant: %v", settings.TenantID)
	}

	var author *uuid.UUID
	var email string
	if err := conn.QueryRow(ctx,
		`select author_id, author_email from incident_notes where tenant_id = $1`,
		tenant.ID).Scan(&author, &email); err != nil {
		t.Fatalf("read the note back: %v", err)
	}
	if author != nil {
		t.Error("the note still points at a deleted account")
	}
	if email != "leaver@bank.example" {
		t.Errorf("the note forgot who wrote it: %q", email)
	}
}

// TestDeletingAPolicyThatHasFired covers the one reachable through the console:
// DELETE /api/v1/policies/{id} returned a 500 for any policy an incident had
// ever cited, which is every policy that ever did anything.
func TestDeletingAPolicyThatHasFired(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "FK-1")
	conn := adminConn(t)

	policyID := writeTestPolicy(t, tenant.ID)
	ageEventWithPolicy(t, tenant, device, "fired", policyID)

	incidents, err := testDB.ListIncidents(ctx, tenant.ID, "", 10)
	if err != nil {
		t.Fatalf("list incidents: %v", err)
	}
	if len(incidents) == 0 {
		t.Fatal("no incident was created, so this proves nothing")
	}

	if err := testDB.DeletePolicy(ctx, tenant.ID, policyID); err != nil {
		t.Fatalf("delete a policy an incident cites: %v", err)
	}

	var stillThere int
	if err := conn.QueryRow(ctx,
		`select count(*) from incidents where tenant_id = $1 and policy_id is not null`,
		tenant.ID).Scan(&stillThere); err != nil {
		t.Fatalf("count: %v", err)
	}
	if stillThere != 0 {
		t.Errorf("%d incidents still cite the deleted policy", stillThere)
	}

	// The incident itself survives. Deleting a policy must not delete the record
	// of what it caught -- that is a cascade, and this is a set null.
	after, err := testDB.ListIncidents(ctx, tenant.ID, "", 10)
	if err != nil {
		t.Fatalf("list incidents after: %v", err)
	}
	if len(after) != len(incidents) {
		t.Errorf("deleting a policy destroyed %d incidents", len(incidents)-len(after))
	}
}

func retentionFor(tenantID, user uuid.UUID) store.RetentionSettings {
	return store.RetentionSettings{
		TenantID: tenantID, EventDays: 400, EvidenceDays: 90, IncidentDays: 365,
		UpdatedBy: &user,
	}
}

func writeTestPolicy(t *testing.T, tenantID uuid.UUID) uuid.UUID {
	t.Helper()
	conn := adminConn(t)
	id := store.NewID()
	if _, err := conn.Exec(context.Background(), `
		insert into policies (id, tenant_id, name, enabled)
		values ($1, $2, 'Block Aadhaar to removable media', true)`, id, tenantID); err != nil {
		t.Fatalf("create policy: %v", err)
	}
	return id
}

func ageEventWithPolicy(t *testing.T, tenant store.Tenant, device store.Device, id string, policyID uuid.UUID) {
	t.Helper()
	version := 1
	_, err := testDB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID:        id,
		DeviceID:       device.ID,
		OccurredAt:     time.Now().Add(-time.Hour),
		Channel:        "usb",
		Operation:      "write",
		ActorUser:      "samiran@bank.example",
		ObjectPath:     `E:\` + id + ".csv",
		Label:          "restricted",
		Matches:        json.RawMessage(`{"aadhaar":{"count":3}}`),
		Verdict:        "block",
		PolicyID:       &policyID,
		PolicyVersion:  &version,
		CreateIncident: true,
	}, nil)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
}
