package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// mapCorp verifies a fresh corp domain for the tenant (a verified domain is
// one workspace's only) and, when netbios is set, maps that Windows domain
// to it. It returns the domain.
func mapCorp(t *testing.T, tenant store.Tenant, by uuid.UUID, netbios string) string {
	t.Helper()
	ctx := context.Background()
	domain := "corp-" + uuid.NewString()[:8] + ".example"
	d, err := testDB.AddTenantDomain(ctx, tenant.ID, domain, "tok-"+uuid.NewString()[:16], by)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.RecordDomainCheck(ctx, tenant.ID, d.ID, true, "", by, time.Now()); err != nil {
		t.Fatal(err)
	}
	if netbios != "" {
		if _, err := testDB.SetDomainNetBIOS(ctx, tenant.ID, d.ID, netbios); err != nil {
			t.Fatal(err)
		}
	}
	return domain
}

// NEW-M2 (final review 2): a scoped hold matched people by the exact string
// it was given, and events and incidents carry the endpoint's form
// (CORP\jdoe, a bare jdoe). A DSAR erasure run on that form erased the held
// person's records. The hold now reaches every form the workspace's mapping
// ties to the held person, and their bare login in doubt; an unmapped
// namesake (SUBSID\jdoe) is not theirs to hold.
func TestAScopedHoldReachesTheHeldPersonsMappedForms(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name       string
		netbios    string
		identifier string
		withheld   bool
	}{
		{"Windows form, domain mapped", "CORP", `CORP\jdoe`, true},
		{"Windows form, differently cased, mapped", "CORP", `corp\JDoe`, true},
		{"bare login: kept, in doubt", "CORP", "jdoe", true},
		{"bare login with no mapping: kept, in doubt", "", "jdoe", true},
		{"Windows form, nothing mapped", "", `CORP\jdoe`, false},
		{"another directory's namesake", "CORP", `SUBSID\jdoe`, false},
		{"a local account", "CORP", `LAPTOP-7\jdoe`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			tenant := newTenant(t, "alpha")
			dev := enrollTestDevice(t, tenant, "MH-"+uuid.NewString())
			owner := newUser(t, tenant, "owner-"+uuid.NewString()+"@corp.example")
			corp := mapCorp(t, tenant, owner, c.netbios)
			holdEvent(t, tenant, dev, "ev", c.identifier, time.Hour, false)
			if _, err := testDB.SetScopedLegalHold(ctx, tenant.ID, owner, "docket 7", store.LegalHoldScope{
				Scope: store.LegalHoldScoped, People: []string{"jdoe@" + corp},
			}); err != nil {
				t.Fatal(err)
			}
			counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, c.identifier, &owner)
			if err != nil {
				t.Fatal(err)
			}
			if got := counts.Withheld != nil; got != c.withheld {
				t.Fatalf("erasure of %q under a hold on jdoe@corp.example (mapped %q): withheld %v, want %v (%+v)",
					c.identifier, c.netbios, got, c.withheld, counts)
			}
			want := store.ErasedPlaceholder
			if c.withheld {
				want = c.identifier
			}
			if got := actorOf(t, tenant, "ev"); got != want {
				t.Errorf("event names %q after the erasure, want %q", got, want)
			}
		})
	}
}

// Scenario B: erasing an analyst must not rewrite their note on an incident
// about a held person recorded under the person's Windows form.
func TestAScopedHoldKeepsANoteOnAHeldPersonsWindowsFormIncident(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	dev := enrollTestDevice(t, tenant, "MHB-"+uuid.NewString())
	owner := newUser(t, tenant, "owner@corp.example")
	corp := mapCorp(t, tenant, owner, "CORP")
	bob := "bob@" + corp
	bobID := newUser(t, tenant, bob)

	inc := holdEvent(t, tenant, dev, "jdoe-inc", `CORP\jdoe`, time.Hour, true)
	note, err := testDB.AddIncidentNote(ctx, tenant.ID, *inc, bobID, bob, "looked at it")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.SetScopedLegalHold(ctx, tenant.ID, owner, "docket 7", store.LegalHoldScope{
		Scope: store.LegalHoldScoped, People: []string{"JDoe@" + corp},
	}); err != nil {
		t.Fatal(err)
	}
	counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, bob, &owner)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Withheld == nil {
		t.Fatalf("Bob's erasure ran over a held incident's note: %+v", counts)
	}
	var author string
	if err := adminConn(t).QueryRow(ctx, `select author_email from incident_notes where id = $1`, note.ID).Scan(&author); err != nil {
		t.Fatal(err)
	}
	if author != bob {
		t.Errorf("held incident's note author = %q, want %q", author, bob)
	}
}
