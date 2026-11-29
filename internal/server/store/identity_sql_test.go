package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// NEW-H2 (final review 2): the directory-group "can't be enforced for N
// members yet" count is the SQL copy of policy.IdentityMatches. The two must
// agree case by case, mapped and unmapped, or the editor says a rule is
// enforced for someone the endpoint will not match (or the reverse).
func TestIdentitySQLAgreesWithPolicy(t *testing.T) {
	ctx := context.Background()
	tn := newTenant(t, "identsql")
	dev := enrollTestDevice(t, tn, "IDSQL-1")
	by := testApprover(t, tn)

	// A verified domain is one workspace's only, so this test's is its own.
	corp, err := testDB.AddTenantDomain(ctx, tn.ID, "corp-sql.example", "tok-0123456789abcdef", by)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.RecordDomainCheck(ctx, tn.ID, corp.ID, true, "", by, time.Now()); err != nil {
		t.Fatal(err)
	}
	// An unverified domain's mapping never counts: the store refuses to set
	// one, so this one has none to begin with.
	if _, err := testDB.AddTenantDomain(ctx, tn.ID, "subsid-sql.example", "tok-fedcba9876543210", by); err != nil {
		t.Fatal(err)
	}

	emails := []string{"j.smith@corp-sql.example", "cfo@corp-sql.example", "J.Smith@Corp-SQL.Example", "j.smith@subsid-sql.example"}
	reported := []string{
		"j.smith@corp-sql.example", "J.SMITH@CORP-SQL.EXAMPLE", `CORP\j.smith`, `corp\J.Smith`, ` CORP\j.smith `,
		`SUBSID\j.smith`, `LAPTOP-7\cfo`, "cfo", "j.smith", `CORP\cfo`, `CORP\`, `A\CORP\j.smith`,
		`AzureAD\JSmith`, "j.smith@subsid-sql.example", `CORP\j.smith@corp-sql.example`,
	}
	for _, mapping := range []string{"", "CORP", "corp"} {
		if _, err := testDB.SetDomainNetBIOS(ctx, tn.ID, corp.ID, mapping); err != nil {
			t.Fatalf("map %q: %v", mapping, err)
		}
		domains, err := testDB.IdentityDomains(ctx, tn.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range reported {
			if err := testDB.UpsertDeviceFacts(ctx, tn.ID, dev.ID, store.DeviceFactsIn{PrimaryUser: r}, time.Now()); err != nil {
				t.Fatal(err)
			}
			for _, e := range emails {
				var sqlSays bool
				if err := testDB.InTenant(ctx, tn.ID, func(ctx context.Context, tx pgx.Tx) error {
					return tx.QueryRow(ctx, `select exists (select 1 from (`+store.IdentitySeenSQLForTest+`) s
						where s.k = lower(btrim($1)))`, e).Scan(&sqlSays)
				}); err != nil {
					t.Fatal(err)
				}
				if goSays := policy.IdentityMatches(e, r, domains); goSays != sqlSays {
					t.Errorf("mapping %q, address %q, device user %q: Go %v, SQL %v", mapping, e, r, goSays, sqlSays)
				}
			}
		}
	}

	// Mapping an unverified domain is refused; a NetBIOS name maps one domain.
	sub, _ := testDB.ListTenantDomains(ctx, tn.ID)
	for _, d := range sub {
		if d.Domain == "subsid-sql.example" {
			if _, err := testDB.SetDomainNetBIOS(ctx, tn.ID, d.ID, "SUBSID"); err == nil {
				t.Error("an unverified domain was mapped")
			}
		}
	}
}
