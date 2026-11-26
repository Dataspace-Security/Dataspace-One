package preflight

import (
	"context"
	"crypto/rand"
	"io"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/deploykey"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The restore check.
//
// The state worth building in every one of these is the awkward one: a database
// that looks fine. A wrong key that fails everything is easy; the failure this
// exists for is a canary that opens because it was written this morning, sitting
// next to a signing key sealed under a key nobody has any more.

func newKey(t *testing.T) pki.Sealer {
	t.Helper()
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	s, err := pki.NewAESSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type env struct {
	scratch *storetest.Scratch
	db      *store.DB
	admin   *pgx.Conn
	tenant  uuid.UUID
}

// newEnv gives each test a migrated database of its own. The shared one will not
// do: deployment_key holds a single row for the whole database, and these tests
// need to disagree about what is in it.
func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	sc := storetest.NewScratch(t, "preflight")

	mc, err := pgx.Connect(ctx, sc.MigrateURL)
	if err != nil {
		t.Fatalf("connect as dlp_migrate: %v", err)
	}
	if err := store.Migrate(ctx, mc); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	_ = mc.Close(ctx)

	db, err := store.Open(ctx, store.Config{AppURL: sc.AppURL, SystemURL: sc.SystemURL, MaxConns: storetest.TestPoolCap()})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(db.Close)

	e := &env{scratch: sc, db: db, admin: sc.Conn(t, ""), tenant: store.NewID()}
	if _, err := e.admin.Exec(ctx,
		`insert into tenants (id, slug, name) values ($1, 'alpha', 'Alpha Bank')`, e.tenant); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	return e
}

// sealCA stores a tenant CA private key sealed under the given sealer.
func (e *env) sealCA(t *testing.T, sealer pki.Sealer, name string) {
	t.Helper()
	sealed, err := sealer.Seal(context.Background(), []byte("a private key, as far as this test is concerned"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.Exec(context.Background(), `
		insert into tenant_cas (id, tenant_id, common_name, certificate, private_key,
		                        fingerprint, not_before, not_after)
		values ($1, $2, $3, 'cert', $4, $5, now() - interval '1 day', now() + interval '365 days')`,
		store.NewID(), e.tenant, name, sealed, []byte("fp-"+name)); err != nil {
		t.Fatalf("seal CA: %v", err)
	}
}

// sealSigningKey and sealSIEMSecret cover the other columns AllSealedValues walks.
func (e *env) sealSigningKey(t *testing.T, sealer pki.Sealer) {
	t.Helper()
	sealed, err := sealer.Seal(context.Background(), []byte("thirty-two bytes of signing key!"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.Exec(context.Background(), `
		insert into tenant_signing_keys (id, tenant_id, public_key, private_key)
		values ($1, $2, $3, $4)`,
		store.NewID(), e.tenant, []byte("a public key"), sealed); err != nil {
		t.Fatalf("seal signing key: %v", err)
	}
}

func (e *env) sealSIEMSecret(t *testing.T, sealer pki.Sealer, name string) {
	t.Helper()
	sealed, err := sealer.Seal(context.Background(), []byte("a webhook signing secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.Exec(context.Background(), `
		insert into siem_destinations (id, tenant_id, name, kind, url, secret_sealed)
		values ($1, $2, $3, 'webhook', 'https://soc.alpha.example', $4)`,
		store.NewID(), e.tenant, name, sealed); err != nil {
		t.Fatalf("seal SIEM secret: %v", err)
	}
}

func (e *env) sealRetiredSigningKey(t *testing.T, sealer pki.Sealer) {
	t.Helper()
	sealed, err := sealer.Seal(context.Background(), []byte("an old signing key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.Exec(context.Background(), `
		insert into tenant_signing_keys (id, tenant_id, public_key, private_key, retired_at)
		values ($1, $2, $3, $4, now())`,
		store.NewID(), e.tenant, []byte("an old public key"), sealed); err != nil {
		t.Fatalf("seal retired signing key: %v", err)
	}
}

func find(t *testing.T, r Report, name string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %q check in the report", name)
	return Check{}
}

func TestAHealthyDatabasePasses(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sealer := newKey(t)

	if _, err := deploykey.Verify(ctx, e.db, sealer, deploykey.Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}
	e.sealCA(t, sealer, "Alpha Issuing CA")

	r := Run(ctx, e.db, sealer)
	if !r.OK() {
		t.Fatalf("a healthy database failed preflight:\n%s", r)
	}
	// Refusing a good restore is as bad as passing a bad one: the operator is in
	// a maintenance window and this is what tells them to proceed.
	if got := find(t, r, "sealed values"); !strings.Contains(got.Detail, "tenant CA private key") {
		t.Errorf("the report does not say what it opened: %q", got.Detail)
	}
	if !strings.Contains(r.String(), "usable by this process") {
		t.Errorf("the rendered report does not say so:\n%s", r)
	}
}

// TestAValueSealedUnderAnOlderKeyIsCaught is the case the deployment-key check
// cannot see, and the reason this package exists.
//
// The canary is written when a key is first established. Somebody who has been
// through -accept-kek-change has a canary that opens perfectly under today's key
// and a CA from last year that does not. The control plane starts, reports
// healthy, and fails enrollment for every existing tenant.
func TestAValueSealedUnderAnOlderKeyIsCaught(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	old := newKey(t)
	if _, err := deploykey.Verify(ctx, e.db, old, deploykey.Options{}); err != nil {
		t.Fatalf("establish the original key: %v", err)
	}
	e.sealCA(t, old, "CA sealed under the lost key")

	// The key is lost and the operator accepts it, which rewrites the canary.
	current := newKey(t)
	if _, err := deploykey.Verify(ctx, e.db, current, deploykey.Options{AcceptLoss: true}); err != nil {
		t.Fatalf("replace the key: %v", err)
	}

	// The deployment-key check is happy, which is the point.
	r := Run(ctx, e.db, current)
	if got := find(t, r, "deployment key"); !got.OK {
		t.Fatalf("the deployment key check failed, so this test proves nothing: %q", got.Detail)
	}
	if !strings.Contains(find(t, r, "deployment key").Detail, "replaced") {
		t.Error("the report does not mention that the key was replaced")
	}

	got := find(t, r, "sealed values")
	if got.OK {
		t.Fatal("a value sealed under a lost key was reported as openable")
	}
	// Names the row, so the operator knows what to re-mint.
	if !strings.Contains(got.Detail, "tenant CA private key") ||
		!strings.Contains(got.Detail, e.tenant.String()) {
		t.Errorf("the failure does not identify the row: %q", got.Detail)
	}
	if r.OK() {
		t.Error("the report as a whole passed")
	}
	if !strings.Contains(r.String(), "FAILED") {
		t.Errorf("the rendered report does not fail loudly:\n%s", r)
	}
}

// TestOneBadValueAmongGoodOnesIsStillFound: a partial restore, or a rotation
// that got half way. Reporting "all fine" because most of them opened is the
// answer that costs somebody a fleet.
func TestOneBadValueAmongGoodOnesIsStillFound(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	current := newKey(t)
	old := newKey(t)

	if _, err := deploykey.Verify(ctx, e.db, current, deploykey.Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}
	// Three different kinds, because a check that only walked one column would
	// pass this and miss the tenant whose SIEM feed stops signing. Only one CA:
	// tenant_cas has a unique index on the active one per tenant.
	e.sealCA(t, current, "the good CA")
	e.sealSigningKey(t, current)
	e.sealSIEMSecret(t, old, "stale-soc-feed")

	got := find(t, Run(ctx, e.db, current), "sealed values")
	if got.OK {
		t.Fatal("two good values out of three was reported as a pass")
	}
	if !strings.Contains(got.Detail, "1 of 3") {
		t.Errorf("the count is wrong or missing: %q", got.Detail)
	}
	if !strings.Contains(got.Detail, "stale-soc-feed") {
		t.Errorf("the failure does not name the bad row: %q", got.Detail)
	}
	if !strings.Contains(got.Detail, "SIEM destination secret") {
		t.Errorf("the failure does not say what kind of secret it is: %q", got.Detail)
	}
}

func TestTheReportNeverContainsPlaintext(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sealer := newKey(t)

	if _, err := deploykey.Verify(ctx, e.db, sealer, deploykey.Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}

	const secret = "BEGIN-PRIVATE-KEY-material-that-must-never-be-printed"
	sealed, err := sealer.Seal(context.Background(), []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.admin.Exec(ctx, `
		insert into tenant_cas (id, tenant_id, common_name, certificate, private_key,
		                        fingerprint, not_before, not_after)
		values ($1, $2, 'CA', 'cert', $3, $4, now() - interval '1 day', now() + interval '1 day')`,
		store.NewID(), e.tenant, sealed, []byte("fp-secret")); err != nil {
		t.Fatal(err)
	}

	// This check opens every secret the deployment holds. Whatever else it does,
	// it must not put one in a report an operator pastes into a ticket.
	rendered := Run(ctx, e.db, sealer).String()
	if strings.Contains(rendered, secret) {
		t.Fatal("the report contains a decrypted secret")
	}
}

func TestPendingMigrationsFailTheCheck(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	// The state is produced by removing the newest ledger row rather than by
	// migrating part way, because the partial-migration helper lives in the
	// store package's own test binary. That is faithful to what the check reads
	// -- it compares the embedded set against schema_migrations, and this is a
	// database whose ledger is behind the binary. It is not a faithful copy of
	// the schema an old backup would have; the stepwise and populated-upgrade
	// tests in the store package cover that.
	if _, err := e.admin.Exec(ctx,
		`delete from schema_migrations where name = (select max(name) from schema_migrations)`,
	); err != nil {
		t.Fatalf("remove a ledger row: %v", err)
	}

	got := find(t, Run(ctx, e.db, newKey(t)), "schema")
	if got.OK {
		t.Fatal("a database missing migrations passed the schema check")
	}
	if !strings.Contains(got.Detail, "-migrate") {
		t.Errorf("the failure does not say what to do: %q", got.Detail)
	}
}

func TestABrokenAuditChainFailsTheCheck(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sealer := newKey(t)
	if _, err := deploykey.Verify(ctx, e.db, sealer, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}

	for i := range 3 {
		if _, err := e.db.AppendAudit(ctx, store.AuditEntry{
			TenantID: e.tenant, Action: "policy.update",
			TargetType: "policy", TargetID: "p", Detail: []byte(`{}`),
		}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if got := find(t, Run(ctx, e.db, sealer), "audit chain"); !got.OK {
		t.Fatalf("an intact chain failed: %q", got.Detail)
	}

	// A dump taken mid-write, or a row somebody edited. Either way the chain is
	// the strongest evidence the restore is consistent, so a break must not be
	// reported as a pass.
	if _, err := e.admin.Exec(ctx,
		`update audit_log set action = 'policy.delete' where tenant_id = $1 and seq = 2`,
		e.tenant); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	got := find(t, Run(ctx, e.db, sealer), "audit chain")
	if got.OK {
		t.Fatal("a tampered audit chain passed")
	}
	if !strings.Contains(got.Detail, e.tenant.String()) {
		t.Errorf("the failure does not name the tenant: %q", got.Detail)
	}
}

func TestWithoutAKeyTheSealedChecksSkipRatherThanPass(t *testing.T) {
	e := newEnv(t)

	r := Run(context.Background(), e.db, nil)
	if !r.OK() {
		t.Fatalf("a deployment with no KEK failed preflight:\n%s", r)
	}
	// "We could not check" and "it is fine" are different sentences. A report
	// that renders them identically is one an auditor cannot use.
	for _, name := range []string{"deployment key", "sealed values"} {
		if got := find(t, r, name); !got.Skipped {
			t.Errorf("%s was reported as checked when there is no key: %q", name, got.Detail)
		}
	}
	if !strings.Contains(r.String(), "skipped") {
		t.Errorf("the rendered report hides the skips:\n%s", r)
	}
}

// TestARetiredKeyThatWillNotOpenIsNotAFailure.
//
// Issuance and bundle signing load only the active key, and verification uses
// public keys held in the clear, so a retired private key is never opened again.
// Failing on one would leave the check permanently red for any deployment that
// has ever rotated -- and a check that is always red is one an operator learns
// to skip, which is worse than not having it.
func TestARetiredKeyThatWillNotOpenIsNotAFailure(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	current := newKey(t)
	if _, err := deploykey.Verify(ctx, e.db, current, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}

	e.sealSigningKey(t, current)
	e.sealRetiredSigningKey(t, newKey(t))

	got := find(t, Run(ctx, e.db, current), "sealed values")
	if !got.OK {
		t.Fatalf("a retired key that cannot open failed the check: %q", got.Detail)
	}
	// Mentioned, not hidden: a key that changed without anybody recording it is
	// still worth knowing about.
	if !strings.Contains(got.Detail, "retired") {
		t.Errorf("the report does not mention it at all: %q", got.Detail)
	}

	// And an active one in the same state still fails, or the exemption has
	// swallowed the whole check.
	e.sealCA(t, newKey(t), "an active CA under a lost key")
	if got := find(t, Run(ctx, e.db, current), "sealed values"); got.OK {
		t.Fatal("an active key that cannot open passed")
	}
}
