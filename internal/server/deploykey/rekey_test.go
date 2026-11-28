package deploykey_test

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/deploykey"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/preflight"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Rotating the deployment key.
//
// Two properties matter more than the happy path. The plaintext must survive
// exactly -- a rotation that re-encrypted the wrong bytes would be discovered by
// a customer, months later, as a CA that no longer signs. And a rotation that
// fails part way must leave the database entirely on the old key, because a
// database split across two keys is the state that cannot be recovered from.
//
// An external test package on purpose: this exercises the rotation the way the
// command does, through the exported surface, rather than reaching inside it.

func newKey(t *testing.T) pki.Sealer {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		t.Fatal(err)
	}
	s, err := pki.NewAESSealer(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func quiet() *slog.Logger { return slog.New(slog.DiscardHandler) }

type fixture struct {
	db     *store.DB
	admin  *pgx.Conn
	tenant uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	sc := storetest.NewScratch(t, "rekey")

	mc, err := pgx.Connect(ctx, sc.MigrateURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx, mc); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	_ = mc.Close(ctx)

	db, err := store.Open(ctx, store.Config{AppURL: sc.AppURL, SystemURL: sc.SystemURL, MaxConns: storetest.TestPoolCap()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)

	f := &fixture{db: db, admin: sc.Conn(t, ""), tenant: store.NewID()}
	if _, err := f.admin.Exec(ctx,
		`insert into tenants (id, slug, name) values ($1, 'alpha', 'Alpha Bank')`, f.tenant); err != nil {
		t.Fatal(err)
	}
	return f
}

const caSecret = "the tenant's issuing CA private key, in PKCS8, more or less"
const siemSecret = "a webhook signing secret"

func (f *fixture) seedSecrets(t *testing.T, sealer pki.Sealer) {
	t.Helper()
	ctx := context.Background()

	ca, err := sealer.Seal(context.Background(), []byte(caSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `
		insert into tenant_cas (id, tenant_id, common_name, certificate, private_key,
		                        fingerprint, not_before, not_after)
		values ($1, $2, 'Alpha CA', 'cert', $3, $4, now() - interval '1 day', now() + interval '365 days')`,
		store.NewID(), f.tenant, ca, []byte("fp-ca")); err != nil {
		t.Fatalf("seed CA: %v", err)
	}

	siem, err := sealer.Seal(context.Background(), []byte(siemSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `
		insert into siem_destinations (id, tenant_id, name, kind, url, secret_sealed)
		values ($1, $2, 'soc-feed', 'webhook', 'https://soc.alpha.example', $3)`,
		store.NewID(), f.tenant, siem); err != nil {
		t.Fatalf("seed SIEM: %v", err)
	}
}

// readSealed returns the two ciphertexts as stored.
func (f *fixture) readSealed(t *testing.T) (ca, siem []byte) {
	t.Helper()
	ctx := context.Background()
	if err := f.admin.QueryRow(ctx,
		`select private_key from tenant_cas where tenant_id = $1`, f.tenant).Scan(&ca); err != nil {
		t.Fatalf("read CA: %v", err)
	}
	if err := f.admin.QueryRow(ctx,
		`select secret_sealed from siem_destinations where tenant_id = $1`, f.tenant).Scan(&siem); err != nil {
		t.Fatalf("read SIEM: %v", err)
	}
	return ca, siem
}

func TestRotationPreservesEveryPlaintext(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old, next := newKey(t), newKey(t)

	if _, err := deploykey.Verify(ctx, f.db, old, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}
	f.seedSecrets(t, old)
	beforeCA, beforeSIEM := f.readSealed(t)

	result, err := deploykey.Rekey(ctx, f.db, old, next, quiet())
	if err != nil {
		t.Fatalf("rekey: %v", err)
	}
	if result.Resealed != 2 {
		t.Fatalf("re-sealed %d values, want 2", result.Resealed)
	}
	if result.Tenants[f.tenant] != 2 {
		t.Errorf("tenant tally is %d, want 2", result.Tenants[f.tenant])
	}

	afterCA, afterSIEM := f.readSealed(t)

	// The ciphertext changed. Identical bytes would mean the rotation wrote back
	// what it read and reported success.
	if string(beforeCA) == string(afterCA) || string(beforeSIEM) == string(afterSIEM) {
		t.Fatal("a value was left sealed under the old key")
	}

	// And the plaintext did not. This is the assertion that matters: a rotation
	// which re-encrypted the wrong bytes would be discovered by a customer,
	// months later, as a CA that no longer signs.
	got, err := next.Open(context.Background(), afterCA)
	if err != nil {
		t.Fatalf("the new key cannot open the CA it just sealed: %v", err)
	}
	if string(got) != caSecret {
		t.Errorf("the CA private key changed during rotation: %q", got)
	}
	got, err = next.Open(context.Background(), afterSIEM)
	if err != nil {
		t.Fatalf("the new key cannot open the SIEM secret: %v", err)
	}
	if string(got) != siemSecret {
		t.Errorf("the SIEM secret changed during rotation: %q", got)
	}

	// The old key opens nothing any more.
	if _, err := old.Open(context.Background(), afterCA); err == nil {
		t.Error("the old key still opens the rotated CA key")
	}
}

// TestTheCanaryMovesWithTheSecrets: if the canary stayed behind, every start
// after a successful rotation would refuse, on a deployment that is fine.
func TestTheCanaryMovesWithTheSecrets(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old, next := newKey(t), newKey(t)

	if _, err := deploykey.Verify(ctx, f.db, old, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}
	f.seedSecrets(t, old)
	if _, err := deploykey.Rekey(ctx, f.db, old, next, quiet()); err != nil {
		t.Fatalf("rekey: %v", err)
	}

	if _, err := deploykey.Verify(ctx, f.db, next, deploykey.Options{}); err != nil {
		t.Fatalf("the rotated-to key does not start: %v", err)
	}
	if _, err := deploykey.Verify(ctx, f.db, old, deploykey.Options{}); err == nil {
		t.Error("the old key still starts against a rotated database")
	}

	// Not marked as a loss: a rotation preserved everything, and reporting it as
	// a replacement would make the Compliance Center show a permanent gap for a
	// deployment that did the right thing.
	record, err := f.db.DeploymentKeyRecord(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if record.ReplacedAt != nil {
		t.Error("a clean rotation was recorded as a key loss")
	}
}

// TestAFailedRotationChangesNothing is the property that makes this safe to run.
//
// A database half readable by one key and half by another cannot be recovered:
// no single key opens it and no row records which is which. So a rotation that
// cannot complete must leave everything exactly where it was.
func TestAFailedRotationChangesNothing(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old, next, stranger := newKey(t), newKey(t), newKey(t)

	if _, err := deploykey.Verify(ctx, f.db, old, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}
	f.seedSecrets(t, old)

	// One active value the current key cannot open -- a partial restore, or an
	// earlier half-done rotation.
	orphan, err := stranger.Seal(context.Background(), []byte("sealed under a key nobody has"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `
		insert into edm_datasets (id, tenant_id, name, fields, bits, hashes, salt_sealed)
		values ($1, $2, 'customers', '[]'::jsonb, '\x00', 3, $3)`,
		store.NewID(), f.tenant, orphan); err != nil {
		t.Fatalf("seed orphan: %v", err)
	}

	beforeCA, beforeSIEM := f.readSealed(t)

	if _, err := deploykey.Rekey(ctx, f.db, old, next, quiet()); err == nil {
		t.Fatal("a rotation that could not open every value reported success")
	}

	afterCA, afterSIEM := f.readSealed(t)
	if string(beforeCA) != string(afterCA) || string(beforeSIEM) != string(afterSIEM) {
		t.Fatal("a failed rotation left some values moved: the database is now split across two keys")
	}
	// And the canary did not move either, so the deployment still starts.
	if _, err := deploykey.Verify(ctx, f.db, old, deploykey.Options{}); err != nil {
		t.Errorf("a failed rotation left the deployment unable to start: %v", err)
	}
}

// TestARetiredKeyDoesNotBlockRotation: nothing loads a retired private key
// again, so one that no longer opens must not stop a rotation the deployment is
// required to perform.
func TestARetiredKeyDoesNotBlockRotation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old, next, lost := newKey(t), newKey(t), newKey(t)

	if _, err := deploykey.Verify(ctx, f.db, old, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}
	f.seedSecrets(t, old)

	stale, err := lost.Seal(context.Background(), []byte("an old signing key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(ctx, `
		insert into tenant_signing_keys (id, tenant_id, public_key, private_key, retired_at)
		values ($1, $2, $3, $4, now())`,
		store.NewID(), f.tenant, []byte("pub"), stale); err != nil {
		t.Fatal(err)
	}

	result, err := deploykey.Rekey(ctx, f.db, old, next, quiet())
	if err != nil {
		t.Fatalf("a retired unopenable key blocked the rotation: %v", err)
	}
	if result.SkippedRetired != 1 {
		t.Errorf("skipped %d retired keys, want 1", result.SkippedRetired)
	}
	if result.Resealed != 2 {
		t.Errorf("re-sealed %d, want the 2 live values", result.Resealed)
	}
}

func TestRotatingToTheSameKeyIsRefused(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	key := newKey(t)
	if _, err := deploykey.Verify(ctx, f.db, key, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}

	// Almost always a copy-paste mistake, and reporting success would tell
	// somebody their annual rotation happened when it did not.
	if _, err := deploykey.Rekey(ctx, f.db, key, key, quiet()); !errors.Is(err, deploykey.ErrSameKey) {
		t.Fatalf("err = %v, want ErrSameKey", err)
	}
}

func TestRotatingFromTheWrongCurrentKeyIsRefused(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	actual, wrong, next := newKey(t), newKey(t), newKey(t)

	if _, err := deploykey.Verify(ctx, f.db, actual, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}
	f.seedSecrets(t, actual)
	before, _ := f.readSealed(t)

	// Caught before anything moves, rather than part way through with half the
	// database already reasoned about.
	if _, err := deploykey.Rekey(ctx, f.db, wrong, next, quiet()); err == nil {
		t.Fatal("a rotation from a key this database is not on was accepted")
	}
	if after, _ := f.readSealed(t); string(before) != string(after) {
		t.Fatal("values moved despite the refusal")
	}
}

// TestRotatingFromTheWrongKeyIsRefusedEvenWithNothingSealed.
//
// With secrets present, a wrong current key fails anyway: the first value will
// not open. With none, there is nothing to fail on -- so without the up-front
// check the rotation would "succeed", rewrite the canary, and quietly move the
// deployment's key identity to a key nobody intended. A tenant provisioned
// afterwards would be sealed under it.
func TestRotatingFromTheWrongKeyIsRefusedEvenWithNothingSealed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	actual, wrong, next := newKey(t), newKey(t), newKey(t)

	if _, err := deploykey.Verify(ctx, f.db, actual, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}
	// Deliberately no seedSecrets: an empty deployment, which is exactly when a
	// key rotation is least risky to attempt and most likely to be attempted.

	if _, err := deploykey.Rekey(ctx, f.db, wrong, next, quiet()); err == nil {
		t.Fatal("a rotation from the wrong key was accepted on a database with nothing sealed")
	}
	if _, err := deploykey.Verify(ctx, f.db, actual, deploykey.Options{}); err != nil {
		t.Errorf("the refused rotation moved the deployment off its real key: %v", err)
	}
	if _, err := deploykey.Verify(ctx, f.db, next, deploykey.Options{}); err == nil {
		t.Error("the deployment now starts under the key the refused rotation targeted")
	}
}

// TestRotationIsAudited: "was our CA key re-encrypted, and when" is a question a
// tenant's own auditor asks of that tenant's log.
func TestRotationIsAudited(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old, next := newKey(t), newKey(t)

	if _, err := deploykey.Verify(ctx, f.db, old, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}
	f.seedSecrets(t, old)
	if _, err := deploykey.Rekey(ctx, f.db, old, next, quiet()); err != nil {
		t.Fatalf("rekey: %v", err)
	}

	var n int
	if err := f.admin.QueryRow(ctx,
		`select count(*) from audit_log where tenant_id = $1 and action = 'deployment_key.rotated'`,
		f.tenant).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("wrote %d audit entries, want 1", n)
	}
	if _, err := f.db.VerifyAuditChain(ctx, f.tenant); err != nil {
		t.Errorf("the audit chain no longer verifies: %v", err)
	}
}

// TestPreflightPassesAfterARotation ties the two together: the check an operator
// runs to confirm the rotation worked has to agree that it did.
func TestPreflightPassesAfterARotation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old, next := newKey(t), newKey(t)

	if _, err := deploykey.Verify(ctx, f.db, old, deploykey.Options{}); err != nil {
		t.Fatal(err)
	}
	f.seedSecrets(t, old)

	if before := preflight.Run(ctx, f.db, next); before.OK() {
		t.Fatal("preflight passed under the new key before the rotation ran")
	}
	if _, err := deploykey.Rekey(ctx, f.db, old, next, quiet()); err != nil {
		t.Fatalf("rekey: %v", err)
	}
	if after := preflight.Run(ctx, f.db, next); !after.OK() {
		t.Fatalf("preflight fails after a successful rotation:\n%s", after)
	}
}
