package deploykey

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The deployment key check. What it has to get right is not "does it store a
// row" but the two directions of the failure it exists for: a wrong key must
// stop the process before it seals anything, and a right key must never be
// mistaken for a wrong one, because refusing to start is a total outage.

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

// freshDB gives each test its own deployment_key row by clearing the singleton.
// The table is deliberately one row for the whole database, so tests sharing a
// database have to reset it rather than isolate by tenant.
func freshDB(t *testing.T) *store.DB {
	t.Helper()
	env := storetest.Start(t)
	conn := env.AdminConn(t)
	if _, err := conn.Exec(context.Background(), `delete from deployment_key`); err != nil {
		t.Fatalf("clear deployment_key: %v", err)
	}
	t.Cleanup(func() {
		c := env.AdminConn(t)
		_, _ = c.Exec(context.Background(), `delete from deployment_key`)
	})
	return env.DB
}

func TestFirstStartRecordsTheKey(t *testing.T) {
	db := freshDB(t)
	sealer := newKey(t)

	outcome, err := Verify(context.Background(), db, sealer, Options{})
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	if outcome != Established {
		t.Errorf("outcome = %v, want Established", outcome)
	}

	record, err := db.DeploymentKeyRecord(context.Background())
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	if len(record.Canary) == 0 {
		t.Error("no canary was stored")
	}
	// The canary is a ciphertext. A plaintext marker in this column would be a
	// value an attacker could compare against a guess.
	if strings.Contains(string(record.Canary), canaryPrefix) {
		t.Error("the canary is stored in the clear")
	}
	if len(record.Fingerprint) == 0 {
		t.Error("no fingerprint was stored for a locally held key")
	}
}

func TestTheSameKeyVerifiesEveryTimeAfter(t *testing.T) {
	db := freshDB(t)
	sealer := newKey(t)
	ctx := context.Background()

	if _, err := Verify(ctx, db, sealer, Options{}); err != nil {
		t.Fatalf("first start: %v", err)
	}

	// Refusing to start is a total outage, so a false positive here is worse
	// than the failure the check exists for. Several restarts, because the
	// canary is sealed with a random nonce and a check that compared ciphertext
	// rather than opening it would pass once and then never again.
	for i := range 5 {
		outcome, err := Verify(ctx, db, sealer, Options{})
		if err != nil {
			t.Fatalf("restart %d: %v", i, err)
		}
		if outcome != Verified {
			t.Errorf("restart %d: outcome = %v, want Verified", i, outcome)
		}
	}
}

// TestADifferentKeyRefusesToStart is the whole point. Before this check the
// process came up healthy, issued enrollment tokens, and failed sealed
// operations with an opaque "internal error".
func TestADifferentKeyRefusesToStart(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()

	original := newKey(t)
	if _, err := Verify(ctx, db, original, Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}

	wrong := newKey(t)
	_, err := Verify(ctx, db, wrong, Options{})
	if err == nil {
		t.Fatal("a different key was accepted")
	}

	var mismatch *ErrKeyMismatch
	if !errors.As(err, &mismatch) {
		t.Fatalf("err = %T %v, want *ErrKeyMismatch", err, err)
	}
	// The fix is almost always "you pointed it at the wrong environment", so the
	// message has to name both keys and say what to do. An error that only says
	// "could not open sealed value" is what this replaces.
	msg := err.Error()
	for _, want := range []string{"DLP_CA_KEK", "-accept-kek-change"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the error does not mention %q: %s", want, msg)
		}
	}
	if Fingerprint(mismatch.Stored) == Fingerprint(mismatch.Current) {
		t.Error("the error reports the same fingerprint for both keys")
	}

	// And the record is untouched, so the original key still works. A failed
	// check that overwrote the row would turn a typo into the data loss it
	// exists to prevent.
	if _, err := Verify(ctx, db, original, Options{}); err != nil {
		t.Fatalf("the original key stopped working after a rejected start: %v", err)
	}
}

func TestAcceptingTheLossReplacesTheRecord(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()

	original := newKey(t)
	if _, err := Verify(ctx, db, original, Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}

	replacement := newKey(t)
	outcome, err := Verify(ctx, db, replacement, Options{AcceptLoss: true})
	if err != nil {
		t.Fatalf("accepted replacement: %v", err)
	}
	if outcome != Replaced {
		t.Errorf("outcome = %v, want Replaced", outcome)
	}

	record, err := db.DeploymentKeyRecord(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	// Stamped, and never cleared. Six months later "why can nothing decrypt"
	// has an answer that does not depend on anyone remembering.
	if record.ReplacedAt == nil {
		t.Error("the replacement was not recorded as one")
	}

	// The new key is now the deployment's key, and the old one is not.
	if _, err := Verify(ctx, db, replacement, Options{}); err != nil {
		t.Errorf("the replacement key does not verify: %v", err)
	}
	if _, err := Verify(ctx, db, original, Options{}); err == nil {
		t.Error("the superseded key still verifies")
	}
}

// TestASecondReplicaWithADifferentKeyIsRefused is the ordinary case of a second
// process starting against an established database: it reads the record and
// checks against it.
//
// It does not exercise the startup race -- by the time this Verify runs, the row
// already exists, so it never reaches establish's conflict branch. That branch
// is covered at the store level by TestEstablishDoesNotOverwriteTheWinner, which
// is where the insert-versus-upsert decision actually lives.
func TestASecondReplicaWithADifferentKeyIsRefused(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()

	first := newKey(t)
	second := newKey(t)

	if _, err := Verify(ctx, db, first, Options{}); err != nil {
		t.Fatalf("first replica: %v", err)
	}
	if _, err := Verify(ctx, db, second, Options{}); err == nil {
		t.Fatal("a second replica with a different key was allowed to start")
	}

	record, err := db.DeploymentKeyRecord(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if record.ReplacedAt != nil {
		t.Error("a refused start marked the record as replaced")
	}
	if _, err := Verify(ctx, db, first, Options{}); err != nil {
		t.Errorf("the established key no longer verifies: %v", err)
	}
}

// TestEstablishDoesNotOverwriteTheWinner covers the startup race directly.
//
// Two replicas coming up together against an empty database both read no record
// and both try to write one. The primary key settles it; the loser must be told
// it lost, so that it re-reads and verifies against the winner. An upsert here
// would let a replica holding the wrong key silently claim a database the right
// one had just established -- and there would be no error anywhere.
func TestEstablishDoesNotOverwriteTheWinner(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()

	winner, err := db.EstablishDeploymentKey(ctx, []byte("winner-canary"), []byte("aaaaaaaa"))
	if err != nil {
		t.Fatalf("first establish: %v", err)
	}
	if !winner {
		t.Fatal("the first writer was told it lost")
	}

	loser, err := db.EstablishDeploymentKey(ctx, []byte("loser-canary"), []byte("bbbbbbbb"))
	if err != nil {
		t.Fatalf("second establish: %v", err)
	}
	if loser {
		t.Error("the second writer was told it won")
	}

	record, err := db.DeploymentKeyRecord(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(record.Canary) != "winner-canary" {
		t.Errorf("the loser overwrote the record: canary = %q", record.Canary)
	}
	if string(record.Fingerprint) != "aaaaaaaa" {
		t.Errorf("the loser overwrote the fingerprint: %q", record.Fingerprint)
	}
}

func TestNoKeyConfiguredIsNotAnError(t *testing.T) {
	db := freshDB(t)

	// Running without a KEK is supported: the features needing one are switched
	// off rather than sealed under a default. There is nothing to check and
	// nothing to record, and in particular no row that would later collide with
	// a real key.
	outcome, err := Verify(context.Background(), db, nil, Options{})
	if err != nil {
		t.Fatalf("no sealer: %v", err)
	}
	if outcome != Verified {
		t.Errorf("outcome = %v, want Verified", outcome)
	}
	if _, err := db.DeploymentKeyRecord(context.Background()); !errors.Is(err, store.ErrNoDeploymentKey) {
		t.Error("a row was written for a deployment with no key")
	}
}

// TestATamperedCanaryIsAMismatch covers a row that opens but holds something
// other than a canary -- a restore that crossed two databases, a manual edit.
// Trusting it would defeat the check for exactly the operator who most needs it.
func TestATamperedCanaryIsAMismatch(t *testing.T) {
	env := storetest.Start(t)
	db := freshDB(t)
	ctx := context.Background()

	sealer := newKey(t)
	if _, err := Verify(ctx, db, sealer, Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}

	// Something else, sealed under the very same key.
	wrongPlaintext, err := sealer.Seal(context.Background(), []byte("not the canary"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.AdminConn(t).Exec(ctx,
		`update deployment_key set canary = $1 where id = 1`, wrongPlaintext); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	if _, err := Verify(ctx, db, sealer, Options{}); err == nil {
		t.Fatal("a canary holding the wrong plaintext was accepted")
	}
}

func TestFingerprintNamesTheKeyWithoutRevealingIt(t *testing.T) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	a, err := pki.NewAESSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pki.NewAESSealer(key)
	if err != nil {
		t.Fatal(err)
	}

	if Fingerprint(a.Fingerprint()) != Fingerprint(b.Fingerprint()) {
		t.Error("the same key produced two fingerprints")
	}
	if Fingerprint(a.Fingerprint()) == Fingerprint(newKey(t).(*pki.AESSealer).Fingerprint()) {
		t.Error("two different keys produced the same fingerprint")
	}

	// It goes into a log line, so it must not contain the key.
	if strings.Contains(Fingerprint(a.Fingerprint()), string(key)) {
		t.Error("the fingerprint contains the key")
	}
	if len(a.Fingerprint()) >= len(key) {
		t.Errorf("the fingerprint is %d bytes for a %d-byte key; it should be a truncated digest",
			len(a.Fingerprint()), len(key))
	}
}
