package deploykey

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/pki"
)

// The single most dangerous confusion in this package, now that a key can live
// in the customer's key manager rather than in this process.
//
// "The key is wrong" and "the key could not be consulted" produce the same
// symptom -- Open returned an error -- and mean opposite things. With a local
// key they cannot come apart, so the original code did not distinguish them and
// was right not to. With a managed key, a five-second Vault outage looks exactly
// like a changed deployment key, and the remedy an operator reaches for when
// told their key has changed is -accept-kek-change, which replaces the canary
// and permanently abandons every secret in the database.

// flakySealer wraps a real sealer and can be made to fail the way a key manager
// does: reporting that it could not be consulted, rather than that the value did
// not decrypt.
type flakySealer struct {
	inner       pki.Sealer
	unavailable bool
}

func (f *flakySealer) Seal(ctx context.Context, b []byte) ([]byte, error) {
	if f.unavailable {
		return nil, errKeyManagerDown()
	}
	return f.inner.Seal(ctx, b)
}

func (f *flakySealer) Open(ctx context.Context, b []byte) ([]byte, error) {
	if f.unavailable {
		return nil, errKeyManagerDown()
	}
	return f.inner.Open(ctx, b)
}

func errKeyManagerDown() error {
	return errors.Join(pki.ErrKeyUnavailable,
		errors.New("dial tcp 10.0.0.9:8200: connect: connection refused"))
}

func newFlaky(t *testing.T) *flakySealer {
	t.Helper()
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		t.Fatal(err)
	}
	inner, err := pki.NewAESSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	return &flakySealer{inner: inner}
}

func TestAnUnreachableKeyManagerIsNotReportedAsAKeyMismatch(t *testing.T) {
	ctx := context.Background()
	db := freshDB(t)
	s := newFlaky(t)

	if _, err := Verify(ctx, db, s, Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}

	s.unavailable = true
	_, err := Verify(ctx, db, s, Options{})
	if err == nil {
		t.Fatal("a deployment started with no way to check its key")
	}

	var mismatch *ErrKeyMismatch
	if errors.As(err, &mismatch) {
		t.Fatalf("an outage was diagnosed as a key mismatch: %v", err)
	}
	if !errors.Is(err, pki.ErrKeyUnavailable) {
		t.Fatalf("error does not identify the cause: %v", err)
	}
	// And the message has to say so plainly, because the person reading it is
	// about to decide whether to reach for the destructive flag.
	if !strings.Contains(err.Error(), "not a key mismatch") {
		t.Fatalf("the error does not warn against the wrong conclusion: %v", err)
	}
}

// The one that would destroy a deployment. -accept-kek-change is permission to
// accept a key that is genuinely lost. It is not permission to act on a question
// nobody answered.
func TestAcceptingKeyLossIsRefusedWhenTheKeyManagerIsSimplyDown(t *testing.T) {
	ctx := context.Background()
	db := freshDB(t)
	s := newFlaky(t)

	if _, err := Verify(ctx, db, s, Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}
	before, err := db.DeploymentKeyRecord(ctx)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}

	s.unavailable = true
	outcome, err := Verify(ctx, db, s, Options{AcceptLoss: true})
	if err == nil {
		t.Fatalf("an outage plus -accept-kek-change was accepted, outcome %v", outcome)
	}
	if outcome == Replaced {
		t.Fatal("the canary was replaced because the key manager was briefly down")
	}

	after, err := db.DeploymentKeyRecord(ctx)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	if string(after.Canary) != string(before.Canary) {
		t.Fatal("the stored canary changed during a key manager outage")
	}
	if after.ReplacedAt != nil {
		t.Fatal("the database was stamped as having lost its key, during an outage")
	}
}

// The recovery. Once the key manager answers again, the same process verifies
// normally -- no intervention, no re-established canary.
func TestVerificationSucceedsOnceTheKeyManagerRecovers(t *testing.T) {
	ctx := context.Background()
	db := freshDB(t)
	s := newFlaky(t)

	if _, err := Verify(ctx, db, s, Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}
	s.unavailable = true
	if _, err := Verify(ctx, db, s, Options{}); err == nil {
		t.Fatal("precondition: expected the outage to be refused")
	}

	s.unavailable = false
	outcome, err := Verify(ctx, db, s, Options{})
	if err != nil {
		t.Fatalf("after recovery: %v", err)
	}
	if outcome != Verified {
		t.Fatalf("outcome %v after recovery, want Verified", outcome)
	}
}

// A genuinely wrong key must still be reported as a mismatch. The new
// distinction must not have turned every failure into "unavailable", which would
// be the same defect in the other direction: a deployment on the wrong key would
// then refuse to start with a message telling the operator to check their
// network.
func TestAWrongKeyIsStillAMismatch(t *testing.T) {
	ctx := context.Background()
	db := freshDB(t)

	if _, err := Verify(ctx, db, newKey(t), Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}

	_, err := Verify(ctx, db, newKey(t), Options{})
	var mismatch *ErrKeyMismatch
	if !errors.As(err, &mismatch) {
		t.Fatalf("a different key gave %v, want ErrKeyMismatch", err)
	}
	if errors.Is(err, pki.ErrKeyUnavailable) {
		t.Fatalf("a wrong key was reported as an unreachable key manager: %v", err)
	}
}

// And -accept-kek-change must still work for its actual purpose: a key that is
// genuinely gone.
func TestAcceptingKeyLossStillWorksForAKeyThatIsGenuinelyGone(t *testing.T) {
	ctx := context.Background()
	db := freshDB(t)

	if _, err := Verify(ctx, db, newKey(t), Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}
	outcome, err := Verify(ctx, db, newKey(t), Options{AcceptLoss: true})
	if err != nil {
		t.Fatalf("accepting a lost key: %v", err)
	}
	if outcome != Replaced {
		t.Fatalf("outcome %v, want Replaced", outcome)
	}
}

// The second-replica path has the same hazard: it is reached on a fresh database
// when another replica won the insert, and reporting an outage as a mismatch
// there would have a healthy replica refuse to start naming the wrong problem.
func TestTheLosingReplicaAlsoDistinguishesAnOutage(t *testing.T) {
	ctx := context.Background()
	db := freshDB(t)

	// A first replica establishes the record.
	winner := newFlaky(t)
	if _, err := Verify(ctx, db, winner, Options{}); err != nil {
		t.Fatalf("winner: %v", err)
	}

	// A second replica holding the same key starts while its key manager is
	// unreachable. establish() is reached only when there is no record, so this
	// exercises the same branch through Verify's read path.
	loser := &flakySealer{inner: winner.inner, unavailable: true}
	_, err := Verify(ctx, db, loser, Options{})
	var mismatch *ErrKeyMismatch
	if errors.As(err, &mismatch) {
		t.Fatalf("a replica with the right key and a dead key manager was told its key was wrong: %v", err)
	}
	if !errors.Is(err, pki.ErrKeyUnavailable) {
		t.Fatalf("error does not identify the cause: %v", err)
	}
}
