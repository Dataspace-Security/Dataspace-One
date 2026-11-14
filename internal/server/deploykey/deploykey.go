// Package deploykey checks that the key encryption key this process holds is
// the one the database was sealed under.
//
// # Why this exists
//
// One KEK protects everything the platform keeps at rest: tenant CA private
// keys, bundle signing keys, EDM dataset salts, SIEM webhook secrets, IdP client
// secrets. It arrives as an environment variable. Until this package existed
// nothing compared it against reality, and starting with the wrong one produced
// a control plane that reported healthy, issued enrollment tokens, and failed
// the operations that needed a sealed value with "internal error" -- opaque by
// design, so that an attacker with database access cannot tell whether they have
// guessed the key. Nothing anywhere said the key was wrong.
//
// The quiet failure is worse than the loud one. Sealing keeps working: a tenant
// provisioned after the swap gets a CA sealed under the new key, and the
// database ends up half openable by one key and half by the other, with no row
// recording which. There is then no single key that recovers the deployment.
//
// # How it checks
//
// A known plaintext is sealed once, on the first start against an empty
// database, and stored. Every later start opens it. The check is therefore "can
// this sealer read what sealed the data", which is the question that matters and
// which a KMS-backed sealer can answer as well as a local one -- neither needs
// to expose key material.
//
// # What it does on mismatch
//
// Refuses to start. That is the safe direction: a process that runs with the
// wrong key writes ciphertext nothing can read later, and every minute it stays
// up makes the eventual recovery smaller. An operator who has genuinely lost the
// key, and accepts that everything sealed under it is gone, can say so
// explicitly -- see AcceptLoss.
package deploykey

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// canaryPrefix is the known plaintext. The random suffix means two deployments
// sharing a key do not produce identical ciphertext, which would otherwise let
// somebody with both databases confirm they use the same KEK.
const canaryPrefix = "dataspace-dlp:deployment-key-check:v1:"

// canaryRandom is how many random bytes follow the prefix.
const canaryRandom = 16

// Outcome says what the check did, for the caller to log.
type Outcome int

const (
	// Verified means an existing record opened cleanly.
	Verified Outcome = iota
	// Established means the database had no record and now has one.
	Established
	// Replaced means a mismatch was accepted under AcceptLoss.
	Replaced
)

// ErrKeyMismatch is returned when the stored canary will not open.
//
// Its message names both fingerprints when it can, because the fix is almost
// always "you pointed it at the wrong environment's key" and comparing two short
// strings is how somebody sees that in ten seconds.
type ErrKeyMismatch struct {
	Stored  []byte
	Current []byte
}

func (e *ErrKeyMismatch) Error() string {
	stored, current := "unknown", "unknown"
	if len(e.Stored) > 0 {
		stored = hex.EncodeToString(e.Stored)
	}
	if len(e.Current) > 0 {
		current = hex.EncodeToString(e.Current)
	}
	return fmt.Sprintf(
		"DLP_CA_KEK does not match the key this database was sealed under "+
			"(database: %s, this process: %s). Everything sealed at rest -- tenant CA "+
			"private keys, bundle signing keys, dataset salts, SIEM secrets -- was "+
			"encrypted with the first. Starting anyway would seal new data under the "+
			"second and leave a database no single key can open. Restore the original "+
			"key. To change keys deliberately, stop the control plane and run "+
			"-rekey with DLP_CA_KEK set to the current key and DLP_CA_KEK_NEXT to "+
			"the new one; that re-seals everything and loses nothing. Only if the "+
			"old key is genuinely gone, and you accept that everything sealed "+
			"under it is unrecoverable, restart with -accept-kek-change.",
		stored, current)
}

// Options controls the one deliberately dangerous path.
type Options struct {
	// AcceptLoss replaces the stored record when it does not open, instead of
	// refusing to start. Everything sealed under the previous key stays
	// unreadable; this only stops the check from blocking a deployment whose key
	// is genuinely gone. Stamped in the database so the decision outlives the
	// person who made it.
	AcceptLoss bool
}

// Verify checks the sealer against the database, establishing the record if
// there is none.
func Verify(ctx context.Context, db *store.DB, sealer pki.Sealer, opt Options) (Outcome, error) {
	if sealer == nil {
		// No KEK configured at all is a supported configuration -- the features
		// that need one are switched off rather than sealed under a default -- so
		// there is nothing to check and nothing to record.
		return Verified, nil
	}

	record, err := db.DeploymentKeyRecord(ctx)
	if errors.Is(err, store.ErrNoDeploymentKey) {
		return establish(ctx, db, sealer)
	}
	if err != nil {
		return Verified, err
	}

	opened, err := sealer.Open(ctx, record.Canary)
	if err == nil && isCanary(opened) {
		return Verified, nil
	}

	// "The key is wrong" and "the key could not be consulted" are different
	// sentences and must never collapse into one.
	//
	// With a locally held key they cannot come apart: the key is in memory, so a
	// failure to open is a failure to decrypt. With a customer-managed key it is
	// an HTTPS call to their key manager, and a five-second outage there would
	// otherwise be reported as a changed deployment key -- sending an operator
	// straight to -accept-kek-change, which would replace the canary and abandon
	// every secret in the database. The worst possible outcome of a transient
	// network fault.
	//
	// Checked before AcceptLoss, deliberately: the flag is permission to accept a
	// key that is genuinely lost, never permission to act on a question nobody
	// answered.
	if errors.Is(err, pki.ErrKeyUnavailable) {
		return Verified, fmt.Errorf(
			"deploykey: cannot check the deployment key because the key manager did not "+
				"answer; this is not a key mismatch and must not be treated as one: %w", err)
	}

	// A canary that opens but is not a canary would mean the row holds something
	// else entirely -- a restore that crossed two databases, a manual edit. Treat
	// it as a mismatch rather than trusting it.
	if !opt.AcceptLoss {
		return Verified, &ErrKeyMismatch{Stored: record.Fingerprint, Current: fingerprintOf(sealer)}
	}

	canary, err := newCanary(ctx, sealer)
	if err != nil {
		return Verified, err
	}
	if err := db.ReplaceDeploymentKey(ctx, canary, fingerprintOf(sealer)); err != nil {
		return Verified, err
	}
	return Replaced, nil
}

func establish(ctx context.Context, db *store.DB, sealer pki.Sealer) (Outcome, error) {
	canary, err := newCanary(ctx, sealer)
	if err != nil {
		return Verified, err
	}
	won, err := db.EstablishDeploymentKey(ctx, canary, fingerprintOf(sealer))
	if err != nil {
		return Verified, err
	}
	if won {
		return Established, nil
	}

	// Another replica got there first. Re-read and verify against what it wrote,
	// rather than assuming the two agree: if they do not, this process holds the
	// wrong key and must not start, exactly as it must not on any other start.
	record, err := db.DeploymentKeyRecord(ctx)
	if err != nil {
		return Verified, err
	}
	opened, err := sealer.Open(ctx, record.Canary)
	if errors.Is(err, pki.ErrKeyUnavailable) {
		// Same distinction as in Verify, and it matters as much here: this is the
		// path a second replica takes on a fresh database, and reporting a key
		// manager blip as a mismatch would have it refuse to start with an error
		// naming the wrong problem entirely.
		return Verified, fmt.Errorf("deploykey: cannot check the key another replica "+
			"established because the key manager did not answer: %w", err)
	}
	if err != nil || !isCanary(opened) {
		return Verified, &ErrKeyMismatch{Stored: record.Fingerprint, Current: fingerprintOf(sealer)}
	}
	return Verified, nil
}

func newCanary(ctx context.Context, sealer pki.Sealer) ([]byte, error) {
	plaintext := make([]byte, len(canaryPrefix)+canaryRandom)
	copy(plaintext, canaryPrefix)
	if _, err := io.ReadFull(rand.Reader, plaintext[len(canaryPrefix):]); err != nil {
		return nil, fmt.Errorf("deploykey: random: %w", err)
	}
	sealed, err := sealer.Seal(ctx, plaintext)
	if err != nil {
		return nil, fmt.Errorf("deploykey: seal canary: %w", err)
	}
	return sealed, nil
}

// isCanary compares in constant time. The value is not a secret, but comparing
// it in variable time is a habit worth not having in a package about keys.
func isCanary(plaintext []byte) bool {
	if len(plaintext) != len(canaryPrefix)+canaryRandom {
		return false
	}
	return subtle.ConstantTimeCompare(plaintext[:len(canaryPrefix)], []byte(canaryPrefix)) == 1
}

func fingerprintOf(sealer pki.Sealer) []byte {
	if f, ok := sealer.(pki.Fingerprinter); ok {
		return f.Fingerprint()
	}
	return nil
}

// Fingerprint renders a fingerprint for a log line, or "unknown".
func Fingerprint(b []byte) string {
	if len(b) == 0 {
		return "unknown"
	}
	return hex.EncodeToString(b)
}
