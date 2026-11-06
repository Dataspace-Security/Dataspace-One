package enrollment_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// stubPatchKeys stands in for the patch plane so these tests need no patch
// signing key row.
type stubPatchKeys struct {
	keys [][]byte
	err  error
}

func (s stubPatchKeys) PatchPublicKeys(context.Context) ([][]byte, error) { return s.keys, s.err }

// Enrollment delivers the patch signing keys, so the agent can pin them next to
// the policy key.
func TestEnrollmentDeliversThePatchSigningKeys(t *testing.T) {
	h := newHarness(t)
	want := [][]byte{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)}
	h.svc.SetPatchKeyProvider(stubPatchKeys{keys: want})

	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	if len(result.PatchSigningKeys) != len(want) {
		t.Fatalf("got %d patch keys, want %d", len(result.PatchSigningKeys), len(want))
	}
	for i := range want {
		if !bytes.Equal(result.PatchSigningKeys[i], want[i]) {
			t.Errorf("patch key %d differs", i)
		}
	}
}

// Without a patch plane there is nothing to pin, and enrollment still works.
func TestEnrollmentWithoutAPatchKeyProviderDeliversNone(t *testing.T) {
	h := newHarness(t)

	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	if len(result.PatchSigningKeys) != 0 {
		t.Fatalf("got %d patch keys with no provider", len(result.PatchSigningKeys))
	}
}

// Best effort, exactly like the policy key: a failed lookup must not turn a
// consumed token and an issued certificate into a failed enrollment.
func TestAFailedPatchKeyLookupDoesNotFailEnrollment(t *testing.T) {
	h := newHarness(t)
	h.svc.SetPatchKeyProvider(stubPatchKeys{err: errors.New("database unreachable")})

	result, _ := h.enroll(t, h.token(t, 1, time.Hour), "MACHINE-1")

	if len(result.CertificateDER) == 0 {
		t.Fatal("enrollment issued no certificate")
	}
	if len(result.PatchSigningKeys) != 0 {
		t.Fatalf("got %d patch keys after a failed lookup", len(result.PatchSigningKeys))
	}
}
