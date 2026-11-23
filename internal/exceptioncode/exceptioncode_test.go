package exceptioncode

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

var (
	tenantKey = bytes.Repeat([]byte{7}, KeySize)
	deviceA   = "7b0c4f5e-2a1d-4b8e-9c3f-0a1b2c3d4e5f"
	deviceB   = "11111111-2222-4333-8444-555555555555"
	policyX   = "aaaaaaaa-0000-4000-8000-000000000001"
	policyY   = "aaaaaaaa-0000-4000-8000-000000000002"
	now       = time.Date(2026, 11, 24, 10, 7, 0, 0, time.UTC)
)

func mint(t *testing.T, device, policy string, seq int64, d time.Duration) (string, time.Time) {
	t.Helper()
	exp := ExpiryFor(now, d)
	return Mint(DeviceKey(tenantKey, device), device, policy, seq, exp), exp
}

func TestACodeIsTypeableAndVerifiesOnItsOwnDevice(t *testing.T) {
	code, exp := mint(t, deviceA, policyX, 1, 24*time.Hour)
	if len(code) != 14 || strings.Count(code, "-") != 2 {
		t.Fatalf("code %q is not XXXX-XXXX-XXXX", code)
	}
	if !exp.Equal(time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("expiry %v was not rounded down to the quarter hour", exp)
	}
	claim, err := Verify(DeviceKey(tenantKey, deviceA), deviceA, strings.ToLower(code),
		[]string{policyY, policyX}, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claim.PolicyID != policyX || claim.Seq != 1 || !claim.Expires.Equal(exp) {
		t.Errorf("claim = %+v", claim)
	}
}

func TestACodeForOneDeviceDoesNotUnlockAnother(t *testing.T) {
	code, _ := mint(t, deviceA, policyX, 1, time.Hour)
	// Device B checks with its own key and id, which is all it holds.
	if _, err := Verify(DeviceKey(tenantKey, deviceB), deviceB, code, []string{policyX}, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("device B accepted device A's code: %v", err)
	}
	// Even device A's key, pulled off A and planted on B, does not help: B
	// checks against its own id.
	if _, err := Verify(DeviceKey(tenantKey, deviceA), deviceB, code, []string{policyX}, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("device A's key verified on device B: %v", err)
	}
}

func TestACodeIsBoundToItsPolicy(t *testing.T) {
	code, _ := mint(t, deviceA, policyX, 3, time.Hour)
	if _, err := Verify(DeviceKey(tenantKey, deviceA), deviceA, code, []string{policyY}, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("a code for X verified with only Y held: %v", err)
	}
}

func TestAnExpiredCodeIsRefusedOnTheDeviceClock(t *testing.T) {
	code, exp := mint(t, deviceA, policyX, 1, time.Hour)
	_, err := Verify(DeviceKey(tenantKey, deviceA), deviceA, code, []string{policyX}, exp)
	if !errors.Is(err, ErrExpired) {
		t.Errorf("at expiry: %v, want ErrExpired", err)
	}
	if _, err := Verify(DeviceKey(tenantKey, deviceA), deviceA, code, []string{policyX}, exp.Add(-time.Second)); err != nil {
		t.Errorf("a second before expiry: %v", err)
	}
}

func TestATamperedCodeIsRefused(t *testing.T) {
	code, _ := mint(t, deviceA, policyX, 1, time.Hour)
	norm, _ := Normalize(code)
	for i := range norm {
		for _, r := range alphabet {
			if byte(r) == norm[i] {
				continue
			}
			changed := norm[:i] + string(r) + norm[i+1:]
			if _, err := Verify(DeviceKey(tenantKey, deviceA), deviceA, changed, []string{policyX}, now); err == nil {
				t.Fatalf("changing character %d to %c still verified", i, r)
			}
		}
	}
}

func TestACodeCannotClaimMoreThanAWeek(t *testing.T) {
	key := DeviceKey(tenantKey, deviceA)
	code := Mint(key, deviceA, policyX, 1, ExpiryFor(now, 30*24*time.Hour))
	if _, err := Verify(key, deviceA, code, []string{policyX}, now); !errors.Is(err, ErrTooLong) {
		t.Errorf("a 30-day code: %v, want ErrTooLong", err)
	}
	week := Mint(key, deviceA, policyX, 2, ExpiryFor(now, MaxLifetime))
	if _, err := Verify(key, deviceA, week, []string{policyX}, now); err != nil {
		t.Errorf("a week-long code: %v", err)
	}
}

func TestMalformedInputIsSaidToBeMalformed(t *testing.T) {
	for _, in := range []string{"", "ABCD-EFGH", "ABCD-EFGH-JKMN-P", "ABCD-EFGH-JKM!", "ABCD-EFGH-JKMU"} {
		if _, err := Verify(DeviceKey(tenantKey, deviceA), deviceA, in, []string{policyX}, now); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v, want ErrMalformed", in, err)
		}
	}
}

func TestReadAloudConfusionsStillVerify(t *testing.T) {
	code, _ := mint(t, deviceA, policyX, 1, time.Hour)
	typed := strings.NewReplacer("0", "o", "1", "l", "-", " ").Replace(strings.ToLower(code))
	if _, err := Verify(DeviceKey(tenantKey, deviceA), deviceA, typed, []string{policyX}, now); err != nil {
		t.Errorf("%q (from %q): %v", typed, code, err)
	}
}

func TestSequenceAndExpiryIdentifyACode(t *testing.T) {
	key := DeviceKey(tenantKey, deviceA)
	exp := ExpiryFor(now, time.Hour)
	a, _ := Verify(key, deviceA, Mint(key, deviceA, policyX, 4097, exp), []string{policyX}, now)
	if a.Seq != 1 || a.Key() != CodeKey(4097, exp) || a.Key() != CodeKey(1, exp) {
		t.Errorf("claim %+v key %q", a, a.Key())
	}
}

func TestExpiryIsRestoredAcrossTheWrap(t *testing.T) {
	// A device clock just past a 2^14 quarter boundary must still read an
	// expiry minted just before it.
	const m = 1 << quarterBits
	boundary := time.Unix((quarterOf(now)/m+1)*m*int64(Quantum/time.Second), 0).UTC()
	key := DeviceKey(tenantKey, deviceA)
	exp := ExpiryFor(boundary.Add(-30*time.Minute), 24*time.Hour)
	code := Mint(key, deviceA, policyX, 9, exp)
	claim, err := Verify(key, deviceA, code, []string{policyX}, boundary.Add(time.Minute))
	if err != nil || !claim.Expires.Equal(exp) {
		t.Errorf("claim %+v err %v, want expiry %v", claim, err, exp)
	}
}
