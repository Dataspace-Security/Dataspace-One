package store

import (
	"strings"
	"testing"
)

// Codes come from the secure random source: many made in the same instant
// are all different, and every character is from the unambiguous alphabet.
func TestRecoveryCodesAreRandomNotClockSeeded(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		c, err := generateRecoveryCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(c) != 19 || strings.Trim(strings.ReplaceAll(c, "-", ""), "ABCDEFGHJKLMNPQRSTUVWXYZ23456789") != "" {
			t.Fatalf("code %q", c)
		}
		if seen[c] {
			t.Fatalf("code %q repeated within 2000 draws", c)
		}
		seen[c] = true
	}
}

func TestRecoveryCodesAreReadAsTyped(t *testing.T) {
	if normalizeRecoveryCode(" abcd-efgh jklm-npqr ") != "ABCDEFGHJKLMNPQR" {
		t.Fatal("not normalised")
	}
	// Codes issued before the change (8 symbols, no hyphen) hash the same.
	if normalizeRecoveryCode("ABCD2345") != "ABCD2345" {
		t.Fatal("old code changed")
	}
}
