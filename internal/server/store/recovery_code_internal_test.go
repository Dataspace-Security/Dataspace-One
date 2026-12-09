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
		if len(c) != 8 || strings.Trim(c, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789") != "" {
			t.Fatalf("code %q", c)
		}
		if seen[c] {
			t.Fatalf("code %q repeated within 2000 draws", c)
		}
		seen[c] = true
	}
}
