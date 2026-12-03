package screen_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/screen"
)

func TestASampleIsScannedAndNotKept(t *testing.T) {
	got, err := screen.Sample("aws_access_key_id = AKIA686MRZBFFXOIL4CS")
	if err != nil {
		t.Fatal(err)
	}
	if got.Counts["aws_access_key"] != 1 || got.MatchCount < 1 {
		t.Fatalf("summary = %+v", got)
	}
	if _, err := screen.Sample(""); err == nil {
		t.Fatal("an empty sample was accepted")
	}
	if _, err := screen.Sample(strings.Repeat("a", screen.MaxBytes+1)); err == nil {
		t.Fatal("an oversized sample was accepted")
	}
}
