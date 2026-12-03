package status_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/status"
)

func TestAPostmortemNeedsTextAndStopsAtFourThousandCharacters(t *testing.T) {
	got, err := status.CleanPostmortem("  the database paused  ")
	if err != nil || got != "the database paused" {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := status.CleanPostmortem("  "); err == nil {
		t.Fatal("blank text was accepted")
	}
	if _, err := status.CleanPostmortem(strings.Repeat("a", status.MaxPostmortem+1)); err == nil {
		t.Fatal("text over the cap was accepted")
	}
}
