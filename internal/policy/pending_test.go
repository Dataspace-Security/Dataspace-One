package policy

import "testing"

func TestPendingVerdictBlocksAndRanks(t *testing.T) {
	if !Pending.Blocks() {
		t.Fatal("Pending.Blocks() = false, want true")
	}
	if !IsStricter(Pending, Log) {
		t.Fatal("expected Pending to be stricter than Log")
	}
	if !IsStricter(Block, Pending) {
		t.Fatal("expected Block to be stricter than Pending")
	}
}
