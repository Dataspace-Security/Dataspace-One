package ingest

import "testing"

func TestPrivilegedUsersMatchesExactCaseInsensitive(t *testing.T) {
	p := NewPrivilegedUsers([]string{"Priya@Bank.example"})

	if !p.Matches("priya@bank.example") {
		t.Error("a differently-cased exact match was not matched")
	}
	if !p.Matches("  priya@bank.example  ") {
		t.Error("a match with surrounding whitespace was not matched")
	}
	if p.Matches("rakesh@bank.example") {
		t.Error("an unconfigured identifier matched")
	}
}

// Deliberately not cross-format: see PrivilegedUsers' own doc comment for
// why a domain-qualified name and an email are two distinct identifiers to
// this matcher, not variations of one.
func TestPrivilegedUsersDoesNotGuessAcrossFormats(t *testing.T) {
	p := NewPrivilegedUsers([]string{"priya"})

	if p.Matches("priya@bank.example") {
		t.Error("a bare username configured was matched against an email carrying the same local part")
	}
	if p.Matches(`BANK\priya`) {
		t.Error("a bare username configured was matched against a domain-qualified name")
	}
	if !p.Matches("priya") {
		t.Error("the exact configured form was not matched")
	}
}

func TestZeroValuePrivilegedUsersMatchesNothing(t *testing.T) {
	var p PrivilegedUsers
	if p.Matches("priya@bank.example") {
		t.Error("a zero-valued matcher matched something -- a tenant whose configuration failed to load must score as if nobody were privileged")
	}
}

func TestNewPrivilegedUsersIgnoresBlankEntries(t *testing.T) {
	p := NewPrivilegedUsers([]string{"", "   ", "priya@bank.example"})
	if !p.Matches("priya@bank.example") {
		t.Error("the real identifier was not matched")
	}
	if p.Matches("") {
		t.Error("a blank actor matched -- an event with no reported actor must never read as privileged")
	}
}
