package store

import (
	"strings"
	"testing"
)

// A no-transaction migration runs statement by statement, split on ";", so a
// statement holding a semicolon of its own (a DO block, a function body) would
// be cut in half. Every such file in the tree must split cleanly.
func TestNoTransactionMigrations(t *testing.T) {
	names, err := migrationNames()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, name := range names {
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !noTransaction(string(body)) {
			continue
		}
		found++
		if strings.Contains(string(body), "$$") {
			t.Errorf("%s: no-transaction migrations may not hold DO blocks or function bodies", name)
		}
		stmts := noTransactionStatements(string(body))
		if len(stmts) == 0 {
			t.Errorf("%s: no statements", name)
		}
		for _, s := range stmts {
			// A literal holding ";" would leave an odd quote count on both
			// halves of the split.
			if strings.Count(s, "'")%2 != 0 {
				t.Errorf("%s: a string literal was split: %q", name, s)
			}
		}
	}
	if found == 0 {
		t.Fatal("expected at least one no-transaction migration (0228)")
	}
}

func TestNoTransactionStatementsSplit(t *testing.T) {
	body := "-- dssone:no-transaction\n-- a comment; with a semicolon\n\ndrop index concurrently if exists x;\n\ncreate index concurrently if not exists x\n    on t (a);\n"
	if !noTransaction(body) {
		t.Fatal("marker not seen")
	}
	got := noTransactionStatements(body)
	want := []string{"drop index concurrently if exists x", "create index concurrently if not exists x\n    on t (a)"}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("statement %d = %q, want %q", i, got[i], want[i])
		}
	}
	if noTransaction("select 1; -- dssone:no-transaction is only a marker on its own line\n") {
		t.Error("marker inside a line must not count")
	}
}
