package vectors_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/vectors"
)

func TestTheReadIsIndexNames(t *testing.T) {
	got, err := vectors.ReadURL("https://vectors.example")
	if err != nil || got != "https://vectors.example/v1/vector-indexes?limit=100" {
		t.Fatalf("url = %s (%v)", got, err)
	}
	if err := vectors.Allow("https://vectors.example/v1/vector-indexes/query?limit=100"); err == nil {
		t.Fatal("a query URL was allowed")
	}
	names, err := vectors.ParseNames([]byte(`{"names":["support","support"],"vectors":[[0.1]]}`))
	if err != nil || strings.Join(names, ",") != "support" {
		t.Fatalf("names = %v err %v", names, err)
	}
	if _, err := vectors.ParseNames([]byte(`{"items":[]}`)); err == nil {
		t.Fatal("a page without names was accepted")
	}
}
