package saasloc_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/saasloc"
)

func TestTheReadIsLocationNames(t *testing.T) {
	got, err := saasloc.ReadURL("https://saas.example")
	if err != nil || got != "https://saas.example/v1/saas-locations?limit=100" {
		t.Fatalf("url = %s (%v)", got, err)
	}
	if err := saasloc.Allow("https://saas.example/v1/saas-locations/files?limit=100"); err == nil {
		t.Fatal("a file URL was allowed")
	}
	names, err := saasloc.ParseNames([]byte(`{"names":["Finance","Finance"],"files":["a.pdf"]}`))
	if err != nil || strings.Join(names, ",") != "Finance" {
		t.Fatalf("names = %v err %v", names, err)
	}
	if _, err := saasloc.ParseNames([]byte(`{"items":[]}`)); err == nil {
		t.Fatal("a page without names was accepted")
	}
}
