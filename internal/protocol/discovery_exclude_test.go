package protocol

import "testing"

func TestADiscoveryExclusionCannotSkipTheDisk(t *testing.T) {
	for _, bad := range []string{"", "/", `\`, ".", "..", "*", "a"} {
		if _, ok := DiscoveryExclusionOK(bad); ok {
			t.Fatalf("%q was accepted", bad)
		}
	}
	if _, ok := DiscoveryExclusionOK("exports"); !ok {
		t.Fatal("a directory name was refused")
	}
	if _, ok := DiscoveryExclusionOK("/var/exports"); !ok {
		t.Fatal("a path prefix was refused")
	}
	if !DiscoveryExcluded("/srv/exports/a.csv", "exports", []string{"exports"}) {
		t.Fatal("a directory name was scanned")
	}
	if DiscoveryExcluded("/srv/exports/a.csv", "a.csv", []string{"export"}) {
		t.Fatal("a shorter name matched a longer directory")
	}
}
