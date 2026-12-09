package patch

import "testing"

func TestRepoUpdatesAggregateAndMarkCatalog(t *testing.T) {
	eps := []Endpoint{
		{Hostname: "a", Inventory: []InventoryItem{{Kind: "pkg", ID: "openssl", Version: "3.0.1"}, {Kind: RepoUpdateKind, ID: "openssl", Version: "3.0.2", Source: "apt"}}},
		{Hostname: "b", Inventory: []InventoryItem{{Kind: RepoUpdateKind, ID: "openssl", Version: "3.0.2", Source: "apt"}, {Kind: RepoUpdateKind, ID: "curl", Version: "8.5", Source: "apt"}}},
		{Hostname: "c", RetiredAt: "2026-01-01", Inventory: []InventoryItem{{Kind: RepoUpdateKind, ID: "curl", Version: "8.5", Source: "apt"}}},
	}
	got := repoUpdatesFrom(eps, map[string]string{"openssl": "3.0.2"})
	if len(got) != 2 || got[0].Package != "openssl" || got[0].Devices != 2 || !got[0].InCatalog || got[0].Installed != "3.0.1" {
		t.Fatalf("got %+v", got)
	}
	if got[1].Package != "curl" || got[1].Devices != 1 || got[1].InCatalog {
		t.Fatalf("retired machine counted or catalog wrong: %+v", got[1])
	}
}
