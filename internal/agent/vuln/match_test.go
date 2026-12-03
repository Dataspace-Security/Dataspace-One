package vuln

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestAFindingRequiresTheVersionTheAgentRead(t *testing.T) {
	records := []protocol.VulnRecord{
		{Product: "OpenSSL", Version: "3.0.2", CVE: "CVE-2024-0001", Title: "openssl"},
		{Product: "Java", Version: "17.0.1", CVE: "CVE-2024-0002", Title: "java"},
		{Product: "OpenSSL", Version: "1.1.1", CVE: "CVE-2024-0003", Title: "old"},
	}
	got := Match(records, []Observed{
		{Name: "openssl", Version: "3.0.2"},
		{Name: "JavaScript helper", Version: "17.0.1"},
		{Name: "OpenSSL", Version: ""},
		{Name: "curl", Version: "8.0"},
	})
	if len(got) != 1 || got[0].CVE != "CVE-2024-0001" || got[0].Version != "3.0.2" || got[0].Product != "openssl" {
		t.Fatalf("findings = %+v", got)
	}
}

func TestATamperedCatalogueIsNotUsed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := SignForTest(protocol.VulnCatalogue{
		Source: "lab file", ImportedAt: "2026-12-03T00:00:00Z",
		Records: []protocol.VulnRecord{{Product: "curl", Version: "8.0", CVE: "CVE-2024-1000", Title: "curl"}},
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := Store(dir, raw, pub); err != nil {
		t.Fatal(err)
	}
	cat, err := Load(dir, pub)
	if err != nil || cat.Source != "lab file" || len(cat.Records) != 1 {
		t.Fatalf("load = %+v %v", cat, err)
	}
	raw[len(raw)-8] ^= 0x01
	if err := Store(dir, raw, pub); err == nil {
		t.Fatal("a bad signature replaced the catalogue")
	}
	cat, err = Load(dir, pub)
	if err != nil || cat.Records[0].Version != "8.0" {
		t.Fatal("the last good catalogue was not kept")
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, other); err == nil {
		t.Fatal("another key accepted the catalogue")
	}
}
