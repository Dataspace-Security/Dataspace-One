package discovery

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func TestHostKeyMatchesHowEachSystemSpellsAMachine(t *testing.T) {
	for _, h := range []string{"FIN-LT-042.corp.example.com", "fin-lt-042", " FIN-LT-042. "} {
		if HostKey(h) != "fin-lt-042" {
			t.Errorf("%q -> %q", h, HostKey(h))
		}
	}
	if HostKey("10.0.0.5") != "" {
		t.Error("an address became a host key")
	}
}

// A Get-ADComputer export, an SCCM collection with multi-valued MACs, a DHCP
// lease export with semicolons.
func TestParseCSVReadsTheCommonExports(t *testing.T) {
	ad := "\ufeffName,DNSHostName,OperatingSystem,IPv4Address,Department,ObjectGUID\n" +
		"FIN-LT-042,fin-lt-042.corp.example.com,Windows 11 Enterprise,10.1.2.3,Finance,0f1e\n" +
		"FIN-LT-042,fin-lt-042.corp.example.com,Windows 11 Enterprise,10.1.2.3,Finance,0f1e\n" +
		",,,,,\n" +
		"SRV-DB-01,,Windows Server 2022,,=cmd|' /C calc'!A0,aa11\n"
	got, skipped, err := ParseCSV(strings.NewReader(ad))
	if err != nil || skipped != 1 || len(got) != 2 {
		t.Fatalf("ad: %+v skipped %d %v", got, skipped, err)
	}
	if got[0].Hostname != "fin-lt-042.corp.example.com" || got[0].SourceRef != "0f1e" || got[0].Department != "Finance" || got[0].IPAddress != "10.1.2.3" {
		t.Fatalf("row: %+v", got[0])
	}

	sccm := "Name,Operating System,MAC Addresses\nWS-7,Microsoft Windows 10,\"00-1A-2B-3C-4D-5E, 00-1A-2B-3C-4D-5F\"\n"
	got, _, err = ParseCSV(strings.NewReader(sccm))
	if err != nil || len(got) != 1 || got[0].MACAddress != "00:1a:2b:3c:4d:5e" {
		t.Fatalf("sccm: %+v %v", got, err)
	}

	dhcp := "IP Address;MAC;Hostname\n10.9.9.9;AA-BB-CC-DD-EE-FF;\n"
	got, _, err = ParseCSV(strings.NewReader(dhcp))
	if err != nil || len(got) != 1 || got[0].SourceRef != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("dhcp lease without a name: %+v %v", got, err)
	}

	if _, _, err := ParseCSV(strings.NewReader("os,ip\nlinux,1.2.3.4\n")); err == nil {
		t.Fatal("a file naming no machine was accepted")
	}
}

func TestSummarizeCountsTheEstate(t *testing.T) {
	sick, fine := uuid.New(), uuid.New()
	estate := []store.EstateDevice{
		{Key: "a", Enrolled: true, DeviceID: &fine, OS: "windows", Department: "Finance"},
		{Key: "b", Enrolled: true, DeviceID: &sick, OS: "linux", Department: "Finance"},
		{Key: "c", OS: "Windows 11", Department: "Finance", State: store.AssetNew},
		{Key: "d", OS: "macOS 14", Department: "", State: store.AssetDeployRequested},
	}
	s := Summarize(estate, map[uuid.UUID]bool{sick: true})
	tot := s.Total
	if tot.Known != 4 || tot.Protected != 1 || tot.Unhealthy != 1 || tot.NoAgent != 2 || tot.DeployRequested != 1 ||
		tot.CoveragePercent != 50 || tot.ProtectedPercent != 25 {
		t.Fatalf("total %+v", tot)
	}
	// Worst-covered first: "Unassigned" (0%) before Finance (66.7%).
	if s.ByDepartment[0].Name != "Unassigned" || s.ByDepartment[1].CoveragePercent != 66.7 {
		t.Fatalf("by department %+v", s.ByDepartment)
	}
	if empty := Summarize(nil, nil); empty.Total.CoveragePercent != 100 {
		t.Fatalf("empty estate: %+v", empty.Total)
	}
}
