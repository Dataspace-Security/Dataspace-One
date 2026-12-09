package discovery

import (
	"strings"
	"testing"
	"unicode/utf16"
)

const iscLeases = `# The format of this file is documented in the dhcpd.leases(5) manual page.
# This lease file was written by isc-dhcp-4.4.3
authoring-byte-order little-endian;
server-duid "\000\001\000\001";

lease 10.1.2.50 {
  starts 4 2026/12/03 09:00:00;
  ends 4 2026/12/03 21:00:00;
  binding state active;
  next binding state free;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "FIN-LT-042";
}
lease 10.1.2.51 {
  binding state free;
  hardware ethernet 00:11:22:33:44:66;
  client-hostname "old-box";
}
lease 10.1.2.52 {
  binding state active;
  hardware ethernet 00:11:22:33:44:77;
}
lease 10.1.2.50 {
  binding state active;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "FIN-LT-042"; # renewed
}
lease 10.1.2.53 {
  binding state active;
  hardware ethernet aa:bb:cc:dd:ee:01;
}
lease 10.1.2.53 {
  binding state expired;
  hardware ethernet aa:bb:cc:dd:ee:01;
}
`

func TestParseISCLeasesKeepsActiveLatestLeases(t *testing.T) {
	assets, skipped, format, err := ParseDHCP(strings.NewReader(iscLeases))
	if err != nil {
		t.Fatal(err)
	}
	if format != DHCPFormatISC {
		t.Fatalf("format = %q", format)
	}
	if len(assets) != 2 || skipped != 2 {
		t.Fatalf("assets = %+v, skipped = %d (free and expired-at-last are skipped)", assets, skipped)
	}
	if a := assets[0]; a.Hostname != "FIN-LT-042" || a.MACAddress != "00:11:22:33:44:55" || a.IPAddress != "10.1.2.50" || a.SourceRef != "00:11:22:33:44:55" {
		t.Fatalf("first = %+v", a)
	}
	if a := assets[1]; a.Hostname != "" || a.MACAddress != "00:11:22:33:44:77" {
		t.Fatalf("a nameless lease is kept by its MAC: %+v", a)
	}
}

const windowsExport = `<?xml version="1.0" encoding="utf-16"?>
<DHCPServer>
  <MajorVersion>10</MajorVersion>
  <IPv4>
    <Scopes>
      <Scope>
        <ScopeId>10.2.0.0</ScopeId>
        <Leases>
          <Lease>
            <IPAddress>10.2.0.10</IPAddress>
            <ScopeId>10.2.0.0</ScopeId>
            <ClientId>a0-b1-c2-d3-e4-f5</ClientId>
            <ClientType>Dhcp</ClientType>
            <HostName>hr-desk-7.corp.example.com</HostName>
            <AddressState>Active</AddressState>
          </Lease>
          <Lease>
            <IPAddress>10.2.0.11</IPAddress>
            <ClientId>a0-b1-c2-d3-e4-f6</ClientId>
            <HostName>gone.corp.example.com</HostName>
            <AddressState>Declined</AddressState>
          </Lease>
          <Lease>
            <IPAddress>10.2.0.12</IPAddress>
            <ClientId>a0-b1-c2-d3-e4-f7</ClientId>
            <HostName>printer-3</HostName>
            <AddressState>ActiveReservation</AddressState>
          </Lease>
        </Leases>
      </Scope>
    </Scopes>
  </IPv4>
</DHCPServer>`

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := []byte{0xFF, 0xFE}
	for _, c := range u {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

func TestParseWindowsDHCPExportInUTF16(t *testing.T) {
	assets, skipped, format, err := ParseDHCP(strings.NewReader(string(utf16le(windowsExport))))
	if err != nil {
		t.Fatal(err)
	}
	if format != DHCPFormatWindows || len(assets) != 2 || skipped != 1 {
		t.Fatalf("format %q, assets %+v, skipped %d", format, assets, skipped)
	}
	if a := assets[0]; HostKey(a.Hostname) != "hr-desk-7" || a.MACAddress != "a0:b1:c2:d3:e4:f5" || a.IPAddress != "10.2.0.10" {
		t.Fatalf("first = %+v", a)
	}
}

func TestParseDHCPFallsBackToCSV(t *testing.T) {
	csv := "IPAddress,ScopeId,ClientId,HostName,AddressState\n10.3.0.4,10.3.0.0,11-22-33-44-55-66,ops-lt-1.corp,Active\n"
	assets, _, format, err := ParseDHCP(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	if format != DHCPFormatCSV || len(assets) != 1 || assets[0].MACAddress != "11:22:33:44:55:66" {
		t.Fatalf("format %q assets %+v", format, assets)
	}
}

func TestParseWindowsDHCPExportRefusesAnXMLWithoutLeases(t *testing.T) {
	if _, _, _, err := ParseDHCP(strings.NewReader("<DHCPServer><IPv4/></DHCPServer>")); err == nil {
		t.Fatal("an export without -Leases must say so")
	}
}
