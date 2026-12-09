package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// PRD 33 DHCP import: an ISC leases file joins the estate as source "dhcp",
// active leases only, and the import is an administrator's act.
func TestImportDHCPLeases(t *testing.T) {
	f := newFixture(t)
	leases := "lease 10.1.2.50 {\n  binding state active;\n  hardware ethernet 00:11:22:33:44:55;\n  client-hostname \"FIN-LT-042\";\n}\n" +
		"lease 10.1.2.51 {\n  binding state free;\n  hardware ethernet 00:11:22:33:44:66;\n}\n"
	if rec := f.postCSV(t, "/api/v1/discovery/import/dhcp", "token-a-analyst", leases); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst import = %d", rec.Code)
	}
	rec := f.postCSV(t, "/api/v1/discovery/import/dhcp", "token-a", leases)
	if rec.Code != http.StatusOK {
		t.Fatalf("import = %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body); got["imported"] != float64(1) || got["skipped"] != float64(1) || got["format"] != "isc" {
		t.Fatalf("import result %v", got)
	}
	assets, err := f.env.DB.ListDiscovered(t.Context(), f.tenantA.ID, store.DiscoveredFilter{Source: store.SourceDHCP})
	if err != nil || len(assets) != 1 || assets[0].HostKey != "fin-lt-042" || assets[0].MACAddress != "00:11:22:33:44:55" {
		t.Fatalf("assets %+v %v", assets, err)
	}
	if rec := f.postCSV(t, "/api/v1/discovery/import/dhcp", "token-a", "<DHCPServer/>"); rec.Code != http.StatusBadRequest {
		t.Fatalf("an export without leases = %d", rec.Code)
	}
}

// Designating a scanner is network_scan.manage, the owner's alone by
// default: an administrator sees the list but cannot designate.
func TestNetworkScannerDesignationIsTheOwners(t *testing.T) {
	f := adaptiveFixture(t) // adds token-a-owner
	devices, err := f.env.DB.ListDevices(t.Context(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("devices %v %v", devices, err)
	}
	id := devices[0].ID.String()
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/devices/"+id+"/network-scanner", "token-a", map[string]any{"on": true}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin designation = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/devices/"+id+"/network-scanner", "token-a-owner", map[string]any{"on": true}); rec.Code != http.StatusOK {
		t.Fatalf("owner designation = %d %s", rec.Code, rec.Body)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/discovery/network-scanners", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	got := decode(t, rec.Body)
	if got["enabled"] != false || got["can_designate"] != false || !strings.Contains(body, id) {
		t.Fatalf("list = %s", body)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/discovery/network-scanners", "token-b"); strings.Contains(rec.Body.String(), id) {
		t.Fatal("another tenant sees the scanner")
	}
}
