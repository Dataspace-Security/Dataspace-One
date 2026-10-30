package agentapi_test

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// sendSoftware posts one report as an enrolled device.
func (f *fixture) sendSoftware(t *testing.T, cert tls.Certificate, report protocol.SoftwareReport) protocol.SoftwareReportAck {
	t.Helper()
	resp, body := f.post(t, f.client(cert), "/api/agent/v1/software", report)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("software status = %d, body %s", resp.StatusCode, body)
	}
	var ack protocol.SoftwareReportAck
	if err := json.Unmarshal(body, &ack); err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	return ack
}

func TestAReportPopulatesTheSoftwareInventory(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	ack := f.sendSoftware(t, cert, protocol.SoftwareReport{
		Items: []protocol.SoftwareItem{
			{Name: "Git", Version: "2.46.0", Publisher: "The Git Development Community"},
			{Name: "Notepad++", Version: "8.6.9", Publisher: "Notepad++ Team"},
		},
	})
	if ack.Accepted != 2 {
		t.Fatalf("accepted = %d, want 2", ack.Accepted)
	}

	got, err := f.env.DB.ListSoftware(t.Context(), f.tenant.ID, store.SoftwareFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("inventory holds %d entries, want 2: %+v", len(got), got)
	}
}

// TestASecondReportRetiresWhatIsGone is the property replace-not-append
// exists for: an uninstalled application must disappear from the inventory,
// not accumulate forever as software that used to be there.
func TestASecondReportRetiresWhatIsGone(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	f.sendSoftware(t, cert, protocol.SoftwareReport{
		Items: []protocol.SoftwareItem{
			{Name: "Old Tool", Version: "1.0"},
			{Name: "Stays Installed", Version: "2.0"},
		},
	})

	ack := f.sendSoftware(t, cert, protocol.SoftwareReport{
		Items: []protocol.SoftwareItem{{Name: "Stays Installed", Version: "2.0"}},
	})
	if ack.Retired != 1 {
		t.Errorf("retired = %d, want 1", ack.Retired)
	}

	got, err := f.env.DB.ListSoftware(t.Context(), f.tenant.ID, store.SoftwareFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "Stays Installed" {
		t.Errorf("inventory = %+v, want only the software that is still installed", got)
	}
}

// TestAVersionUpgradeIsANewEntry: the unique constraint is on (device, name,
// version), not (device, name) -- an upgrade shows as a new row with its own
// first_seen, and the old version is retired the same way an uninstall is.
func TestAVersionUpgradeIsANewEntry(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	f.sendSoftware(t, cert, protocol.SoftwareReport{
		Items: []protocol.SoftwareItem{{Name: "Chrome", Version: "120.0"}},
	})
	ack := f.sendSoftware(t, cert, protocol.SoftwareReport{
		Items: []protocol.SoftwareItem{{Name: "Chrome", Version: "121.0"}},
	})
	if ack.Retired != 1 {
		t.Errorf("retired = %d, want 1 -- the old version should be gone", ack.Retired)
	}

	got, err := f.env.DB.ListSoftware(t.Context(), f.tenant.ID, store.SoftwareFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Version != "121.0" {
		t.Errorf("inventory = %+v, want only Chrome 121.0", got)
	}
}

// TestAnEmptyReportRetiresEverything: a device that legitimately has nothing
// installed, or whose lister found nothing, is reporting the truth, and the
// server must not keep stale rows around because the report was empty.
func TestAnEmptyReportRetiresEverything(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	f.sendSoftware(t, cert, protocol.SoftwareReport{
		Items: []protocol.SoftwareItem{{Name: "Something", Version: "1.0"}},
	})
	ack := f.sendSoftware(t, cert, protocol.SoftwareReport{Items: nil})
	if ack.Retired != 1 {
		t.Errorf("retired = %d, want 1", ack.Retired)
	}

	got, err := f.env.DB.ListSoftware(t.Context(), f.tenant.ID, store.SoftwareFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("inventory = %+v, want empty", got)
	}
}

// TestTheDeviceComesFromTheCertificate: same rule handleFindings follows, and
// for the same reason -- retirement deletes rows, so a forged device id would
// wipe another endpoint's inventory rather than merely pollute it.
func TestSoftwareDeviceComesFromTheCertificate(t *testing.T) {
	f := newFixture(t)
	certA, enrolledA := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	_, enrolledB := f.enroll(t, f.newToken(t, 1), "MACHINE-B")

	f.sendSoftware(t, certA, protocol.SoftwareReport{
		Items: []protocol.SoftwareItem{{Name: "Claimed On B", Version: "1.0"}},
	})

	deviceA := uuid.MustParse(enrolledA.DeviceID)
	onA, err := f.env.DB.ListSoftware(t.Context(), f.tenant.ID, store.SoftwareFilter{DeviceID: &deviceA})
	if err != nil {
		t.Fatal(err)
	}
	if len(onA) != 1 {
		t.Errorf("entry landed on %d rows for device A, want 1", len(onA))
	}

	deviceB := uuid.MustParse(enrolledB.DeviceID)
	onB, err := f.env.DB.ListSoftware(t.Context(), f.tenant.ID, store.SoftwareFilter{DeviceID: &deviceB})
	if err != nil {
		t.Fatal(err)
	}
	if len(onB) != 0 {
		t.Errorf("device A wrote %d entries onto device B", len(onB))
	}
}

func TestSoftwareRequiresAClientCertificate(t *testing.T) {
	f := newFixture(t)

	resp, _ := f.post(t, f.client(), "/api/agent/v1/software", protocol.SoftwareReport{
		Items: []protocol.SoftwareItem{{Name: "X"}},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

// TestSoftwareWithNoNameIsSkipped: an uninstall registry entry with no
// DisplayName is exactly what the Windows lister already filters, but the
// server does not trust the endpoint to have done that correctly.
func TestSoftwareWithNoNameIsSkipped(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")

	ack := f.sendSoftware(t, cert, protocol.SoftwareReport{
		Items: []protocol.SoftwareItem{{Name: ""}, {Name: "Real Entry", Version: "1.0"}},
	})
	if ack.Accepted != 1 {
		t.Errorf("accepted = %d, want 1", ack.Accepted)
	}
}
