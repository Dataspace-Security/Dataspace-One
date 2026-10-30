package api_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Taking a device out of service, over HTTP.
//
// The endpoint is the whole feature: revocation was built, enforced on the mTLS
// path, and reachable from nowhere. So these tests are mostly about the two ways
// a machine can come back -- the certificate it holds and a fresh enrollment --
// and about who is allowed to ask.

func (f *fixture) firstDevice(t *testing.T) uuid.UUID {
	t.Helper()
	devices, err := f.env.DB.ListDevices(context.Background(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("no device in the fixture: %v", err)
	}
	return devices[0].ID
}

func TestRetiringADeviceRequiresAdmin(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t).String()
	body := map[string]any{"reason": "laptop stolen"}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a", http.StatusOK},
	} {
		rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/retire", tc.token, body)
		if rec.Code != tc.want {
			t.Errorf("token %q got %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestRetiringNeedsAReason(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t).String()

	// Not defaulted to something like "retired by admin". The case this feature
	// exists for is the one where somebody later has to know what was believed
	// at the time.
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/retire", "token-a",
		map[string]any{})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
	}

	device, err := f.env.DB.DeviceByID(context.Background(), f.tenantA.ID, uuid.MustParse(id))
	if err != nil {
		t.Fatalf("read device: %v", err)
	}
	if device.Retired() {
		t.Error("a rejected request still retired the device")
	}
}

func TestRetiringIsAuditedWithTheReason(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t).String()

	before := f.countAudit(t, "device.retire")
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/retire", "token-a",
		map[string]any{"reason": "stolen from a car in Bandra"})
	if rec.Code != http.StatusOK {
		t.Fatalf("retire: %d %s", rec.Code, rec.Body)
	}
	if got := f.countAudit(t, "device.retire") - before; got != 1 {
		t.Fatalf("wrote %d audit entries, want 1", got)
	}

	detail := f.lastAuditDetail(t, "device.retire")
	if detail["reason"] != "stolen from a car in Bandra" {
		t.Errorf("the audit entry does not carry the reason: %v", detail)
	}
	if _, ok := detail["certificates_revoked"]; !ok {
		t.Error("the audit entry does not say how many certificates were cut off")
	}

	if _, err := f.env.DB.VerifyAuditChain(context.Background(), f.tenantA.ID); err != nil {
		t.Errorf("the audit chain no longer verifies: %v", err)
	}
}

func TestRetiringSomebodyElsesDeviceIsANotFound(t *testing.T) {
	f := newFixture(t)

	devices, err := f.env.DB.ListDevices(context.Background(), f.tenantB.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("tenant B has no device: %v", err)
	}
	betaID := devices[0].ID.String()

	// 404 rather than 403. Telling the caller "that exists but is not yours"
	// turns this endpoint into a way to enumerate another customer's fleet.
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+betaID+"/retire", "token-a",
		map[string]any{"reason": "wrong tenant"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404: %s", rec.Code, rec.Body)
	}

	device, err := f.env.DB.DeviceByID(context.Background(), f.tenantB.ID, devices[0].ID)
	if err != nil {
		t.Fatalf("read B's device: %v", err)
	}
	if device.Retired() {
		t.Fatal("tenant A retired tenant B's device")
	}
}

func TestReinstateSaysTheCertificatesStayRevoked(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t).String()

	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/retire", "token-a",
		map[string]any{"reason": "believed stolen"}); rec.Code != http.StatusOK {
		t.Fatalf("retire: %d %s", rec.Code, rec.Body)
	}

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/reinstate", "token-a", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("reinstate: %d %s", rec.Code, rec.Body)
	}
	// The response says it rather than leaving the admin to discover that the
	// agent still cannot connect.
	if note, _ := decode(t, rec.Body)["note"].(string); note == "" {
		t.Error("the response does not explain that the device must enroll again")
	}

	// Reinstating something that is not retired is a 404, not a silent success:
	// a no-op that reports OK is how an operator believes they undid something
	// they did to a different device.
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id+"/reinstate", "token-a", nil); rec.Code != http.StatusNotFound {
		t.Errorf("reinstating an active device gave %d, want 404", rec.Code)
	}
}

func TestGetDeviceReportsWhatRetiringWouldCutOff(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t).String()

	rec := f.do(t, http.MethodGet, "/api/v1/devices/"+id, "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if _, ok := body["live_certificates"]; !ok {
		t.Error("the response does not say how many live certificates the device holds")
	}
	if _, ok := body["device"].(map[string]any); !ok {
		t.Fatalf("no device in the response: %v", body)
	}
}

// TestTheQuarantinedRouteStillWins guards a routing accident. `/devices/{id}`
// and `/devices/quarantined` overlap, and if the wildcard ever took precedence
// the quarantine list would start answering "malformed device id".
func TestTheQuarantinedRouteStillWins(t *testing.T) {
	f := newFixture(t)

	rec := f.do(t, http.MethodGet, "/api/v1/devices/quarantined", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("the quarantined list gave %d: %s", rec.Code, rec.Body)
	}
	if _, ok := decode(t, rec.Body)["devices"]; !ok {
		t.Error("the quarantined route was handled by the device-by-id handler")
	}
}

func TestAMalformedDeviceIDIsRejectedCleanly(t *testing.T) {
	f := newFixture(t)

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/not-a-uuid/retire", "token-a",
		map[string]any{"reason": "x"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status %d, want 400: %s", rec.Code, rec.Body)
	}
}

func TestRevokingCertificatesDoesNotRetire(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t)

	rec := f.sendJSON(t, http.MethodPost, "/api/v1/devices/"+id.String()+"/revoke-certificates",
		"token-a", map[string]any{"reason": "key material may have leaked"})
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}

	device, err := f.env.DB.DeviceByID(context.Background(), f.tenantA.ID, id)
	if err != nil {
		t.Fatalf("read device: %v", err)
	}
	// The machine is still ours. Forcing a reissue must not block a device
	// somebody is about to hand back to its user.
	if device.Retired() {
		t.Fatal("revoking certificates retired the device")
	}
	if _, err := f.env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: f.tenantA.ID, MachineID: device.MachineID,
		Hostname: device.Hostname, OS: device.OS,
	}); err != nil {
		t.Errorf("the machine could not re-enroll after a revoke: %v", err)
	}
}
