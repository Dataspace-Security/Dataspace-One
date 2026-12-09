package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Releasing a quarantined file is an admin act with a reason, and the
// command carries a grant that opens under the key the device pinned and
// names exactly that device, entry and action.
func TestQuarantineReleaseQueuesASignedGrant(t *testing.T) {
	f := newOpsFixture(t)
	devices, err := f.env.DB.ListDevices(t.Context(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("devices: %v", err)
	}
	dev := devices[0].ID
	qid := strings.Repeat("ab", 16)
	base := "/api/v1/devices/" + dev.String() + "/quarantine/"
	body := map[string]any{"reason": "user needs the file back"}

	if rec := f.send(t, http.MethodPost, base+qid+"/release", "token-a-owner", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("no reason = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, base+"../etc/release", "token-a-owner", body); rec.Code == http.StatusAccepted {
		t.Errorf("a path was accepted as a vault id")
	}
	if rec := f.send(t, http.MethodPost, base+qid+"/shred", "token-a-owner", body); rec.Code != http.StatusNotFound {
		t.Errorf("unknown action = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, base+qid+"/release", "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Errorf("analyst = %d", rec.Code)
	}
	rec := f.send(t, http.MethodPost, base+qid+"/release", "token-a-owner", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("release = %d %s", rec.Code, rec.Body)
	}
	cmds, err := f.env.DB.PendingCommands(t.Context(), f.tenantA.ID, dev, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var found *protocol.QuarantinePayload
	for _, c := range cmds {
		if c.Kind == protocol.CommandKindQuarantine {
			var p protocol.QuarantinePayload
			if err := json.Unmarshal(c.Payload, &p); err != nil {
				t.Fatal(err)
			}
			found = &p
		}
	}
	if found == nil {
		t.Fatalf("no quarantine command queued: %+v", cmds)
	}
	key, err := f.env.DB.ActiveSigningKey(t.Context(), f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	g, err := found.Grant.Open(key.PublicKey, dev.String())
	if err != nil {
		t.Fatalf("grant does not open: %v", err)
	}
	if g.QuarantineID != qid || g.Action != protocol.QuarantineRelease {
		t.Errorf("grant = %+v", g)
	}
	if _, err := found.Grant.Open(key.PublicKey, "00000000-0000-0000-0000-000000000000"); err == nil {
		t.Error("the grant opened for another device")
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "device.quarantine.release")); n != 1 {
		t.Errorf("audited %d times", n)
	}
}
