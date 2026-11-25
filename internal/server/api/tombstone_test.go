package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// The device list carries the uninstall tombstone: null for a device whose
// agent was never removed with its code, the time the report was received
// for one that was.
func TestTheDeviceListExposesTheUninstallTombstone(t *testing.T) {
	f := newFixture(t)
	id := f.firstDevice(t)
	tombstone := func() *time.Time {
		t.Helper()
		rec := f.do(t, http.MethodGet, "/api/v1/devices", "token-a")
		if rec.Code != http.StatusOK {
			t.Fatalf("list devices = %d %s", rec.Code, rec.Body)
		}
		var out struct {
			Devices []struct {
				ID            string
				UninstalledAt *time.Time
			} `json:"devices"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for _, d := range out.Devices {
			if d.ID == id.String() {
				return d.UninstalledAt
			}
		}
		t.Fatalf("device %s not listed", id)
		return nil
	}
	if at := tombstone(); at != nil {
		t.Fatalf("a device never uninstalled has a tombstone: %v", at)
	}
	rec, err := f.env.DB.InsertTamperReport(context.Background(), f.tenantA.ID, store.TamperReport{
		DeviceID: id, Kind: "uninstall_authorized", OccurredAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if at := tombstone(); at == nil || !at.Equal(rec.ReceivedAt) {
		t.Fatalf("tombstone = %v, want the report's receipt time %v", at, rec.ReceivedAt)
	}
}
