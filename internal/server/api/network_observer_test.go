package api_test

import (
	"net/http"
	"strings"
	"testing"
)

func TestNetworkObserverSwitchAndList(t *testing.T) {
	f := newOpsFixture(t)
	devices, err := f.env.DB.ListDevices(t.Context(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("devices: %v", err)
	}
	dev := devices[0]
	path := "/api/v1/devices/" + dev.ID.String() + "/network-observer"
	if rec := f.send(t, http.MethodPut, path, "token-a-analyst", map[string]any{"on": true}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPut, path, "token-a-owner", map[string]any{"on": true}); rec.Code != http.StatusOK {
		t.Fatalf("on = %d %s", rec.Code, rec.Body)
	}
	rec := f.send(t, http.MethodGet, "/api/v1/discovery/network-observers", "token-a-owner", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), dev.ID.String()) {
		t.Fatalf("list = %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(t, http.MethodPut, path, "token-a-owner", map[string]any{"on": false}); rec.Code != http.StatusOK {
		t.Fatalf("off = %d", rec.Code)
	}
	rec = f.send(t, http.MethodGet, "/api/v1/discovery/network-observers", "token-a-owner", nil)
	if strings.Contains(rec.Body.String(), dev.ID.String()) {
		t.Fatalf("still listed after off: %s", rec.Body)
	}
}
