package agentapi_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// PRD 33 network discovery: only a designated observer may report; its
// heartbeat answer says it is one; enrolled devices, broadcast and multicast
// are left out; the rest join the estate as machines from "network".
func TestNetworkObserverReportsNeighbours(t *testing.T) {
	f := newFixture(t)
	observer, obs := f.enroll(t, f.newToken(t, 2), "OBSERVER-1")
	_, other := f.enroll(t, f.newToken(t, 1), "LAPTOP-7")
	ctx := t.Context()
	tenantID := f.tenant.ID
	otherID := uuid.MustParse(other.DeviceID)
	if err := f.env.DB.UpsertDeviceFacts(ctx, tenantID, otherID, store.DeviceFactsIn{IPAddress: "10.0.0.7"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	report := protocol.NeighborReport{Neighbors: []protocol.Neighbor{
		{IP: "10.0.0.7", MAC: "aa:bb:cc:00:00:07"},                                  // the enrolled laptop
		{IP: "10.0.0.255", MAC: "ff:ff:ff:ff:ff:ff"},                                // broadcast
		{IP: "224.0.0.251", MAC: "01:00:5e:00:00:fb"},                               // multicast
		{IP: "10.0.0.50", MAC: "aa:bb:cc:00:00:50", Hostname: "PRN-2.corp.example"}, // a printer
	}}

	if resp, _ := f.post(t, f.client(observer), "/api/agent/v1/neighbors", report); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("undesignated report = %d", resp.StatusCode)
	}
	if err := f.env.DB.SetNetworkObserver(ctx, tenantID, uuid.MustParse(obs.DeviceID), true); err != nil {
		t.Fatal(err)
	}
	_, hb := f.post(t, f.client(observer), "/api/agent/v1/heartbeat", protocol.Heartbeat{})
	var ans struct {
		NetworkObserver bool `json:"network_observer"`
	}
	if json.Unmarshal(hb, &ans); !ans.NetworkObserver {
		t.Fatalf("the heartbeat does not designate the observer: %s", hb)
	}
	resp, body := f.post(t, f.client(observer), "/api/agent/v1/neighbors", report)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("report = %d %s", resp.StatusCode, body)
	}
	var out struct {
		Stored int `json:"stored"`
	}
	if json.Unmarshal(body, &out); out.Stored != 1 {
		t.Fatalf("stored %d, want only the printer: %s", out.Stored, body)
	}
	assets, err := f.env.DB.ListDiscovered(ctx, tenantID, store.DiscoveredFilter{Source: store.SourceNetwork})
	if err != nil || len(assets) != 1 || assets[0].HostKey != "prn-2" || assets[0].IPAddress != "10.0.0.50" {
		t.Fatalf("assets %+v %v", assets, err)
	}
}
