package agentapi_test

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// PRD 33 active network discovery: the assignment reaches a device only in
// its signed ops document and only with both yeses (workspace switch and
// designation); a report is accepted only from such a device, held to the
// scan limits, and its machines join the estate as "network_scan".
func TestNetworkScanNeedsBothYesesAndStoresWhatItFound(t *testing.T) {
	f := newFixture(t)
	f.server.SetITOps(itops.New(f.env.DB, f.sealer, f.bundles, nil, nil))
	cert, enrolled := f.enroll(t, f.newToken(t, 2), "SCANNER-1")
	_, other := f.enroll(t, f.newToken(t, 1), "LAPTOP-7")
	pinned := ed25519.PublicKey(enrolled.SigningPublicKey)
	ctx := t.Context()
	tenantID := f.tenant.ID
	scannerID := uuid.MustParse(enrolled.DeviceID)
	if err := f.env.DB.UpsertDeviceFacts(ctx, tenantID, uuid.MustParse(other.DeviceID), store.DeviceFactsIn{IPAddress: "10.0.0.7"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	report := protocol.NetworkScanReport{
		StartedAt: now.Add(-10 * time.Minute), FinishedAt: now, Subnets: []string{"10.0.0.0/24"}, Probed: 253, ICMP: true,
		Hosts: []protocol.ScannedHost{
			{IP: "10.0.0.7", MAC: "aa:bb:cc:00:00:07", OpenPorts: []int{445}},                                    // the enrolled laptop
			{IP: "10.0.0.20", MAC: "aa:bb:cc:00:00:20", Hostname: "fin-lt-042.corp", OpenPorts: []int{135, 445}}, // Windows, no agent
			{IP: "10.0.0.30", MAC: "aa:bb:cc:00:00:30", Echo: true},                                              // no name: kept by MAC
			{IP: "10.0.0.31", Echo: true},                                                                        // neither name nor MAC: dropped
			{IP: "10.9.9.9", MAC: "aa:bb:cc:00:09:09", Echo: true},                                               // outside the subnet: dropped
		},
	}
	post := func() (int, []byte) {
		resp, body := f.post(t, f.client(cert), protocol.NetworkScanPath, report)
		return resp.StatusCode, body
	}

	// Neither yes: no assignment, and a report is refused.
	if doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID); doc.NetworkScan != nil || doc.Capabilities.NetworkScan {
		t.Fatalf("assignment sent with neither yes: %+v", doc.NetworkScan)
	}
	if code, _ := post(); code != http.StatusForbidden {
		t.Fatalf("undesignated report = %d", code)
	}
	// Designated, switch off: still nothing.
	if err := f.env.DB.SetNetworkScanner(ctx, tenantID, scannerID, true); err != nil {
		t.Fatal(err)
	}
	if doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID); doc.NetworkScan != nil {
		t.Fatal("assignment sent while the workspace switch is off")
	}
	if code, _ := post(); code != http.StatusForbidden {
		t.Fatalf("report with the switch off = %d", code)
	}
	// Both: the assignment arrives with the owner's options.
	owner := f.opsOwner(t)
	opts, err := itops.Normalize(protocol.CapabilityNetworkScan, json.RawMessage(`{"interval_hours":12,"rate_per_second":5}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.SetTenantCapability(ctx, tenantID, protocol.CapabilityNetworkScan, true, opts, owner.ID); err != nil {
		t.Fatal(err)
	}
	doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID)
	if doc.NetworkScan == nil || doc.NetworkScan.IntervalHours != 12 || doc.NetworkScan.RatePerSecond != 5 ||
		len(doc.NetworkScan.Ports) != len(protocol.NetworkScanPorts) {
		t.Fatalf("assignment = %+v", doc.NetworkScan)
	}

	// A report that claims a subnet beyond the limits is refused whole.
	for _, bad := range [][]string{{"10.0.0.0/16"}, {"8.8.8.0/24"}, {"10.0.0.0/22", "10.0.4.0/24"}, {"10.0.0.5/24"}} {
		r := report
		r.Subnets = bad
		if resp, _ := f.post(t, f.client(cert), protocol.NetworkScanPath, r); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("subnets %v = %d", bad, resp.StatusCode)
		}
	}

	code, body := post()
	if code != http.StatusOK {
		t.Fatalf("report = %d %s", code, body)
	}
	var out struct {
		Stored int `json:"stored"`
		New    int `json:"new_without_agent"`
	}
	if json.Unmarshal(body, &out); out.Stored != 2 || out.New != 2 {
		t.Fatalf("stored = %s", body)
	}
	assets, err := f.env.DB.ListDiscovered(ctx, tenantID, store.DiscoveredFilter{Source: store.SourceNetworkScan})
	if err != nil || len(assets) != 2 {
		t.Fatalf("assets %+v %v", assets, err)
	}
	byIP := map[string]store.DiscoveredAsset{}
	for _, a := range assets {
		byIP[a.IPAddress] = a
	}
	if a := byIP["10.0.0.20"]; a.HostKey != "fin-lt-042" || a.OS != "Windows" || a.SourceRef != "aa:bb:cc:00:00:20" {
		t.Fatalf("windows box = %+v", a)
	}
	if a := byIP["10.0.0.30"]; a.SourceRef != "aa:bb:cc:00:00:30" || a.HostKey != "" {
		t.Fatalf("nameless host = %+v", a)
	}

	// The coverage view counts them as machines without the agent.
	estate, err := f.env.DB.Estate(ctx, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	noAgent := 0
	for _, e := range estate {
		if !e.Enrolled {
			noAgent++
		}
	}
	if noAgent != 2 {
		t.Fatalf("machines without the agent in the estate = %d (%+v)", noAgent, estate)
	}

	// The console's scanner list shows the run.
	scanners, err := f.env.DB.ListNetworkScanners(ctx, tenantID)
	if err != nil || len(scanners) != 1 || scanners[0].LastScan == nil {
		t.Fatalf("scanners %+v %v", scanners, err)
	}
	if ls := scanners[0].LastScan; ls.Found != 2 || ls.Probed != 253 || len(ls.Subnets) != 1 || ls.Subnets[0] != "10.0.0.0/24" || !ls.ICMP {
		t.Fatalf("last scan = %+v", ls)
	}

	// Switching the device off withdraws the assignment and the right to report.
	if err := f.env.DB.SetNetworkScanner(ctx, tenantID, scannerID, false); err != nil {
		t.Fatal(err)
	}
	if doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID); doc.NetworkScan != nil {
		t.Fatal("assignment still sent after the designation was removed")
	}
	if code, _ := post(); code != http.StatusForbidden {
		t.Fatalf("report after removal = %d", code)
	}
}
