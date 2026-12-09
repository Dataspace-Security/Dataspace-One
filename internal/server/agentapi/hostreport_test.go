package agentapi_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/exceptions"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The host report: taken only for what the server still asks, admin
// changes recorded against a baseline, launches rolled up, and a server's
// network kept for dependency mapping. A temporary authorization reaches
// the device in its exceptions document.
func TestHostReportAndAppAuthorization(t *testing.T) {
	f := newFixture(t)
	f.server.SetITOps(itops.New(f.env.DB, f.sealer, f.bundles, nil, nil))
	f.server.SetExceptions(exceptions.New(f.env.DB, f.sealer, f.bundles, nil))
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-HR")
	pinned := ed25519.PublicKey(enrolled.SigningPublicKey)
	deviceID := uuid.MustParse(enrolled.DeviceID)
	ctx := t.Context()
	now := time.Now().UTC()
	launch := protocol.LaunchObserved{Kind: protocol.LaunchPortable, Path: `C:\Users\a\Downloads\putty.exe`,
		SHA256: strings.Repeat("A", 64), User: "a", Count: 2, FirstSeen: now, LastSeen: now}
	report := protocol.HostReport{
		AdminsKnown: true, Admins: []protocol.LocalAdmin{{Account: "alice", Group: "sudo"}},
		Launches:     []protocol.LaunchObserved{launch},
		NetworkKnown: true, Listeners: []protocol.Listener{{Port: 5432}},
		Enforcement: &protocol.AppEnforcementStatus{Method: protocol.EnforceTerminate,
			Native: &protocol.NativePolicyStatus{Kind: "wdac", Mode: "audit", State: "applied"}},
	}
	send := func(rep protocol.HostReport) int {
		resp, _ := f.post(t, f.client(cert), protocol.HostReportPath, rep)
		return resp.StatusCode
	}

	// App control off, not a server: accepted, nothing kept.
	if code := send(report); code != http.StatusNoContent {
		t.Fatalf("report = %d", code)
	}
	if devs, _, _ := f.env.DB.ListLocalAdmins(ctx, f.tenant.ID, 10); len(devs) != 0 {
		t.Fatalf("admins kept while app control is off: %+v", devs)
	}

	owner := f.opsOwner(t)
	opts, _ := itops.Normalize(protocol.CapabilityAppControl, json.RawMessage(`{"mode":"learning"}`))
	if _, err := f.env.DB.SetTenantCapability(ctx, f.tenant.ID, protocol.CapabilityAppControl, true, opts, owner.ID); err != nil {
		t.Fatal(err)
	}
	doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID)
	if doc.HostReport == nil || !doc.HostReport.Admins || !doc.HostReport.Launches || doc.HostReport.Network {
		t.Fatalf("host report settings = %+v", doc.HostReport)
	}
	if doc.AppControl == nil || doc.AppControl.Mode != protocol.AppControlLearning || doc.AppControl.List != protocol.AppListBlock {
		t.Fatalf("app control = %+v", doc.AppControl)
	}
	if code := send(report); code != http.StatusNoContent {
		t.Fatalf("report = %d", code)
	}
	devs, changes, err := f.env.DB.ListLocalAdmins(ctx, f.tenant.ID, 10)
	if err != nil || len(devs) != 1 || len(devs[0].Admins) != 1 || len(changes) != 0 {
		t.Fatalf("baseline: devs=%+v changes=%+v err=%v", devs, changes, err)
	}
	// Bob is added, Alice removed: two changes.
	report.Admins = []protocol.LocalAdmin{{Account: "bob", Group: "sudo"}}
	_ = send(report)
	_, changes, _ = f.env.DB.ListLocalAdmins(ctx, f.tenant.ID, 10)
	if len(changes) != 2 {
		t.Fatalf("changes = %+v", changes)
	}
	launches, _ := f.env.DB.ListLaunches(ctx, f.tenant.ID, protocol.LaunchPortable, 10)
	if len(launches) != 1 || launches[0].Launches != 4 || launches[0].SHA256 != strings.Repeat("a", 64) {
		t.Fatalf("launches = %+v", launches)
	}
	status, _ := f.env.DB.ListAppControlStatus(ctx, f.tenant.ID)
	if len(status) != 1 || status[0].Method != protocol.EnforceTerminate || status[0].Native == nil || status[0].Native.Kind != "wdac" {
		t.Fatalf("status = %+v", status)
	}
	var listeners int
	_ = f.env.DB.InTenant(ctx, f.tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from device_listeners`).Scan(&listeners)
	})
	if listeners != 0 {
		t.Fatal("network kept for a device that is not a server")
	}

	// Tagged server: asked for, and kept.
	if err := f.env.DB.InTenant(ctx, f.tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		return store.SetRemoteTagTx(ctx, tx, f.tenant.ID, deviceID, "server", nil, now)
	}); err != nil {
		t.Fatal(err)
	}
	if doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID); doc.HostReport == nil || !doc.HostReport.Network {
		t.Fatalf("server not asked for its network: %+v", doc.HostReport)
	}
	_ = send(report)
	_ = f.env.DB.InTenant(ctx, f.tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from device_listeners`).Scan(&listeners)
	})
	if listeners != 1 {
		t.Fatalf("listeners = %d", listeners)
	}

	// Malformed parts are refused.
	bad := report
	bad.Launches = []protocol.LaunchObserved{{Kind: "nonsense", Path: "/x", Count: 1, FirstSeen: now, LastSeen: now}}
	if code := send(bad); code != http.StatusBadRequest {
		t.Fatalf("bad kind = %d", code)
	}

	// A temporary authorization of one executable reaches the device.
	sum := strings.Repeat("b", 64)
	g, err := f.env.DB.CreateAppAuthorization(ctx, f.tenant.ID, store.AppAuthorization{
		DeviceID: deviceID, PolicyID: uuid.MustParse(protocol.AppAuthorizationID(sum)), Label: "test",
		Duration: "1h", By: owner.ID}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, body := f.getExceptions(t, cert, 0)
	var signed protocol.SignedExceptionGrants
	if err := json.Unmarshal(body, &signed); err != nil {
		t.Fatalf("exceptions document: %v %s", err, body)
	}
	grants, err := signed.Open(pinned, enrolled.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, eg := range grants.Grants {
		if eg.PolicyID == protocol.AppAuthorizationID(sum) && len(eg.Channels) == 1 && eg.Channels[0] == protocol.AppAuthorizationChannel {
			found = true
		}
	}
	if !found {
		t.Fatalf("authorization %s not in the document: %+v", g.ID, grants.Grants)
	}
}
