package agentapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// gaps-p7: the heartbeat's facts are stored bounded, an older agent's beat
// changes nothing, and the FIM detail and watched paths travel both ways.

func TestHeartbeatFactsAreStoredBoundedAndOlderAgentsLeaveThem(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-FACTS")
	device := uuid.MustParse(enrolled.DeviceID)

	if resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{AgentVersion: "1.0.0"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("old beat = %d %s", resp.StatusCode, body)
	}
	if _, ok, err := f.env.DB.GetDeviceFacts(t.Context(), f.tenant.ID, device); err != nil || ok {
		t.Fatalf("an agent without facts has some: %v %v", ok, err)
	}

	beat := protocol.Heartbeat{AgentVersion: "2026.11.1", Facts: &protocol.DeviceFacts{
		CollectedAt: time.Now().UTC(), PrimaryUser: "sanjay.b", IPAddress: "10.20.4.118",
		DiskEncryption: "on", DiskEncryptionMethod: "BitLocker", DiskFreeBytes: 212 << 30, DiskTotalBytes: 476 << 30,
	}}
	if resp, body := f.post(t, f.client(cert), "/api/agent/v1/heartbeat", beat); resp.StatusCode != http.StatusOK {
		t.Fatalf("beat = %d %s", resp.StatusCode, body)
	}
	got, ok, err := f.env.DB.GetDeviceFacts(t.Context(), f.tenant.ID, device)
	if err != nil || !ok || got.PrimaryUser != "sanjay.b" || got.IPAddress != "10.20.4.118" ||
		got.DiskEncryption != "on" || got.DiskEncryptionMethod != "BitLocker" || got.DiskFreeBytes != 212<<30 {
		t.Fatalf("facts = %+v %v %v", got, ok, err)
	}

	// Nonsense is not stored as fact: a bad address, an unknown state, a
	// disk with more free than total, an unknown method.
	beat.Facts = &protocol.DeviceFacts{IPAddress: "not-an-ip", DiskEncryption: "maybe",
		DiskEncryptionMethod: "Rot13", DiskFreeBytes: 10, DiskTotalBytes: 5, PrimaryUser: strings.Repeat("x", 400)}
	f.post(t, f.client(cert), "/api/agent/v1/heartbeat", beat)
	got, _, _ = f.env.DB.GetDeviceFacts(t.Context(), f.tenant.ID, device)
	if got.IPAddress != "" || got.DiskEncryption != "" || got.DiskEncryptionMethod != "" || got.DiskTotalBytes != 0 ||
		len(got.PrimaryUser) > 256 {
		t.Fatalf("bounded facts = %+v", got)
	}
	// An older agent's beat afterwards leaves the stored facts alone.
	f.post(t, f.client(cert), "/api/agent/v1/heartbeat", protocol.Heartbeat{AgentVersion: "1.0.0"})
	if again, ok, _ := f.env.DB.GetDeviceFacts(t.Context(), f.tenant.ID, device); !ok || again.ReportedAt != got.ReportedAt {
		t.Errorf("an older agent's beat changed the facts: %+v", again)
	}
}

func TestFIMDetailIsKeptAndWatchesReachTheOpsDocument(t *testing.T) {
	f := newFixture(t)
	f.server.SetITOps(itops.New(f.env.DB, f.sealer, f.bundles, nil, nil))
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-FIM")
	device := uuid.MustParse(enrolled.DeviceID)
	owner := f.opsOwner(t)
	if _, err := f.env.DB.SetTenantCapability(t.Context(), f.tenant.ID, protocol.CapabilityFIM, true,
		json.RawMessage(`{"extra_paths":["/etc/app.conf"]}`), owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.CreateFIMWatchPath(t.Context(), f.tenant.ID, store.FIMWatchPath{
		Path: "/root/Documents", Ops: []string{"created", "modified"}, ScanSensitive: true, Enabled: true,
	}, &owner.ID); err != nil {
		t.Fatal(err)
	}
	doc := f.opsDoc(t, cert, enrolled.SigningPublicKey, enrolled.DeviceID)
	if len(doc.FIM.Watches) != 1 || doc.FIM.Watches[0].Path != "/root/Documents" || !doc.FIM.Watches[0].ScanSensitive ||
		len(doc.FIM.ExtraPaths) != 2 {
		t.Fatalf("ops FIM = %+v", doc.FIM)
	}

	now := time.Now().UTC()
	g := protocol.FIMGroup{Day: now.Format("2006-01-02"), Path: "/etc/sudoers", Kind: protocol.FIMPermissions,
		Category: "sudoers", Count: 1, FirstAt: now, LastAt: now, ModeBefore: "0440", ModeAfter: "0644",
		Owner: "root", SHA256Before: "not-a-hash", Matches: []protocol.MatchSummary{{Detector: "pan", Count: 3}, {Detector: "", Count: 9}}}
	if resp, body := f.post(t, f.client(cert), protocol.FIMReportPath, protocol.FIMReport{Groups: []protocol.FIMGroup{g}}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report = %d %s", resp.StatusCode, body)
	}
	gs, err := f.env.DB.FIMChanges(t.Context(), f.tenant.ID, now.AddDate(0, 0, -1), store.FIMChangeFilter{DeviceID: &device})
	if err != nil || len(gs) != 1 {
		t.Fatalf("changes = %+v %v", gs, err)
	}
	c := gs[0]
	if c.Kind != "permissions" || c.ModeBefore != "0440" || c.ModeAfter != "0644" || c.Owner != "root" ||
		c.SHA256Before != "" || c.ReviewState != "needs_review" || !strings.Contains(string(c.Matches), `"pan"`) ||
		strings.Count(string(c.Matches), "detector") != 1 {
		t.Fatalf("stored change = %+v (%s)", c, c.Matches)
	}
}
