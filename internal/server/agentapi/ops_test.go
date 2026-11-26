package agentapi_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func (f *fixture) getOps(t *testing.T, cert tls.Certificate) (*http.Response, []byte) {
	t.Helper()
	resp, err := f.client(cert).Get(f.httpsrv.URL + protocol.OpsPath)
	if err != nil {
		t.Fatalf("GET ops: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

func (f *fixture) opsDoc(t *testing.T, cert tls.Certificate, pinned ed25519.PublicKey, deviceID string) protocol.OpsSettings {
	t.Helper()
	resp, body := f.getOps(t, cert)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ops = %d %s", resp.StatusCode, body)
	}
	var signed protocol.SignedOpsSettings
	if err := json.Unmarshal(body, &signed); err != nil {
		t.Fatal(err)
	}
	doc, err := signed.Open(pinned, deviceID)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return doc
}

func (f *fixture) opsOwner(t *testing.T) store.User {
	t.Helper()
	u, err := f.env.DB.CreateUser(t.Context(), store.User{TenantID: f.tenant.ID, Email: "owner-" + uuid.NewString()[:6] + "@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestTheOpsDocumentIsSignedPerDeviceAndCarriesTheIsolation: off by default;
// once the owner switches isolation on and a device is isolated, that device's
// document carries the order and its code key, signed with the key it pinned,
// and no other device's does.
func TestTheOpsDocumentIsSignedPerDeviceAndCarriesTheIsolation(t *testing.T) {
	f := newFixture(t)
	first, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-0")
	if resp, _ := f.getOps(t, first); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured = %d, want 503", resp.StatusCode)
	}
	f.server.SetITOps(itops.New(f.env.DB, f.sealer, f.bundles, nil, nil))

	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	otherCert, other := f.enroll(t, f.newToken(t, 1), "MACHINE-2")
	pinned := ed25519.PublicKey(enrolled.SigningPublicKey)

	doc := f.opsDoc(t, cert, pinned, enrolled.DeviceID)
	if doc.Capabilities != (protocol.OpsCapabilities{}) || doc.Isolation != nil || len(doc.CodeKey) != 0 || doc.FIM.Enabled {
		t.Errorf("default document = %+v", doc)
	}

	owner := f.opsOwner(t)
	if _, err := f.env.DB.SetTenantCapability(t.Context(), f.tenant.ID, protocol.CapabilityDeviceIsolation, true,
		json.RawMessage(`{"allow":[],"allow_dns":false,"max_hours":72}`), owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.DB.SetTenantCapability(t.Context(), f.tenant.ID, protocol.CapabilityFIM, true,
		json.RawMessage(`{"extra_paths":["/etc/app.conf"]}`), owner.ID); err != nil {
		t.Fatal(err)
	}
	iso, err := f.env.DB.CreateIsolation(t.Context(), f.tenant.ID, store.NewIsolation{
		DeviceID: uuid.MustParse(enrolled.DeviceID), Reason: "Ransomware note on the desktop", RequestedBy: owner.ID,
		ExpiresAt: time.Now().Add(2 * time.Hour), Allow: json.RawMessage(`[{"host":"10.0.0.53","port":53}]`),
	})
	if err != nil {
		t.Fatal(err)
	}

	doc2 := f.opsDoc(t, cert, pinned, enrolled.DeviceID)
	if doc2.Isolation == nil || doc2.Isolation.ID != iso.ID.String() || !doc2.Capabilities.DeviceIsolation ||
		len(doc2.Isolation.Allow) != 1 || len(doc2.CodeKey) != exceptioncode.KeySize ||
		!doc2.FIM.Enabled || len(doc2.FIM.ExtraPaths) != 1 {
		t.Errorf("isolated document = %+v", doc2)
	}
	if doc2.IssuedAt.Before(doc.IssuedAt) {
		t.Error("a later document is dated earlier")
	}
	otherDoc := f.opsDoc(t, otherCert, pinned, other.DeviceID)
	if otherDoc.Isolation != nil || string(otherDoc.CodeKey) == string(doc2.CodeKey) {
		t.Errorf("other device's document = %+v", otherDoc)
	}

	// The device says it applied it, then that it was released offline.
	scope := protocol.IsolationScopeRoot
	report := func(c tls.Certificate, state, method string) *http.Response {
		resp, _ := f.post(t, f.client(c), protocol.OpsIsolationPath, protocol.IsolationReport{
			IsolationID: iso.ID.String(), State: state, Method: method, At: time.Now(), Backend: "nftables",
			ControlPathScope: scope,
		})
		return resp
	}
	// Another device cannot report on it.
	if resp := report(otherCert, protocol.IsolationStateReleased, protocol.IsolationReleaseOfflineCode); resp.StatusCode != http.StatusNoContent {
		t.Errorf("foreign report = %d", resp.StatusCode)
	}
	if open, _ := f.env.DB.OpenIsolation(t.Context(), f.tenant.ID, iso.DeviceID); open == nil {
		t.Fatal("another device's report released this one")
	}
	if resp := report(cert, protocol.IsolationStateApplied, ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("applied = %d", resp.StatusCode)
	}
	open, err := f.env.DB.OpenIsolation(t.Context(), f.tenant.ID, iso.DeviceID)
	if err != nil || open == nil || open.Status != store.IsolationActive || open.Backend != "nftables" || open.AppliedAt == nil ||
		open.ControlPathScope != protocol.IsolationScopeRoot {
		t.Fatalf("after applied = %+v %v", open, err)
	}
	// A re-apply whose scope moved keeps the record current; a scope the
	// server does not know is dropped, not stored and not refused.
	scope = protocol.IsolationScopeAgent
	if resp := report(cert, protocol.IsolationStateApplied, ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("re-applied = %d", resp.StatusCode)
	}
	scope = "everyone"
	if resp := report(cert, protocol.IsolationStateApplied, ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("re-applied with an unknown scope = %d", resp.StatusCode)
	}
	if open, _ := f.env.DB.OpenIsolation(t.Context(), f.tenant.ID, iso.DeviceID); open == nil ||
		open.ControlPathScope != protocol.IsolationScopeAgent {
		t.Fatalf("after re-apply = %+v", open)
	}
	entries, err := f.env.DB.ListAuditEntries(t.Context(), f.tenant.ID, store.AuditFilter{Action: "device.isolation.applied"})
	var detail struct {
		Scope string `json:"control_path_scope"`
	}
	if err != nil || len(entries) != 1 || json.Unmarshal(entries[0].Detail, &detail) != nil || detail.Scope != protocol.IsolationScopeRoot {
		t.Errorf("applied audit = %+v %v", entries, err)
	}
	scope = ""
	for range 2 { // said twice, recorded once
		if resp := report(cert, protocol.IsolationStateReleased, protocol.IsolationReleaseOfflineCode); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("released = %d", resp.StatusCode)
		}
	}
	hist, err := f.env.DB.DeviceIsolations(t.Context(), f.tenant.ID, iso.DeviceID, 10)
	if err != nil || len(hist) != 1 || hist[0].Status != store.IsolationReleased || hist[0].ReleaseMethod != "offline_code" {
		t.Errorf("history = %+v %v", hist, err)
	}
	entries, err = f.env.DB.ListAuditEntries(t.Context(), f.tenant.ID, store.AuditFilter{Action: "device.isolation.released"})
	if err != nil || len(entries) != 1 {
		t.Errorf("release audited %d times: %v", len(entries), err)
	}
	if resp, _ := f.post(t, f.client(cert), protocol.OpsIsolationPath, protocol.IsolationReport{
		IsolationID: iso.ID.String(), State: "vanished"}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown state = %d", resp.StatusCode)
	}
	// Released: the next document carries no order.
	if d := f.opsDoc(t, cert, pinned, enrolled.DeviceID); d.Isolation != nil {
		t.Errorf("released device still ordered: %+v", d.Isolation)
	}
}

func (f *fixture) upload(t *testing.T, cert tls.Certificate, id string, body []byte, sum string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, f.httpsrv.URL+strings.Replace(protocol.RetrievalUploadPath, "{id}", id, 1), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if sum != "" {
		req.Header.Set(protocol.RetrievalSHA256Header, sum)
	}
	resp, err := f.client(cert).Do(req)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	resp.Body.Close()
	return resp
}

// TestARetrievedFileIsTakenOnlyFromItsDeviceWithinItsCapSealed.
func TestARetrievedFileIsTakenOnlyFromItsDeviceWithinItsCapSealed(t *testing.T) {
	f := newFixture(t)
	svc := itops.New(f.env.DB, f.sealer, f.bundles, nil, nil)
	f.server.SetITOps(svc)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	otherCert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-2")
	device := uuid.MustParse(enrolled.DeviceID)
	owner := f.opsOwner(t)
	if _, err := f.env.DB.SetTenantCapability(t.Context(), f.tenant.ID, protocol.CapabilityFileRetrieval, true,
		json.RawMessage(`{"max_mb":1}`), owner.ID); err != nil {
		t.Fatal(err)
	}
	res, err := f.env.DB.IngestEvent(t.Context(), f.tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device, OccurredAt: time.Now(), Channel: "usb", Operation: "file_copy",
		ObjectPath: "/home/asha/customers.csv", Verdict: "block", Enforced: true,
		DedupeKey: "ops-" + uuid.NewString(), Severity: "high", CreateIncident: true,
	}, nil)
	if err != nil || res.IncidentID == nil {
		t.Fatalf("ingest: %v", err)
	}
	ret, err := f.env.DB.CreateRetrieval(t.Context(), f.tenant.ID, store.NewRetrieval{
		IncidentID: *res.IncidentID, EventID: res.EventUUID, DeviceID: device, Path: "/home/asha/customers.csv",
		Reason: "Confirm the content", RequestedBy: owner.ID, ExpiresAt: time.Now().Add(24 * time.Hour), MaxBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	file := []byte("name,pan\nasha,ABCDE1234F\n")
	sum := sha256.Sum256(file)
	hexSum := hex.EncodeToString(sum[:])

	cases := []struct {
		name string
		cert tls.Certificate
		body []byte
		sum  string
		want int
	}{
		{"another device", otherCert, file, hexSum, http.StatusNotFound},
		{"no checksum", cert, file, "", http.StatusBadRequest},
		{"wrong checksum", cert, file, strings.Repeat("0", 64), http.StatusBadRequest},
		{"over the cap", cert, bytes.Repeat([]byte("x"), 65), hexOf(bytes.Repeat([]byte("x"), 65)), http.StatusRequestEntityTooLarge},
	}
	for _, c := range cases {
		if resp := f.upload(t, c.cert, ret.ID.String(), c.body, c.sum); resp.StatusCode != c.want {
			t.Errorf("%s = %d, want %d", c.name, resp.StatusCode, c.want)
		}
	}
	if resp := f.upload(t, cert, ret.ID.String(), file, hexSum); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("upload = %d", resp.StatusCode)
	}
	if resp := f.upload(t, cert, ret.ID.String(), file, hexSum); resp.StatusCode != http.StatusNotFound {
		t.Errorf("second upload = %d", resp.StatusCode)
	}
	got, sealed, err := f.env.DB.RetrievalContent(t.Context(), f.tenant.ID, ret.ID)
	if err != nil || got.Status != "uploaded" || got.SHA256 != hexSum {
		t.Fatalf("stored = %+v %v", got, err)
	}
	if bytes.Contains(sealed, []byte("ABCDE1234F")) {
		t.Error("the file is stored in the clear")
	}
	plain, err := svc.Open(t.Context(), sealed)
	if err != nil || !bytes.Equal(plain, file) {
		t.Errorf("opened = %q %v", plain, err)
	}

	// A refused command marks its retrieval failed, with the device's reason.
	ret2, err := f.env.DB.CreateRetrieval(t.Context(), f.tenant.ID, store.NewRetrieval{
		IncidentID: *res.IncidentID, EventID: res.EventUUID, DeviceID: device, Path: "/home/asha/customers.csv",
		Reason: "Confirm the content", RequestedBy: owner.ID, ExpiresAt: time.Now().Add(24 * time.Hour), MaxBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, device, protocol.CommandKindRetrieveFile, json.RawMessage(`{}`), &owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.env.DB.SetRetrievalCommand(t.Context(), f.tenant.ID, ret2.ID, cmd.ID); err != nil {
		t.Fatal(err)
	}
	if resp := f.postCommandResult(t, cert, cmd.ID.String(), protocol.CommandResult{Error: "the file is gone"}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("command result = %d", resp.StatusCode)
	}
	failed, err := f.env.DB.GetRetrieval(t.Context(), f.tenant.ID, ret2.ID)
	if err != nil || failed.Status != "failed" || failed.Error != "the file is gone" {
		t.Errorf("failed retrieval = %+v %v", failed, err)
	}
	if failed.AgentNotified != nil {
		t.Errorf("a refused retrieval reports the person as told or not: %v", *failed.AgentNotified)
	}

	// What the device says about telling the person is stored as what
	// happened, whatever was asked: true and false both survive, and a
	// retrieval nobody has answered stays null.
	for _, told := range []bool{false, true} {
		reason := ""
		if !told {
			reason = "locked"
		}
		r3, err := f.env.DB.CreateRetrieval(t.Context(), f.tenant.ID, store.NewRetrieval{
			IncidentID: *res.IncidentID, EventID: res.EventUUID, DeviceID: device, Path: "/home/asha/customers.csv",
			Reason: "Confirm the content", RequestedBy: owner.ID, ExpiresAt: time.Now().Add(24 * time.Hour), MaxBytes: 64,
			Notify: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if r3.AgentNotified != nil {
			t.Fatalf("new retrieval already reports notified = %v", *r3.AgentNotified)
		}
		c3, err := f.env.DB.CreateCommand(t.Context(), f.tenant.ID, device, protocol.CommandKindRetrieveFile, json.RawMessage(`{}`), &owner.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.env.DB.SetRetrievalCommand(t.Context(), f.tenant.ID, r3.ID, c3.ID); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(protocol.RetrieveFileResult{Size: 3, SHA256: hexSum, Notified: told, NotifyReason: reason})
		if resp := f.postCommandResult(t, cert, c3.ID.String(), protocol.CommandResult{Result: body}); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("command result = %d", resp.StatusCode)
		}
		got3, err := f.env.DB.GetRetrieval(t.Context(), f.tenant.ID, r3.ID)
		if err != nil || got3.AgentNotified == nil || *got3.AgentNotified != told || !got3.EmployeeNotified ||
			(told && got3.NotifyReason != nil) || (!told && (got3.NotifyReason == nil || *got3.NotifyReason != reason)) {
			t.Errorf("told=%v: stored %+v %v", told, got3, err)
		}
	}
}

func hexOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// TestFIMReportsAreRolledUpAndOnlyTakenWhileFIMIsOn.
func TestFIMReportsAreRolledUpAndOnlyTakenWhileFIMIsOn(t *testing.T) {
	f := newFixture(t)
	f.server.SetITOps(itops.New(f.env.DB, f.sealer, f.bundles, nil, nil))
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	device := uuid.MustParse(enrolled.DeviceID)
	now := time.Now().UTC()
	group := protocol.FIMGroup{Day: now.Format("2006-01-02"), Path: "/etc/hosts", Kind: protocol.FIMChanged,
		Category: "hosts", Count: 2, FirstAt: now.Add(-time.Hour), LastAt: now}

	send := func(g ...protocol.FIMGroup) int {
		resp, _ := f.post(t, f.client(cert), protocol.FIMReportPath, protocol.FIMReport{Groups: g})
		return resp.StatusCode
	}
	stored := func() []store.FIMGroup {
		gs, err := f.env.DB.FIMGroupsSince(t.Context(), f.tenant.ID, now.AddDate(0, 0, -1), &device, 100)
		if err != nil {
			t.Fatal(err)
		}
		return gs
	}
	// Off: acknowledged, kept nowhere.
	if code := send(group); code != http.StatusNoContent || len(stored()) != 0 {
		t.Fatalf("off = %d, stored %d", code, len(stored()))
	}
	owner := f.opsOwner(t)
	if _, err := f.env.DB.SetTenantCapability(t.Context(), f.tenant.ID, protocol.CapabilityFIM, true, nil, owner.ID); err != nil {
		t.Fatal(err)
	}
	if code := send(group); code != http.StatusNoContent {
		t.Fatalf("on = %d", code)
	}
	group.Count = 5 // cumulative for the day: replaced, not added
	if code := send(group); code != http.StatusNoContent {
		t.Fatalf("again = %d", code)
	}
	if gs := stored(); len(gs) != 1 || gs[0].Count != 5 || gs[0].Category != "hosts" {
		t.Errorf("stored = %+v", gs)
	}
	for name, g := range map[string]protocol.FIMGroup{
		"bad day":    {Day: "yesterday", Path: "/etc/hosts", Kind: protocol.FIMChanged, Count: 1},
		"bad kind":   {Day: group.Day, Path: "/etc/hosts", Kind: "renamed", Count: 1},
		"bad counts": {Day: group.Day, Path: "/etc/hosts", Kind: protocol.FIMChanged, Count: 1, SuppressedCount: 2},
		"no path":    {Day: group.Day, Kind: protocol.FIMChanged, Count: 1},
	} {
		if code := send(g); code != http.StatusBadRequest {
			t.Errorf("%s = %d", name, code)
		}
	}
}
