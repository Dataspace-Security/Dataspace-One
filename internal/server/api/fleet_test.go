package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Fleet (gaps-p7): every new route keeps the tenant boundary, the role gate
// of its neighbours and an audit row for each write.

func (f *fixture) execIn(t *testing.T, tenant uuid.UUID, q string, args ...any) {
	t.Helper()
	if err := f.env.DB.InTenant(context.Background(), tenant, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, q, args...)
		return err
	}); err != nil {
		t.Fatalf("exec: %v", err)
	}
}

func (f *fixture) tenantDevice(t *testing.T, tenant uuid.UUID) uuid.UUID {
	t.Helper()
	devices, err := f.env.DB.ListDevices(context.Background(), tenant)
	if err != nil || len(devices) == 0 {
		t.Fatalf("no device: %v", err)
	}
	return devices[0].ID
}

func TestDeviceFactsAreHonestBeforeTheAgentReportsAndTenantScoped(t *testing.T) {
	f := newFixture(t)
	dev := f.firstDevice(t)
	path := "/api/v1/devices/" + dev.String() + "/facts"

	rec := f.do(t, http.MethodGet, path, "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("facts = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["reported"] != false || body["primary_user"] != "" || body["agent_cpu_percent"] != nil {
		t.Fatalf("an agent that never reported facts shows %v", body)
	}

	now := time.Now().UTC()
	if err := f.env.DB.UpsertDeviceFacts(context.Background(), f.tenantA.ID, dev, store.DeviceFactsIn{
		PrimaryUser: "sanjay.b", IPAddress: "10.20.4.118", DiskEncryption: "on", DiskEncryptionMethod: "BitLocker",
		DiskFreeBytes: 212 << 30, DiskTotalBytes: 476 << 30, CollectedAt: now,
	}, now); err != nil {
		t.Fatal(err)
	}
	// Nobody signed in at the next beat: the last user stays.
	if err := f.env.DB.UpsertDeviceFacts(context.Background(), f.tenantA.ID, dev, store.DeviceFactsIn{
		IPAddress: "10.20.4.119", DiskEncryption: "on", DiskEncryptionMethod: "BitLocker",
		DiskFreeBytes: 211 << 30, DiskTotalBytes: 476 << 30, CollectedAt: now,
	}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	body = decode(t, f.do(t, http.MethodGet, path, "token-a-analyst").Body)
	if body["reported"] != true || body["primary_user"] != "sanjay.b" || body["ip_address"] != "10.20.4.119" ||
		body["disk_encryption"] != "on" || body["disk_encryption_method"] != "BitLocker" {
		t.Fatalf("facts = %v", body)
	}
	if body["tamper"] != nil {
		t.Errorf("an analyst was shown tamper state: %v", body["tamper"])
	}
	if admin := decode(t, f.do(t, http.MethodGet, path, "token-a").Body); admin["tamper"] == nil {
		t.Errorf("an admin was not shown tamper state: %v", admin)
	}

	// Another tenant's caller cannot read it, singly or in the list.
	if rec := f.do(t, http.MethodGet, path, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B reading tenant A's facts = %d", rec.Code)
	}
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/devices/facts", "token-b").Body)
	if facts, _ := list["facts"].([]any); len(facts) != 0 {
		t.Errorf("tenant B's list holds tenant A's facts: %v", facts)
	}
	list = decode(t, f.do(t, http.MethodGet, "/api/v1/devices/facts", "token-a-auditor").Body)
	if facts, _ := list["facts"].([]any); len(facts) != 1 {
		t.Errorf("tenant A's list = %v", list)
	}
}

func TestPseudonymsHideThePrimaryUser(t *testing.T) {
	f := newOpsFixture(t)
	dev := f.firstDevice(t)
	now := time.Now()
	if err := f.env.DB.UpsertDeviceFacts(context.Background(), f.tenantA.ID, dev,
		store.DeviceFactsIn{PrimaryUser: `ACME\sanjay.b`}, now); err != nil {
		t.Fatal(err)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/privacy", "token-a-owner",
		map[string]any{"coaching_enabled": true, "pseudonymise_users": true}); rec.Code != http.StatusOK {
		t.Fatalf("pseudonyms on = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, f.do(t, http.MethodGet, "/api/v1/devices/"+dev.String()+"/facts", "token-a-analyst").Body)
	if u, _ := body["primary_user"].(string); strings.Contains(u, "sanjay") || body["primary_user_pseudonym"] != true {
		t.Fatalf("pseudonyms on, but the facts show %v", body)
	}
}

func TestChangingADeviceGroupIsAdminOnlyReasonedAndAudited(t *testing.T) {
	f := newFixture(t)
	dev := f.firstDevice(t)
	group := createGroup(t, f, "token-a", "Finance laptops")
	gid := group["ID"]
	if gid == nil {
		gid = group["id"]
	}
	path := "/api/v1/devices/" + dev.String() + "/group"
	body := map[string]any{"group_id": gid, "reason": "moved to the finance team"}

	for _, tc := range []struct {
		token string
		want  int
	}{
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusForbidden},
		{"token-b", http.StatusNotFound},
	} {
		if rec := f.sendJSON(t, http.MethodPut, path, tc.token, body); rec.Code != tc.want {
			t.Errorf("%s = %d, want %d", tc.token, rec.Code, tc.want)
		}
	}
	if rec := f.sendJSON(t, http.MethodPut, path, "token-a", map[string]any{"group_id": gid}); rec.Code != http.StatusBadRequest {
		t.Errorf("no reason = %d", rec.Code)
	}
	// A group of another tenant is not one this tenant can name.
	other := createGroup(t, f, "token-b", "Beta group")
	otherID := other["ID"]
	if otherID == nil {
		otherID = other["id"]
	}
	if rec := f.sendJSON(t, http.MethodPut, path, "token-a", map[string]any{"group_id": otherID, "reason": "cross tenant"}); rec.Code != http.StatusBadRequest {
		t.Errorf("another tenant's group = %d", rec.Code)
	}
	rec := f.sendJSON(t, http.MethodPut, path, "token-a", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("change group = %d %s", rec.Code, rec.Body)
	}
	d, err := f.env.DB.DeviceByID(context.Background(), f.tenantA.ID, dev)
	if err != nil || d.DeviceGroupID == nil || d.DeviceGroupID.String() != gid {
		t.Fatalf("device group = %v (%v)", d.DeviceGroupID, err)
	}
	audit := f.auditActions(t, f.tenantA.ID, "device.change_group")
	if len(audit) != 1 || !strings.Contains(string(audit[0].Detail), "Finance laptops") ||
		!strings.Contains(string(audit[0].Detail), "moved to the finance team") {
		t.Fatalf("audit = %+v", audit)
	}
	// Out of every group with null.
	if rec := f.sendJSON(t, http.MethodPut, path, "token-a", map[string]any{"group_id": nil, "reason": "left finance"}); rec.Code != http.StatusOK {
		t.Fatalf("clear group = %d %s", rec.Code, rec.Body)
	}
	if d, _ := f.env.DB.DeviceByID(context.Background(), f.tenantA.ID, dev); d.DeviceGroupID != nil {
		t.Errorf("group not cleared: %v", d.DeviceGroupID)
	}
}

// gaps security M3: a move changes the bundle the device runs, so a console
// session is asked for step-up, the same as lowering a policy's stage.
func TestChangingADeviceGroupAsksForStepUp(t *testing.T) {
	f := newFixture(t)
	dev := f.firstDevice(t)
	group := createGroup(t, f, "token-a", "Lab machines")
	gid := group["ID"]
	if gid == nil {
		gid = group["id"]
	}
	path := "/api/v1/devices/" + dev.String() + "/group"
	body := map[string]any{"group_id": gid, "reason": "moved to the lab"}
	cookie := f.signIn(t, "token-a")

	rec := f.idReq(t, http.MethodPut, path, cookie, body, reason(goodReason))
	if rec.Code != http.StatusForbidden || errorCode(t, rec) != "step_up_required" {
		t.Fatalf("without a factor = %d %s, want step_up_required", rec.Code, rec.Body)
	}
	f.enrolTOTP(t, cookie)
	if rec := f.idReq(t, http.MethodPut, path, cookie, body, nil); errorCode(t, rec) != "step_up_required" {
		t.Fatalf("without a step-up reason = %d %s", rec.Code, rec.Body)
	}
	if d, _ := f.env.DB.DeviceByID(context.Background(), f.tenantA.ID, dev); d.DeviceGroupID != nil {
		t.Fatalf("the device moved before step-up: %v", d.DeviceGroupID)
	}
	if rec := f.idReq(t, http.MethodPut, path, cookie, body, reason(goodReason)); rec.Code != http.StatusOK {
		t.Fatalf("with step-up = %d %s", rec.Code, rec.Body)
	}
	if d, _ := f.env.DB.DeviceByID(context.Background(), f.tenantA.ID, dev); d.DeviceGroupID == nil || d.DeviceGroupID.String() != gid {
		t.Fatalf("device group = %v", d.DeviceGroupID)
	}
	audit := f.auditActions(t, f.tenantA.ID, "device.change_group")
	if len(audit) != 1 || !strings.Contains(string(audit[0].Detail), `"step_up"`) ||
		!strings.Contains(string(audit[0].Detail), goodReason) {
		t.Fatalf("audit = %+v, want the step-up on the row", audit)
	}
}

func TestSoftwareSummaryAndPolicy(t *testing.T) {
	f := newFixture(t)
	dev := f.firstDevice(t)
	if _, _, err := f.env.DB.ReplaceSoftware(context.Background(), f.tenantA.ID, dev, []store.IncomingSoftware{
		{Name: "Google Chrome", Version: "131.0.6778.70", Publisher: "Google LLC"},
		{Name: "AnyDesk", Version: "8.1.0", Publisher: "AnyDesk Software GmbH"},
	}); err != nil {
		t.Fatal(err)
	}
	devB := f.tenantDevice(t, f.tenantB.ID)
	if _, _, err := f.env.DB.ReplaceSoftware(context.Background(), f.tenantB.ID, devB, []store.IncomingSoftware{
		{Name: "Google Chrome", Version: "131.0.6778.86", Publisher: "Google LLC"},
	}); err != nil {
		t.Fatal(err)
	}

	// Publisher search, tenant-scoped: B's newer Chrome does not make A's outdated.
	rec := f.do(t, http.MethodGet, "/api/v1/software/summary?q=google", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("summary = %d %s", rec.Code, rec.Body)
	}
	var sum struct {
		Apps []store.SoftwareApp `json:"apps"`
		Scan store.SoftwareScan  `json:"scan"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if len(sum.Apps) != 1 || sum.Apps[0].Name != "Google Chrome" || sum.Apps[0].Newest != "131.0.6778.70" ||
		sum.Apps[0].Outdated != 0 || sum.Apps[0].Devices != 1 {
		t.Fatalf("summary by publisher = %+v", sum.Apps)
	}
	if sum.Scan.Reporting != 1 {
		t.Errorf("scan = %+v", sum.Scan)
	}

	put := map[string]any{"name": "AnyDesk", "publisher": "AnyDesk Software GmbH", "status": "blocked",
		"category": "Remote access", "risk": "high"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/software/policy", "token-a-analyst", put); rec.Code != http.StatusForbidden {
		t.Errorf("analyst policy = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/software/policy", "token-a",
		map[string]any{"name": "AnyDesk", "status": "removed"}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad status = %d", rec.Code)
	}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/software/policy", "token-a", put)
	if rec.Code != http.StatusOK {
		t.Fatalf("policy = %d %s", rec.Code, rec.Body)
	}
	pid := decode(t, rec.Body)["id"].(string)
	if len(f.auditActions(t, f.tenantA.ID, "software.policy_set")) != 1 {
		t.Error("policy write not audited")
	}
	// Matched case-insensitively onto the app in the summary.
	if err := json.Unmarshal(f.do(t, http.MethodGet, "/api/v1/software/summary?q=anydesk", "token-a").Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if len(sum.Apps) != 1 || sum.Apps[0].Policy == nil || sum.Apps[0].Policy.Status != "blocked" || sum.Apps[0].Policy.Risk != "high" {
		t.Fatalf("summary policy = %+v", sum.Apps)
	}
	// FL-4: adding the same app again (any letter case) from a reset form
	// does not overwrite it: 409 with the existing entry, nothing changed.
	again := map[string]any{"name": "anydesk", "publisher": "AnyDesk Software GmbH", "status": "approved"}
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/software/policy", "token-a", again)
	if rec.Code != http.StatusConflict {
		t.Fatalf("re-add without replace = %d %s, want 409", rec.Code, rec.Body)
	}
	conflict := decode(t, rec.Body)
	existing, _ := conflict["existing"].(map[string]any)
	if conflict["code"] != "software_policy_exists" || existing["status"] != "blocked" || existing["risk"] != "high" {
		t.Errorf("409 body = %v", conflict)
	}
	if msg, _ := conflict["error"].(string); !strings.Contains(msg, "Unapproved · High risk") {
		t.Errorf("409 message = %q", msg)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "software.policy_set")); n != 1 {
		t.Errorf("a refused re-add was audited as a change (%d rows)", n)
	}
	// With replace it changes, and the audit row keeps what it was.
	again["replace"] = true
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/software/policy", "token-a", again); rec.Code != http.StatusOK {
		t.Fatalf("replace = %d %s", rec.Code, rec.Body)
	}
	if n := len(f.auditActions(t, f.tenantA.ID, "software.policy_set")); n != 2 {
		t.Errorf("replace audit rows = %d, want 2", n)
	}
	put["replace"] = true
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/software/policy", "token-a", put); rec.Code != http.StatusOK {
		t.Fatalf("restore = %d %s", rec.Code, rec.Body)
	}
	// Tenant B sees none of it and cannot delete it.
	if list := decode(t, f.do(t, http.MethodGet, "/api/v1/software/policy", "token-b").Body); len(list["policy"].([]any)) != 0 {
		t.Errorf("tenant B sees A's policy: %v", list)
	}
	if rec := f.sendJSON(t, http.MethodDelete, "/api/v1/software/policy/"+pid, "token-b", nil); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B delete = %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodDelete, "/api/v1/software/policy/"+pid, "token-a", nil); rec.Code != http.StatusNoContent {
		t.Errorf("delete = %d %s", rec.Code, rec.Body)
	}
	if len(f.auditActions(t, f.tenantA.ID, "software.policy_clear")) != 1 {
		t.Error("policy delete not audited")
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"131.0.6778.86", "131.0.6778.70", 1}, {"3.12.7", "3.9.1", 1}, {"2409", "2410", -1},
		{"6.2.11", "6.2.11", 0}, {"1.0", "1.0.1", -1}, {"24.005.20320", "24.5.1", 1},
	} {
		if got := store.CompareVersions(c.a, c.b); (got > 0) != (c.want > 0) || (got < 0) != (c.want < 0) {
			t.Errorf("CompareVersions(%q, %q) = %d, want sign %d", c.a, c.b, got, c.want)
		}
	}
}

func TestFIMWatchedPathsAreTheOwnersAndReachTheDevice(t *testing.T) {
	f := newOpsFixture(t)
	dev := f.firstDevice(t)
	body := map[string]any{"path": `C:\Finance\Payroll`, "ops": []string{"created", "modified", "deleted", "permissions"},
		"scan_sensitive": true}
	if rec := f.send(t, http.MethodPost, "/api/v1/fim/watches", "token-a", body); rec.Code != http.StatusForbidden {
		t.Errorf("admin add = %d, want 403 (the owner's)", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/fim/watches", "token-a-owner",
		map[string]any{"path": "relative/path"}); rec.Code != http.StatusBadRequest {
		t.Errorf("relative path = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/fim/watches", "token-a-owner",
		map[string]any{"path": "/etc", "ops": []string{"renamed"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown op = %d", rec.Code)
	}
	rec := f.send(t, http.MethodPost, "/api/v1/fim/watches", "token-a-owner", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add = %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["id"].(string)
	if rec := f.send(t, http.MethodPost, "/api/v1/fim/watches", "token-a-owner", body); rec.Code != http.StatusConflict {
		t.Errorf("duplicate = %d", rec.Code)
	}
	off := false
	if rec := f.send(t, http.MethodPut, "/api/v1/fim/watches/"+id, "token-a-owner",
		map[string]any{"enabled": off, "ops": []string{"modified"}}); rec.Code != http.StatusOK {
		t.Fatalf("switch off = %d %s", rec.Code, rec.Body)
	}
	for _, a := range []string{"fim.watch_add", "fim.watch_change"} {
		if len(f.auditActions(t, f.tenantA.ID, a)) != 1 {
			t.Errorf("%s not audited", a)
		}
	}
	// Off: not sent to the device. On again: sent with its options.
	if w, err := f.env.DB.FIMWatchesForDevice(context.Background(), f.tenantA.ID, dev); err != nil || len(w) != 0 {
		t.Fatalf("watches for device while off = %v %v", w, err)
	}
	on := true
	f.send(t, http.MethodPut, "/api/v1/fim/watches/"+id, "token-a-owner", map[string]any{"enabled": on})
	w, err := f.env.DB.FIMWatchesForDevice(context.Background(), f.tenantA.ID, dev)
	if err != nil || len(w) != 1 || w[0].Path != `C:\Finance\Payroll` || !w[0].ScanSensitive ||
		len(w[0].Ops) != 1 || w[0].Ops[0] != "modified" {
		t.Fatalf("watches for device = %+v %v", w, err)
	}
	// Tenant B neither reads nor changes it, and its device gets none of it.
	devB := f.tenantDevice(t, f.tenantB.ID)
	if w, _ := f.env.DB.FIMWatchesForDevice(context.Background(), f.tenantB.ID, devB); len(w) != 0 {
		t.Errorf("tenant B's device got tenant A's watches: %v", w)
	}
	if rec := f.send(t, http.MethodGet, "/api/v1/fim/watches", "token-b", nil); rec.Code != http.StatusForbidden {
		t.Errorf("tenant B admin read = %d", rec.Code)
	}
	list := decode(t, f.send(t, http.MethodGet, "/api/v1/fim/watches", "token-a-owner", nil).Body)
	if ws, _ := list["watches"].([]any); len(ws) != 1 || list["can_edit"] != true {
		t.Errorf("list = %v", list)
	}
	if rec := f.send(t, http.MethodDelete, "/api/v1/fim/watches/"+id, "token-a-owner", nil); rec.Code != http.StatusNoContent {
		t.Errorf("remove = %d", rec.Code)
	}
}

func TestFIMChangeDetailAndReview(t *testing.T) {
	f := newOpsFixture(t)
	dev := f.firstDevice(t)
	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	if _, err := f.env.DB.UpsertFIMGroups(context.Background(), f.tenantA.ID, dev, []store.FIMGroup{
		{Day: today, Path: "/etc/sudoers", Kind: "permissions", Category: "sudoers", Count: 1, FirstAt: now, LastAt: now,
			ModeBefore: "0440", ModeAfter: "0644", Owner: "root"},
		{Day: today, Path: `C:\Finance\Payroll\march.xlsx`, Kind: "changed", Category: "custom", Count: 2,
			FirstAt: now, LastAt: now, SHA256Before: strings.Repeat("a", 64), SHA256After: strings.Repeat("b", 64),
			Matches: json.RawMessage(`[{"detector":"pan","count":41,"confidence":0.9}]`)},
	}); err != nil {
		t.Fatal(err)
	}
	viewer := f.as(t, "analyst", "fim.view")
	rec := f.send(t, http.MethodGet, "/api/v1/fim/changes?days=7&view=review", viewer, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("changes = %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Changes []store.FIMGroup `json:"changes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Changes) != 1 || out.Changes[0].Path != "/etc/sudoers" || out.Changes[0].ModeAfter != "0644" ||
		out.Changes[0].ReviewState != "needs_review" {
		t.Fatalf("review view = %+v", out.Changes)
	}
	if err := json.Unmarshal(f.send(t, http.MethodGet, "/api/v1/fim/changes?view=sensitive", viewer, nil).Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Changes) != 1 || out.Changes[0].SHA256After != strings.Repeat("b", 64) {
		t.Fatalf("sensitive view = %+v", out.Changes)
	}
	key := map[string]any{"device_id": dev.String(), "day": today, "path": "/etc/sudoers", "kind": "permissions"}
	if rec := f.send(t, http.MethodPost, "/api/v1/fim/changes/review", viewer, key); rec.Code != http.StatusForbidden {
		t.Errorf("analyst review = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/fim/changes/review", "token-b", key); rec.Code != http.StatusNotFound {
		t.Errorf("tenant B review = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/fim/changes/review", "token-a", key); rec.Code != http.StatusOK {
		t.Fatalf("review = %d %s", rec.Code, rec.Body)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/fim/changes/review", "token-a", key); rec.Code != http.StatusConflict {
		t.Errorf("second review = %d", rec.Code)
	}
	if len(f.auditActions(t, f.tenantA.ID, "fim.change_reviewed")) != 1 {
		t.Error("review not audited")
	}
	// A re-sent report with the same count keeps it reviewed; a new change
	// asks again.
	group := store.FIMGroup{Day: today, Path: "/etc/sudoers", Kind: "permissions", Category: "sudoers", Count: 1, FirstAt: now, LastAt: now}
	f.env.DB.UpsertFIMGroups(context.Background(), f.tenantA.ID, dev, []store.FIMGroup{group})
	if err := json.Unmarshal(f.send(t, http.MethodGet, "/api/v1/fim/changes?view=review", viewer, nil).Body.Bytes(), &out); err != nil || len(out.Changes) != 0 {
		t.Fatalf("re-sent report reopened the review: %+v %v", out.Changes, err)
	}
	group.Count = 2
	f.env.DB.UpsertFIMGroups(context.Background(), f.tenantA.ID, dev, []store.FIMGroup{group})
	if err := json.Unmarshal(f.send(t, http.MethodGet, "/api/v1/fim/changes?view=review", viewer, nil).Body.Bytes(), &out); err != nil || len(out.Changes) != 1 {
		t.Fatalf("a new change did not ask for review: %+v %v", out.Changes, err)
	}
	// The older agent's re-send left the detail a newer one recorded.
	if out.Changes[0].ModeAfter != "0644" {
		t.Errorf("detail lost on a re-send without it: %+v", out.Changes[0])
	}
}

func TestPatchScanAsksOnlineDevicesAndIsGated(t *testing.T) {
	pf := newPatchFixture(t)
	pf.execIn(t, pf.tenantA.ID, `update devices set last_seen_at = now() where id = $1`, pf.device)
	if rec := pf.postJSON(t, "/api/v1/patch/scan", "token-a-analyst", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst scan = %d", rec.Code)
	}
	rec := pf.postJSON(t, "/api/v1/patch/scan", "token-a", map[string]any{})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("scan = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, rec.Body); body["requested"].(float64) != 1 {
		t.Fatalf("scan = %v", body)
	}
	cmds, err := pf.env.DB.PendingCommands(context.Background(), pf.tenantA.ID, pf.device, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range cmds {
		found = found || c.Kind == protocol.CommandKindPatchScan
	}
	if !found {
		t.Fatal("no patch_scan command queued for the online device")
	}
	if len(pf.auditActions(t, pf.tenantA.ID, "patch.scan")) != 1 {
		t.Error("scan not audited")
	}
	latest := decode(t, pf.do(t, http.MethodGet, "/api/v1/patch/scan", "token-a-analyst").Body)
	if l := latest["latest"].(map[string]any); l["devices"].(float64) != 1 {
		t.Errorf("latest = %v", latest)
	}
	// Tenant B's devices were not asked.
	devB := pf.tenantDevice(t, pf.tenantB.ID)
	if cmds, _ := pf.env.DB.PendingCommands(context.Background(), pf.tenantB.ID, devB, time.Time{}); len(cmds) != 0 {
		t.Errorf("tenant B's device got %d commands", len(cmds))
	}
}

func TestInstallOnOneDeviceKeepsTheDeploymentRules(t *testing.T) {
	pf := newPatchFixture(t)
	path := "/api/v1/devices/" + pf.device.String() + "/patches/" + pf.pkgID + "/install"
	body := map[string]any{"reason": "KEV, install tonight"}
	if rec := pf.postJSON(t, path, "token-a-analyst", body); rec.Code != http.StatusForbidden {
		t.Errorf("analyst install = %d", rec.Code)
	}
	if rec := pf.postJSON(t, path, "token-a", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("no reason = %d", rec.Code)
	}
	if rec := pf.postJSON(t, path, "token-b", body); rec.Code != http.StatusNotFound && rec.Code != http.StatusForbidden {
		t.Errorf("tenant B install = %d", rec.Code)
	}
	// Staged for an active deployment: that deployment's trigger, one device.
	rec := pf.postJSON(t, path, "token-a", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("install = %d %s", rec.Code, rec.Body)
	}
	out := decode(t, rec.Body)
	if out["mode"] != "triggered" {
		t.Fatalf("install = %v", out)
	}

	// Nothing staged: a single-device deployment that waits for approval.
	second := "pkg-" + uuid.NewString()[:8]
	pf.exec(t, `insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
			product_code, severity, release_date, applicability, file_name, size, sha256, source_url,
			vendor_signature, quarantine_path, state, state_at, created_at, supersedes, prerequisites)
		values ($1,$2,$3,$4,'Chrome 131','Google','exe','131','','', 'high', '2026-11-24',
			'{"os":"windows","arch":"any"}','c.exe',1,'abc','', '{}', '/q/c.exe', 'approved','now','now','[]','[]')`,
		store.NewID(), pf.tenantA.ID, second, "bundle-"+pf.pkgID)
	rec = pf.postJSON(t, "/api/v1/devices/"+pf.device.String()+"/patches/"+second+"/install", "token-a", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("install unstaged = %d %s", rec.Code, rec.Body)
	}
	out = decode(t, rec.Body)
	dep, _ := out["deployment"].(map[string]any)
	if out["mode"] != "deployment" || dep["state"] != "pending_approval" ||
		!strings.Contains(dep["name"].(string), "on host") && !strings.Contains(dep["name"].(string), "alpha-laptop") {
		t.Fatalf("single-device deployment = %v", out)
	}
	rings, _ := dep["rings"].([]any)
	if len(rings) != 1 || !strings.Contains(mustJSON(t, rings[0]), "endpoint:"+pf.device.String()) {
		t.Fatalf("rings = %v", rings)
	}
	// A second request while that one waits is refused, not duplicated.
	if rec := pf.postJSON(t, "/api/v1/devices/"+pf.device.String()+"/patches/"+second+"/install", "token-a", body); rec.Code != http.StatusConflict {
		t.Errorf("second install while pending = %d %s", rec.Code, rec.Body)
	}
}

func TestPatchUpdatesCarryTheOS(t *testing.T) {
	pf := newPatchFixture(t)
	rec := pf.do(t, http.MethodGet, "/api/v1/patch/updates", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("updates = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	ups, _ := body["updates"].([]any)
	if len(ups) == 0 || ups[0].(map[string]any)["os"] != "windows" {
		t.Fatalf("updates = %v", ups)
	}
	if oses, _ := body["oses"].([]any); len(oses) != 1 || oses[0] != "windows" {
		t.Errorf("oses = %v", body["oses"])
	}
}

func TestScriptRunByRingResolvesLiveDevicesAndKeepsTheTiers(t *testing.T) {
	az := newAuthzFixture(t)
	scriptsOn(az)
	device := az.firstDevice(t)
	az.execIn(t, az.tenantA.ID, `update devices set rollout_ring = 3, ring_pinned = true where id = $1`, device)
	body, _ := createScript(t, az, map[string]any{"template_key": "disk-space-windows"})
	id := scriptID(t, body)

	rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a",
		map[string]any{"rings": []int{3}, "reason": scriptReason})
	if rec.Code != http.StatusCreated {
		t.Fatalf("run by ring = %d %s", rec.Code, rec.Body)
	}
	run := decode(t, rec.Body)["run"].(map[string]any)
	if rings, _ := run["target_rings"].([]any); len(rings) != 1 || rings[0].(float64) != 3 {
		t.Fatalf("run target rings = %v", run["target_rings"])
	}
	cmds, _ := az.env.DB.PendingCommands(context.Background(), az.tenantA.ID, device, time.Time{})
	if len(cmds) != 1 || cmds[0].Kind != protocol.CommandKindScript {
		t.Fatalf("commands for the ring's device = %+v", cmds)
	}
	if audit := az.auditActions(t, az.tenantA.ID, "script.run"); len(audit) != 1 || !strings.Contains(string(audit[0].Detail), `"rings":[3]`) {
		t.Fatalf("audit = %+v", audit)
	}
	// An empty ring targets nothing; an out-of-range one is refused.
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a",
		map[string]any{"rings": []int{1}, "reason": scriptReason}); rec.Code == http.StatusCreated {
		t.Errorf("empty ring started a run")
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+id+"/runs", "token-a",
		map[string]any{"rings": []int{9}, "reason": scriptReason}); rec.Code != http.StatusBadRequest {
		t.Errorf("ring 9 = %d", rec.Code)
	}
	// A high-tier script by ring still waits for a second person.
	high, code := createScript(t, az, map[string]any{
		"name": "Clear the old installer cache", "shell": "powershell", "tier": "high",
		"body": "Remove-Item -Recurse -Force C:\\ProgramData\\OldInstallers",
	})
	if code != http.StatusCreated {
		t.Fatalf("create high = %d", code)
	}
	if rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+scriptID(t, high)+"/runs", "token-a-owner",
		map[string]any{"rings": []int{3}, "reason": "the old installers fill the system drive"}); rec.Code != http.StatusAccepted {
		t.Fatalf("high-tier by ring = %d %s", rec.Code, rec.Body)
	}
}

// gaps security L6: a high-tier run by ring is approved for the devices the
// ring held when it was asked for, but rings are resolved again when it
// starts. If the ring has grown, the run is refused, nothing is sent, and
// the approver is told to have it asked for again.
func TestAnApprovedRunByRingIsRefusedWhenTheRingHasGrown(t *testing.T) {
	az := newAuthzFixture(t)
	scriptsOn(az)
	first := az.firstDevice(t)
	az.execIn(t, az.tenantA.ID, `update devices set rollout_ring = 3, ring_pinned = true where id = $1`, first)
	high, code := createScript(t, az, map[string]any{
		"name": "Clear the old installer cache", "shell": "powershell", "tier": "high",
		"body": "Remove-Item -Recurse -Force C:\\ProgramData\\OldInstallers",
	})
	if code != http.StatusCreated {
		t.Fatalf("create high = %d", code)
	}
	ask := func() string {
		rec := az.sendJSON(t, http.MethodPost, "/api/v1/scripts/"+scriptID(t, high)+"/runs", "token-a-owner",
			map[string]any{"rings": []int{3}, "reason": "the old installers fill the system drive"})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("high-tier by ring = %d %s", rec.Code, rec.Body)
		}
		return approvalID(t, rec, rec.Body.Bytes())
	}
	id := ask()

	// A second device joins ring 3 before anyone approves.
	ctx := context.Background()
	second, err := az.env.DB.EnrollDevice(ctx, store.Device{
		TenantID: az.tenantA.ID, MachineID: "RING3-NEW", Hostname: "ring3-new", OS: "windows",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := az.env.DB.Heartbeat(ctx, az.tenantA.ID, second.ID, time.Now(), 1, store.DeviceHealth{}); err != nil {
		t.Fatal(err)
	}
	az.execIn(t, az.tenantA.ID, `update devices set rollout_ring = 3, ring_pinned = true where id = $1`, second.ID)

	rec := az.sendJSON(t, http.MethodPost, changeBackend+"/"+id+"/approve", "token-a", map[string]any{"note": "checked"})
	if rec.Code == http.StatusOK {
		t.Fatalf("an approval for 1 device started a run on 2: %s", rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "more than the 1 it was approved for") {
		t.Errorf("refusal does not say why: %d %s", rec.Code, rec.Body)
	}
	for _, dev := range []uuid.UUID{first, second.ID} {
		if cmds, _ := az.env.DB.PendingCommands(ctx, az.tenantA.ID, dev, time.Time{}); len(cmds) != 0 {
			t.Errorf("device %s was sent %d commands", dev, len(cmds))
		}
	}
	if n := len(az.auditActions(t, az.tenantA.ID, "script.run")); n != 0 {
		t.Errorf("script.run audited %d times, want none", n)
	}

	// Asked for again, the approval covers both, and the run starts.
	id = ask()
	approve(t, az.fixture, id, "token-a")
	for _, dev := range []uuid.UUID{first, second.ID} {
		if cmds, _ := az.env.DB.PendingCommands(ctx, az.tenantA.ID, dev, time.Time{}); len(cmds) != 1 {
			t.Errorf("device %s has %d commands after the new approval, want 1", dev, len(cmds))
		}
	}
}
