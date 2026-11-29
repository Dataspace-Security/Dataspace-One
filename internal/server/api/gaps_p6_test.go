package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The server side of Data types, Destinations, Device control and Data flow.

// seedP6Event ingests one event for a tenant's first device.
func (f *fixture) seedP6Event(t *testing.T, tenant store.Tenant, ev store.IncomingEvent) uuid.UUID {
	t.Helper()
	devices, err := f.env.DB.ListDevices(context.Background(), tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("no device: %v", err)
	}
	if ev.DeviceID == uuid.Nil {
		ev.DeviceID = devices[0].ID
	}
	if ev.EventID == "" {
		ev.EventID = uuid.NewString()
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().Add(-time.Hour)
	}
	if ev.Matches == nil {
		ev.Matches = json.RawMessage(`{}`)
	}
	if ev.Verdict == "" {
		ev.Verdict = "log"
	}
	if ev.Operation == "" {
		ev.Operation = "upload"
	}
	if _, err := f.env.DB.IngestEvent(context.Background(), tenant.ID, ev, nil); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	return ev.DeviceID
}

func (f *fixture) classifierSwitch(t *testing.T, token, id string, enabled bool) (int, map[string]any) {
	t.Helper()
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/classifiers/"+id, token, map[string]any{"enabled": enabled})
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

// --- GB3 ---------------------------------------------------------------------

// Switching a built-in identifier off is admin-only, audited, scoped to the
// workspace, listed as a pending change, and reaches devices in the bundle.
func TestABuiltInIdentifierSwitchedOffReachesTheBundle(t *testing.T) {
	f := newFixture(t)

	if code, _ := f.classifierSwitch(t, "token-a-analyst", "in_mobile", false); code != http.StatusForbidden {
		t.Fatalf("analyst switch = %d, want 403", code)
	}
	if code, _ := f.classifierSwitch(t, "token-a", "no_such", false); code != http.StatusNotFound {
		t.Fatalf("unknown id = %d, want 404", code)
	}
	if code, _ := f.classifierSwitch(t, "token-a", "custom_deal_names", false); code != http.StatusNotFound {
		t.Fatalf("custom id = %d, want 404", code)
	}
	code, body := f.classifierSwitch(t, "token-a", "in_mobile", false)
	if code != http.StatusOK || body["changed"] != true || body["enabled"] != false {
		t.Fatalf("switch off = %d %v", code, body)
	}
	// Again: no change, no second audit row.
	if code, body := f.classifierSwitch(t, "token-a", "in_mobile", false); code != http.StatusOK || body["changed"] != false {
		t.Fatalf("repeat switch = %d %v", code, body)
	}
	if got := f.auditActions(t, f.tenantA.ID, "detector.disable"); len(got) != 1 || got[0].TargetID != "in_mobile" {
		t.Fatalf("audit = %+v, want one detector.disable on in_mobile", got)
	}

	readMobile := func(token string) map[string]any {
		rec := f.do(t, http.MethodGet, "/api/v1/classifiers", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("classifiers = %d %s", rec.Code, rec.Body)
		}
		return classifierByID(t, decode(t, rec.Body), "detector", "in_mobile")
	}
	if d := readMobile("token-a-analyst"); d["enabled"] != false || d["status"] != "changed" {
		t.Fatalf("in_mobile after switch = %v, want enabled false, status changed", d)
	}
	// Another workspace is untouched.
	if d := readMobile("token-b"); d["enabled"] != true || d["status"] != "built_in" {
		t.Fatalf("tenant B in_mobile = %v", d)
	}
	// The publish review names it.
	change := changeFor(t, f.pending(t, "token-a", ""), "in_mobile")
	if change["kind"] != "detector_off" || change["change"] != "added" {
		t.Fatalf("pending change = %v", change)
	}

	b := f.publishAndRead(t)
	if len(b.DisabledDetectors) != 1 || b.DisabledDetectors[0] != "in_mobile" {
		t.Fatalf("bundle disabled_detectors = %v", b.DisabledDetectors)
	}
	if d := readMobile("token-a"); d["status"] != "built_in" {
		t.Fatalf("after publish status = %v, want built_in", d["status"])
	}

	// Back on: audited, and the next bundle carries nothing.
	if code, body := f.classifierSwitch(t, "token-a", "in_mobile", true); code != http.StatusOK || body["changed"] != true {
		t.Fatalf("switch on = %d %v", code, body)
	}
	if got := f.auditActions(t, f.tenantA.ID, "detector.enable"); len(got) != 1 {
		t.Fatalf("enable audit = %d rows", len(got))
	}
	if b := f.publishAndRead(t); len(b.DisabledDetectors) != 0 {
		t.Fatalf("after switching on, bundle still carries %v", b.DisabledDetectors)
	}
}

// Switching off an identifier an enabled policy uses names that policy.
func TestSwitchingOffAnIdentifierNamesThePoliciesThatUseIt(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Aadhaar to USB", "severity": "high", "eval_order": 10, "enabled": true,
		"document": map[string]any{
			"match":  map[string]any{"data": map[string]any{"detector": "aadhaar"}},
			"action": map[string]any{"verdict": "block"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("policy = %d %s", rec.Code, rec.Body)
	}
	code, body := f.classifierSwitch(t, "token-a", "aadhaar", false)
	if code != http.StatusOK {
		t.Fatalf("switch = %d %v", code, body)
	}
	using, _ := body["policies_using"].([]any)
	if len(using) != 1 || !strings.Contains(using[0].(string), "Aadhaar to USB") {
		t.Fatalf("policies_using = %v", body["policies_using"])
	}
}

// Stats sum the endpoints' counts per detector in the window, per workspace.
func TestClassifierStatsSumTheReportedCounts(t *testing.T) {
	f := newFixture(t)
	f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "usb", Label: "RESTRICTED",
		Matches: json.RawMessage(`{"aadhaar": {"count": 412, "confidence": 0.9}, "pan": {"count": 2}}`)})
	f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "email", Label: "RESTRICTED",
		Matches: json.RawMessage(`{"aadhaar": {"count": 31}}`)})
	f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "email", Label: "RESTRICTED",
		OccurredAt: time.Now().Add(-10 * 24 * time.Hour),
		Matches:    json.RawMessage(`{"aadhaar": {"count": 1000}}`)})
	f.seedP6Event(t, f.tenantB, store.IncomingEvent{Channel: "email", Label: "RESTRICTED",
		Matches: json.RawMessage(`{"aadhaar": {"count": 7}}`)})

	read := func(token, rng string) map[string]any {
		rec := f.do(t, http.MethodGet, "/api/v1/classifiers/stats?range="+rng, token)
		if rec.Code != http.StatusOK {
			t.Fatalf("stats = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)
	}
	count := func(body map[string]any, id string) float64 {
		for _, d := range body["detectors"].([]any) {
			d := d.(map[string]any)
			if d["id"] == id {
				return d["matches"].(float64)
			}
		}
		return 0
	}
	week := read("token-a-analyst", "7d")
	if count(week, "aadhaar") != 443 || count(week, "pan") != 2 || week["total"] != float64(445) {
		t.Fatalf("7d stats = %v", week)
	}
	if month := read("token-a", "30d"); count(month, "aadhaar") != 1443 {
		t.Fatalf("30d aadhaar = %v", count(month, "aadhaar"))
	}
	if b := read("token-b", "7d"); count(b, "aadhaar") != 7 {
		t.Fatalf("tenant B aadhaar = %v", count(b, "aadhaar"))
	}
	if cat, _ := week["catalogue"].([]any); len(cat) != len(detection.Default().IDs()) {
		t.Fatalf("catalogue has %d entries", len(cat))
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/classifiers/stats?range=1y", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad range = %d", rec.Code)
	}
}

// The tester runs the endpoint detector set, names a failed checksum, counts
// offsets in UTF-16, skips switched-off identifiers unless asked, and is
// admin-only.
func TestTheSampleTesterExplainsWhatWouldMatch(t *testing.T) {
	f := newFixture(t)
	c, _ := detection.VerhoeffCheckDigit("23456789012")
	aadhaar := "2345 6789 012" + string(c)
	text := "Kund€: Aadhaar: " + aadhaar + "\nCard on file: 4111 1111 1111 1112\nPhone 9876543210"

	test := func(token string, includeDisabled bool) (int, map[string]any) {
		rec := f.postJSON(t, "/api/v1/classifiers/test", token, map[string]any{
			"text": text, "include_disabled": includeDisabled,
		})
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}
	if code, _ := test("token-a-analyst", false); code != http.StatusForbidden {
		t.Fatalf("analyst test = %d, want 403", code)
	}
	code, body := test("token-a", false)
	if code != http.StatusOK {
		t.Fatalf("test = %d %v", code, body)
	}
	var sawAadhaar, sawCard, sawPhone bool
	for _, raw := range body["findings"].([]any) {
		fd := raw.(map[string]any)
		start, end := int(fd["start"].(float64)), int(fd["end"].(float64))
		// The text is all BMP, so UTF-16 units equal runes here.
		span := string([]rune(text)[start:end])
		switch {
		case fd["id"] == "aadhaar" && fd["counted"] == true && span == aadhaar:
			sawAadhaar = true
		case fd["id"] == "payment_card" && fd["counted"] == false:
			sawCard = true
		case fd["id"] == "in_mobile" && fd["counted"] == true:
			sawPhone = true
		}
	}
	if !sawAadhaar || !sawCard || !sawPhone {
		t.Fatalf("findings = %v (aadhaar %v card %v phone %v)", body["findings"], sawAadhaar, sawCard, sawPhone)
	}

	if code, _ := f.classifierSwitch(t, "token-a", "in_mobile", false); code != http.StatusOK {
		t.Fatal("switch off failed")
	}
	_, body = test("token-a", false)
	for _, raw := range body["findings"].([]any) {
		if raw.(map[string]any)["id"] == "in_mobile" {
			t.Fatalf("a switched-off identifier ran: %v", raw)
		}
	}
	_, body = test("token-a", true)
	found := false
	for _, raw := range body["findings"].([]any) {
		if raw.(map[string]any)["id"] == "in_mobile" {
			found = true
		}
	}
	if !found {
		t.Fatal("include_disabled did not run the switched-off identifier")
	}
}

// --- GB1 ---------------------------------------------------------------------

func TestDestinationStatsMatchHostsWithTheEndpointMatcher(t *testing.T) {
	f := newFixture(t)
	put := func(token string, body map[string]any) {
		t.Helper()
		if rec := f.sendJSON(t, http.MethodPost, "/api/v1/destination-groups", token, body); rec.Code != http.StatusCreated {
			t.Fatalf("put group = %d %s", rec.Code, rec.Body)
		}
	}
	put("token-a", map[string]any{"slug": "personal-cloud", "name": "Personal cloud",
		"domains": []string{"dropbox.com", "*.google.com"}, "account_kind": "personal"})
	put("token-a", map[string]any{"slug": "corporate", "name": "Corporate",
		"domains": []string{"*.sharepoint.com"}, "account_kind": "corporate"})
	for i := 0; i < 3; i++ {
		f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "browser_upload", Label: "RESTRICTED",
			DestinationKind: "personal", DestinationDetail: "dropbox.com"})
	}
	f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "browser_upload", Label: "RESTRICTED",
		DestinationKind: "personal", DestinationDetail: "drive.google.com"})
	f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "browser_upload", Label: "RESTRICTED",
		DestinationKind: "external", DestinationDetail: "acme.sharepoint.com"})
	// Not a host: a USB serial in the same column.
	f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "usb", Label: "RESTRICTED",
		DestinationKind: "removable", DestinationDetail: "dropbox.com"})
	f.seedP6Event(t, f.tenantB, store.IncomingEvent{Channel: "browser_upload", Label: "RESTRICTED",
		DestinationKind: "personal", DestinationDetail: "dropbox.com"})

	rec := f.do(t, http.MethodGet, "/api/v1/destination-groups/stats?range=7d", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("stats = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["risky_events"] != float64(4) || body["corporate_events"] != float64(1) {
		t.Fatalf("risky/corporate = %v / %v", body["risky_events"], body["corporate_events"])
	}
	for _, g := range body["groups"].([]any) {
		g := g.(map[string]any)
		if g["slug"] != "personal-cloud" {
			continue
		}
		hosts := g["hosts"].([]any)
		dbx, goog := hosts[0].(map[string]any), hosts[1].(map[string]any)
		if dbx["events"] != float64(3) || dbx["matched_by"] != "domain" ||
			goog["events"] != float64(1) || goog["matched_by"] != "subdomains" || g["events"] != float64(4) {
			t.Fatalf("personal cloud = %v", g)
		}
	}
	// Tenant B has no groups, so nothing.
	b := decode(t, f.do(t, http.MethodGet, "/api/v1/destination-groups/stats", "token-b").Body)
	if groups, _ := b["groups"].([]any); len(groups) != 0 || b["risky_events"] != float64(0) {
		t.Fatalf("tenant B = %v", b)
	}
}

// --- GB2 ---------------------------------------------------------------------

func TestRemovableMediaSeenPerDeviceAndSerial(t *testing.T) {
	f := newFixture(t)
	dev := f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "usb", Operation: "volume_mount",
		Label: "PUBLIC", DestinationKind: "removable", DestinationDetail: "SER-001",
		DestinationVID: "0781", DestinationPID: "5583", ActorUser: "ACME\\ravi.k"})
	for i := 0; i < 2; i++ {
		f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "usb", Operation: "file_copy",
			Label: "RESTRICTED", Verdict: "block", DestinationKind: "removable", DestinationDetail: "SER-001",
			DestinationVID: "0781", DestinationPID: "5583", ActorUser: "ACME\\ravi.k",
			Matches: json.RawMessage(`{"aadhaar": {"count": 412}}`)})
	}
	// No serial: the mount point is in the column.
	f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "usb", Operation: "volume_mount",
		Label: "PUBLIC", DestinationKind: "removable", DestinationDetail: `E:\`,
		DestinationVID: "090c", DestinationPID: "1000"})
	f.seedP6Event(t, f.tenantB, store.IncomingEvent{Channel: "usb", Operation: "volume_mount",
		Label: "PUBLIC", DestinationKind: "removable", DestinationDetail: "SER-B"})

	// An allow rule for the serial, scoped to this computer, in Enforce.
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Allow SER-001", "severity": "low", "eval_order": 1000, "enabled": true,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"usb"}},
			"action": map[string]any{"verdict": "allow"},
			"device_control": map[string]any{
				"match":  map[string]any{"kind": "serial", "serial": "SER-001"},
				"action": "allow", "device": dev.String(),
			},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("allow rule = %d %s", rec.Code, rec.Body)
	}
	ruleID := decode(t, rec.Body)["ID"].(string)
	// In Simulate the allow lists the stick without exempting it yet.
	if rec := f.postJSON(t, "/api/v1/policies/"+ruleID+"/stage", "token-a", map[string]any{
		"stage": "simulate", "note": "try it first",
	}); rec.Code != http.StatusOK {
		t.Fatalf("stage simulate = %d %s", rec.Code, rec.Body)
	}

	read := func(token string) []map[string]any {
		rec := f.do(t, http.MethodGet, "/api/v1/device-control/seen?days=30", token)
		if rec.Code != http.StatusOK {
			t.Fatalf("seen = %d %s", rec.Code, rec.Body)
		}
		var out []map[string]any
		for _, d := range decode(t, rec.Body)["devices"].([]any) {
			out = append(out, d.(map[string]any))
		}
		return out
	}
	rows := read("token-a-analyst")
	if len(rows) != 2 {
		t.Fatalf("rows = %v", rows)
	}
	var serialRow, bare map[string]any
	for _, r := range rows {
		if r["serial"] == "SER-001" {
			serialRow = r
		} else {
			bare = r
		}
	}
	if serialRow == nil || serialRow["events"] != float64(3) || serialRow["would_block_7d"] != float64(2) ||
		serialRow["copies_7d"] != float64(2) || serialRow["top_label"] != "aadhaar" ||
		serialRow["user_ref"] != "ACME\\ravi.k" || serialRow["allowed_rule_id"] != ruleID ||
		serialRow["allowed_enforcing"] != nil {
		t.Fatalf("serial row = %v", serialRow)
	}
	if rec := f.postJSON(t, "/api/v1/policies/"+ruleID+"/stage", "token-a", map[string]any{
		"stage": "enforce", "note": "allow it for real",
	}); rec.Code != http.StatusOK {
		t.Fatalf("stage = %d %s", rec.Code, rec.Body)
	}
	for _, r := range read("token-a") {
		if r["serial"] == "SER-001" && r["allowed_enforcing"] != true {
			t.Fatalf("after Enforce, allowed_enforcing = %v", r["allowed_enforcing"])
		}
	}
	if bare == nil || bare["serial"] != nil || bare["vid"] != "090c" || bare["allowed_rule_id"] != nil ||
		bare["restricted_rule_id"] != nil {
		t.Fatalf("no-serial row = %v", bare)
	}
	if b := read("token-b"); len(b) != 1 || b[0]["serial"] != "SER-B" {
		t.Fatalf("tenant B rows = %v", b)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/device-control/seen?days=400", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("days=400 = %d", rec.Code)
	}
}

// A rule scoped to one computer must name one of this workspace's devices.
func TestADeviceRuleScopedToAnotherWorkspacesDeviceIsRefused(t *testing.T) {
	f := newFixture(t)
	devicesB, err := f.env.DB.ListDevices(context.Background(), f.tenantB.ID)
	if err != nil || len(devicesB) == 0 {
		t.Fatal("no tenant B device")
	}
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name": "Allow a stick on B's laptop", "severity": "low", "eval_order": 1000, "enabled": false,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"usb"}},
			"action": map[string]any{"verdict": "allow"},
			"device_control": map[string]any{
				"match":  map[string]any{"kind": "serial", "serial": "SER-1"},
				"action": "allow", "device": devicesB[0].ID.String(),
			},
		},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not a device in this workspace") {
		t.Fatalf("foreign device scope = %d %s", rec.Code, rec.Body)
	}
}

// --- GC1 ---------------------------------------------------------------------

func TestDataFlowByTeamAndOutcome(t *testing.T) {
	f := newFixture(t)
	for _, v := range []struct {
		verdict  string
		enforced bool
		n        int
	}{{"log", false, 3}, {"warn", false, 2}, {"block", false, 4}, {"block", true, 1}} {
		for i := 0; i < v.n; i++ {
			f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "usb", Label: "RESTRICTED",
				Verdict: v.verdict, Enforced: v.enforced, DestinationKind: "removable",
				DestinationVID: "0781", DestinationPID: "5583", DestinationDetail: "SER-1",
				Matches: json.RawMessage(`{"pan": {"count": 3}}`)})
		}
	}
	// Unlabelled: not sensitive, not counted.
	f.seedP6Event(t, f.tenantA, store.IncomingEvent{Channel: "usb", Verdict: "log"})
	f.seedP6Event(t, f.tenantB, store.IncomingEvent{Channel: "email", Label: "RESTRICTED"})

	rec := f.do(t, http.MethodGet, "/api/v1/analytics/data-flow?by=group&range=7d", "token-a-analyst")
	if rec.Code != http.StatusOK {
		t.Fatalf("by group = %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	out := body["outcomes"].(map[string]any)
	if body["total"] != float64(10) || out["allowed"] != float64(3) || out["warned"] != float64(2) ||
		out["would_block"] != float64(4) || out["blocked"] != float64(1) {
		t.Fatalf("totals = %v %v", body["total"], out)
	}
	flows := body["flows"].([]any)
	if len(flows) != 1 {
		t.Fatalf("flows = %v", flows)
	}
	fl := flows[0].(map[string]any)
	if fl["group_name"] != "Other" || fl["group_id"] != "" || fl["channel"] != "usb" ||
		fl["top_destination"] != "USB 0781:5583" || fl["top_label"] != "pan" {
		t.Fatalf("flow = %v", fl)
	}
	// The plain endpoint is unchanged.
	if plain := decode(t, f.do(t, http.MethodGet, "/api/v1/analytics/data-flow", "token-a").Body); plain["edges"] == nil {
		t.Fatalf("plain data flow lost its edges: %v", plain)
	}
	if b := decode(t, f.do(t, http.MethodGet, "/api/v1/analytics/data-flow?by=group", "token-b").Body); b["total"] != float64(1) {
		t.Fatalf("tenant B total = %v", b["total"])
	}

	if all := decode(t, f.do(t, http.MethodGet, "/api/v1/analytics/data-flow?by=group&range=all", "token-a").Body); all["total"] != float64(10) || all["since"] != "" {
		t.Fatalf("range=all = %v / %v", all["total"], all["since"])
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/analytics/data-flow?by=group&range=1y", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("range=1y = %d", rec.Code)
	}
	csvRec := f.do(t, http.MethodGet, "/api/v1/analytics/data-flow.csv?range=30d", "token-a-analyst")
	if csvRec.Code != http.StatusOK || !strings.HasPrefix(csvRec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("csv = %d %s", csvRec.Code, csvRec.Header())
	}
	lines := strings.Split(strings.TrimSpace(csvRec.Body.String()), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "team,channel,outcome,events") ||
		!strings.Contains(csvRec.Body.String(), "Other,usb,would_block,4,") {
		t.Fatalf("csv body = %q", csvRec.Body.String())
	}
	if got := f.auditActions(t, f.tenantA.ID, "analytics.export"); len(got) != 1 {
		t.Fatalf("export audit rows = %d, want 1", len(got))
	}
}
