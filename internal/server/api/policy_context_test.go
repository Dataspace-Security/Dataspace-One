package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func contextPolicy(name, verdict string, match map[string]any, extra map[string]any) map[string]any {
	doc := map[string]any{"match": match, "action": map[string]any{"verdict": verdict}}
	for k, v := range extra {
		doc[k] = v
	}
	return map[string]any{"name": name, "severity": "high", "eval_order": 10, "enabled": true, "document": doc}
}

func usbAnd(leaf map[string]any) map[string]any {
	return map[string]any{"all": []any{map[string]any{"channel": []string{"usb"}}, leaf}}
}

func TestContextConditionsAreValidated(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		leaf map[string]any
		want string
	}{
		{"empty time", map[string]any{"time": map[string]any{}}, "time names neither"},
		{"bad window", map[string]any{"time": map[string]any{"windows": []any{map[string]any{"start": "9am", "end": "17:00"}}}}, "HH:MM"},
		{"bad day", map[string]any{"time": map[string]any{"windows": []any{map[string]any{"days": []string{"funday"}, "start": "09:00", "end": "17:00"}}}}, "not a day"},
		{"network without value", map[string]any{"network": map[string]any{}}, "network.corporate"},
		{"bad country", map[string]any{"location": map[string]any{"countries": []string{"India"}}}, "two-letter"},
		{"bad band", map[string]any{"risk": map[string]any{"min_band": "extreme"}}, "risk.min_band"},
		{"unknown check", map[string]any{"compliance": map[string]any{"checks": []string{"antivirus"}, "compliant": false}}, "not a check"},
		{"owner empty", map[string]any{"owner": map[string]any{}}, "owner names no"},
		{"business hours unset", map[string]any{"time": map[string]any{"business_hours": false}}, "no business hours set"},
		{"network unset", map[string]any{"network": map[string]any{"corporate": false}}, "no corporate network set"},
	}
	for _, tc := range cases {
		rec := f.postJSON(t, "/api/v1/policies", "token-a", contextPolicy("p-"+tc.name, "block", usbAnd(tc.leaf), nil))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
	}
	// Two leaves on one node are refused like any other pair.
	rec := f.postJSON(t, "/api/v1/policies", "token-a", contextPolicy("two", "block",
		map[string]any{"channel": []string{"usb"}, "risk": map[string]any{"min_band": "high"}}, nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "channel and risk") {
		t.Errorf("two leaves: %d %s", rec.Code, rec.Body)
	}
}

func TestContextConditionsSaveOnceConfigured(t *testing.T) {
	f := newFixture(t)
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/settings/policy-context", "token-a", map[string]any{
		"business_days": []string{"Mon", "tue", "wed", "thu", "fri"}, "business_start": "09:00", "business_end": "18:00",
		"business_timezone":  "Asia/Kolkata",
		"corporate_subnets":  []any{map[string]any{"cidr": "10.20.1.7/16", "site": "Pune", "country": "in"}},
		"dns_suffixes":       []string{"Corp.Example."},
		"vpn_interfaces":     []string{"utun"},
		"sites":              []any{map[string]any{"name": "Pune", "country": "IN"}},
		"patch_max_age_days": 21,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put settings: %d %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)
	if got["business_days"].([]any)[0] != "mon" || got["corporate_subnets"].([]any)[0].(map[string]any)["cidr"] != "10.20.0.0/16" ||
		got["dns_suffixes"].([]any)[0] != "corp.example" {
		t.Errorf("not normalised: %v", got)
	}
	// An analyst may read, not write.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/settings/policy-context", "token-a-analyst", map[string]any{}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst write: %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/settings/policy-context", "token-a",
		map[string]any{"corporate_subnets": []any{map[string]any{"cidr": "0.0.0.0/0"}}}); rec.Code != http.StatusBadRequest {
		t.Errorf("every-address subnet accepted: %d", rec.Code)
	}

	for name, leaf := range map[string]map[string]any{
		"after hours": {"time": map[string]any{"business_hours": false}},
		"off network": {"not": map[string]any{"network": map[string]any{"corporate": true}}},
		"risky":       {"risk": map[string]any{"min_band": "high"}},
		"unpatched":   {"compliance": map[string]any{"checks": []string{"os_patched", "disk_encryption"}, "compliant": false}},
		"abroad":      {"location": map[string]any{"countries": []string{"US"}}},
		"owner":       {"owner": map[string]any{"users": []string{"cfo@example.test"}}},
	} {
		rec := f.postJSON(t, "/api/v1/policies", "token-a", contextPolicy(name, "block", usbAnd(leaf), nil))
		if rec.Code != http.StatusCreated {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
}

func TestScheduledActivationIsValidatedAndShown(t *testing.T) {
	f := newFixture(t)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	from := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	until := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)

	rec := f.postJSON(t, "/api/v1/policies", "token-a", contextPolicy("ended", "block",
		map[string]any{"channel": []string{"usb"}}, map[string]any{"active_until": past}))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("ended schedule accepted: %d %s", rec.Code, rec.Body)
	}
	rec = f.postJSON(t, "/api/v1/policies", "token-a", contextPolicy("backwards", "block",
		map[string]any{"channel": []string{"usb"}}, map[string]any{"active_from": until, "active_until": from}))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("until before from accepted: %d", rec.Code)
	}
	rec = f.postJSON(t, "/api/v1/policies", "token-a", contextPolicy("freeze", "block",
		map[string]any{"channel": []string{"usb"}}, map[string]any{"active_from": from, "active_until": until}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("schedule: %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["ID"].(string)

	rec = f.do(t, http.MethodGet, "/api/v1/policies/analysis", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("analysis: %d %s", rec.Code, rec.Body)
	}
	schedules := decode(t, rec.Body)["schedules"].(map[string]any)
	if s, ok := schedules[id].(map[string]any); !ok || s["state"] != "scheduled" {
		t.Errorf("schedule state: %v", schedules)
	}

	// The compiled bundle carries the schedule for the endpoint.
	compiled, err := f.env.DB.EnabledPolicies(context.Background(), f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range compiled {
		if p.ID.String() == id && strings.Contains(string(p.Document), "active_from") {
			found = true
		}
	}
	if !found {
		t.Error("schedule not stored in the policy document")
	}
}

func TestShadowedAndContradictoryRulesAreWarnings(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", contextPolicy("block usb", "block",
		map[string]any{"channel": []string{"usb"}}, nil))
	if rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if w := decode(t, rec.Body)["warnings"].([]any); len(w) != 0 {
		t.Errorf("first rule warned: %v", w)
	}
	// An allow inside the block's scope never decides: saved, with a warning.
	rec = f.postJSON(t, "/api/v1/policies", "token-a", contextPolicy("allow ceo usb", "allow",
		usbAnd(map[string]any{"subject": map[string]any{"users": []string{"ceo@example.test"}}}), nil))
	if rec.Code != http.StatusCreated {
		t.Fatalf("shadowed rule refused: %d %s", rec.Code, rec.Body)
	}
	w := decode(t, rec.Body)["warnings"].([]any)
	if len(w) != 1 || w[0].(map[string]any)["kind"] != "shadowed" {
		t.Fatalf("warnings %v", w)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/policies/analysis", "token-a")
	findings := decode(t, rec.Body)["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings %v", findings)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/policies/analysis", "token-a-auditor"); rec.Code != http.StatusForbidden {
		t.Errorf("auditor: %d", rec.Code)
	}
}

func TestClassificationRulesAPI(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/classification/rules", "token-a", map[string]any{
		"name": "CAD", "label": "restricted", "processes": []string{"acad.exe"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if decode(t, rec.Body)["label"] != "RESTRICTED" {
		t.Error("label not resolved to its name")
	}
	for name, body := range map[string]map[string]any{
		"no scope":      {"name": "x", "label": "RESTRICTED"},
		"unknown label": {"name": "y", "label": "SECRETISH", "users": []string{"a"}},
		"unknown group": {"name": "z", "label": "RESTRICTED", "groups": []string{"no-such-group"}},
	} {
		if rec := f.postJSON(t, "/api/v1/classification/rules", "token-a", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	if rec := f.postJSON(t, "/api/v1/classification/rules", "token-a-analyst", map[string]any{
		"name": "a", "label": "RESTRICTED", "users": []string{"a"}}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst: %d", rec.Code)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/classification/settings", "token-a",
		map[string]any{"label_inheritance": true, "review_days": 90}); rec.Code != http.StatusOK {
		t.Fatalf("settings: %d %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/classification/settings", "token-a-analyst")
	got := decode(t, rec.Body)
	if got["label_inheritance"] != true || got["review_days"].(float64) != 90 || got["downgrade_approval"] != false {
		t.Errorf("settings %v", got)
	}
}

func TestLabelDowngradeNeedsJustificationAndApproval(t *testing.T) {
	f := newFixture(t)
	f.server.SetQueryWaitTimeout(20 * time.Millisecond)
	device := f.firstDevice(t)
	path := "/api/v1/devices/" + device.String() + "/label"
	file := "/home/a/plan.docx"

	// Setting a label where there was none: no gate.
	if rec := f.sendJSON(t, http.MethodPost, path, "token-a", map[string]any{"path": file, "label": "RESTRICTED"}); rec.Code != http.StatusOK {
		t.Fatalf("set: %d %s", rec.Code, rec.Body)
	}
	cur, found, err := f.env.DB.FileLabelAt(context.Background(), f.tenantA.ID, device, file)
	if err != nil || !found || cur.Label != "RESTRICTED" || cur.Source != "manual" || cur.ReviewDueAt != nil {
		t.Fatalf("current %+v %v %v", cur, found, err)
	}
	// Raising needs nothing.
	if rec := f.sendJSON(t, http.MethodPost, path, "token-a", map[string]any{"path": file, "label": "HIGHLY_RESTRICTED"}); rec.Code != http.StatusOK {
		t.Fatalf("raise: %d %s", rec.Code, rec.Body)
	}
	// Lowering without a reason is refused.
	rec := f.sendJSON(t, http.MethodPost, path, "token-a", map[string]any{"path": file, "label": "INTERNAL"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "justification") {
		t.Fatalf("unjustified downgrade: %d %s", rec.Code, rec.Body)
	}
	// Clearing is lowering too.
	if rec := f.sendJSON(t, http.MethodPost, path, "token-a", map[string]any{"path": file, "label": ""}); rec.Code != http.StatusBadRequest {
		t.Fatalf("unjustified clear: %d", rec.Code)
	}
	// With a reason it goes ahead, and the history keeps the reason.
	rec = f.sendJSON(t, http.MethodPost, path, "token-a", map[string]any{"path": file, "label": "CONFIDENTIAL",
		"justification": "published in the annual report"})
	if rec.Code != http.StatusOK {
		t.Fatalf("justified downgrade: %d %s", rec.Code, rec.Body)
	}
	hist, err := f.env.DB.LabelHistory(context.Background(), f.tenantA.ID, store.LabelHistoryFilter{DeviceID: &device, Path: file})
	if err != nil || len(hist) != 3 || hist[0].Justification != "published in the annual report" ||
		hist[0].FromLabel != "HIGHLY_RESTRICTED" || hist[0].ToLabel != "CONFIDENTIAL" {
		t.Fatalf("history %+v %v", hist, err)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/labels/history?device_id="+device.String()+"&path="+file, "token-a-analyst")
	if rec.Code != http.StatusOK || len(decode(t, rec.Body)["history"].([]any)) != 3 {
		t.Fatalf("history api: %d %s", rec.Code, rec.Body)
	}

	// With label.downgrade behind two people, a downgrade waits.
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/change-approvals/settings", "token-a",
		map[string]string{"action": "label.downgrade", "mode": "two_person"}); rec.Code != http.StatusOK {
		t.Fatalf("approval setting: %d %s", rec.Code, rec.Body)
	}
	rec = f.sendJSON(t, http.MethodPost, path, "token-a", map[string]any{"path": file, "label": "PUBLIC",
		"justification": "public website copy"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("held downgrade: %d %s", rec.Code, rec.Body)
	}
	if decode(t, rec.Body)["action"] != "label.downgrade" {
		t.Errorf("held as %s", rec.Body)
	}
	cur, _, _ = f.env.DB.FileLabelAt(context.Background(), f.tenantA.ID, device, file)
	if cur.Label != "CONFIDENTIAL" {
		t.Errorf("label changed before approval: %s", cur.Label)
	}
	// A raise is still direct.
	if rec := f.sendJSON(t, http.MethodPost, path, "token-a", map[string]any{"path": file, "label": "RESTRICTED"}); rec.Code != http.StatusOK {
		t.Errorf("raise held: %d", rec.Code)
	}
}

func TestLabelReviewsFlagExpired(t *testing.T) {
	f := newFixture(t)
	device := f.firstDevice(t)
	due := time.Now().Add(-time.Hour)
	if err := f.env.DB.RecordManualLabel(context.Background(), f.tenantA.ID, store.ManualLabel{
		DeviceID: device, Path: "/x.docx", Label: "RESTRICTED", ReviewDueAt: &due, ActorEmail: "a@example.test",
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/labels/reviews?expired=true", "token-a")
	body := decode(t, rec.Body)
	if rec.Code != http.StatusOK || body["expired"].(float64) != 1 {
		t.Fatalf("reviews: %d %s", rec.Code, rec.Body)
	}
	id := body["labels"].([]any)[0].(map[string]any)["id"].(string)
	next := time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if rec := f.postJSON(t, "/api/v1/labels/"+id+"/review", "token-a", map[string]any{"next_review_at": next, "note": "still needed"}); rec.Code != http.StatusOK {
		t.Fatalf("review: %d %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/labels/reviews?expired=true", "token-a")
	if decode(t, rec.Body)["expired"].(float64) != 0 {
		t.Error("still expired after review")
	}
}
