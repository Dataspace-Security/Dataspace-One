package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// PRD 4/5 insider-risk indicators against the database. Rule 23 is checked
// as a property of the answers: every view carries the notice, and nothing
// here has a way to act on a person.

func (f *fixture) insiderEvent(t *testing.T, user, channel, op, sha string, at time.Time, incident bool) {
	t.Helper()
	devices, err := f.env.DB.ListDevices(context.Background(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("devices: %v", err)
	}
	key := uuid.NewString()
	if _, err := f.env.DB.IngestEvent(context.Background(), f.tenantA.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID, OccurredAt: at.Truncate(time.Microsecond),
		Channel: channel, Operation: op, ActorUser: user, ObjectPath: `C:\Users\x\report.xlsx`,
		ObjectSize: 4 << 20, ObjectSHA256: sha, Label: "RESTRICTED", Verdict: "block", Enforced: true,
		Matches: json.RawMessage(`{}`), DedupeKey: key, CreateIncident: incident,
	}, func(int) (int, json.RawMessage) { return 60, nil }); err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

func TestRepeatOffendersAreFlaggedOnIncidentsAndPeople(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	for i := 0; i < 3; i++ {
		f.insiderEvent(t, "priya@alpha.example", "usb", "file_copy", "", now.Add(-time.Duration(i)*time.Hour), true)
	}
	f.insiderEvent(t, "ravi@alpha.example", "usb", "file_copy", "", now, true)

	body := decode(t, f.do(t, http.MethodGet, "/api/v1/insider-risk/repeat-offenders", "token-a-analyst").Body)
	people := body["people"].([]any)
	if len(people) != 1 || people[0].(map[string]any)["incidents"].(float64) != 3 || !strings.Contains(body["notice"].(string), "not findings") {
		t.Fatalf("repeat offenders = %v", body)
	}

	list := decode(t, f.do(t, http.MethodGet, "/api/v1/incidents", "token-a").Body)
	flagged := 0
	for _, raw := range list["incidents"].([]any) {
		inc := raw.(map[string]any)
		if inc["repeat_offender"] == true {
			flagged++
			if inc["repeat_incidents"].(float64) != 3 {
				t.Fatalf("count = %v", inc)
			}
		}
	}
	if flagged != 3 {
		t.Fatalf("%d incidents flagged, want 3", flagged)
	}
	risk := decode(t, f.do(t, http.MethodGet, "/api/v1/people/risk?range=7d", "token-a").Body)
	for _, raw := range risk["people"].([]any) {
		row := raw.(map[string]any)
		if want := row["user_ref"] == "priya@alpha.example"; (row["repeat_offender"] == true) != want {
			t.Fatalf("people row = %v", row)
		}
	}

	// The threshold is the workspace's: raising it clears the flag.
	if rec := f.send(t, http.MethodPut, "/api/v1/insider-risk/settings", "token-a", map[string]any{
		"repeat_window_days": 30, "repeat_threshold": 4, "correlation_window_hours": 72,
		"anomaly_multiplier": 3, "anomaly_min_count": 20,
	}); rec.Code != http.StatusOK {
		t.Fatalf("settings = %d %s", rec.Code, rec.Body)
	}
	if body := decode(t, f.do(t, http.MethodGet, "/api/v1/insider-risk/repeat-offenders", "token-a").Body); len(body["people"].([]any)) != 0 {
		t.Fatalf("after raising the threshold: %v", body)
	}
	if rec := f.send(t, http.MethodPut, "/api/v1/insider-risk/settings", "token-a-analyst", map[string]any{"repeat_threshold": 2}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst settings = %d", rec.Code)
	}
}

func TestCrossChannelChainAndTimelines(t *testing.T) {
	f := newFixture(t)
	sha := strings.Repeat("ab", 32)
	base := time.Now().Add(-6 * time.Hour)
	// Downloaded from cloud, copied to USB, printed: one file, three channels.
	f.insiderEvent(t, "priya@alpha.example", "cloud_sync", "download", sha, base, true)
	f.insiderEvent(t, "priya@alpha.example", "usb", "file_copy", sha, base.Add(time.Hour), true)
	f.insiderEvent(t, "priya@alpha.example", "print", "print_job", sha, base.Add(2*time.Hour), true)
	// Someone else, another file, outside the chain.
	f.insiderEvent(t, "ravi@alpha.example", "email", "send", strings.Repeat("cd", 32), base, true)

	list := decode(t, f.do(t, http.MethodGet, "/api/v1/incidents", "token-a").Body)
	var usbID string
	for _, raw := range list["incidents"].([]any) {
		if inc := raw.(map[string]any); inc["channel"] == "usb" {
			usbID = inc["id"].(string)
		}
	}
	chain := decode(t, f.do(t, http.MethodGet, "/api/v1/incidents/"+usbID+"/chain", "token-a-auditor").Body)
	incs := chain["incidents"].([]any)
	steps := chain["steps"].([]any)
	if len(incs) != 3 || len(steps) != 3 || chain["cross_channel"] != true {
		t.Fatalf("chain = %v", chain)
	}
	var order []string
	for _, s := range steps {
		order = append(order, s.(map[string]any)["channel"].(string))
	}
	if strings.Join(order, ",") != "cloud_sync,usb,print" {
		t.Fatalf("steps in order = %v", order)
	}

	person := decode(t, f.do(t, http.MethodGet, "/api/v1/timeline/person?incident="+usbID, "token-a").Body)
	if n := len(person["entries"].([]any)); n != 6 { // three events and three incidents
		t.Fatalf("person timeline has %d entries: %v", n, person)
	}
	file := decode(t, f.do(t, http.MethodGet, "/api/v1/timeline/file?incident="+usbID, "token-a").Body)
	if file["sha256"] != sha || len(file["entries"].([]any)) != 3 || file["channels"].(float64) != 3 {
		t.Fatalf("file timeline = %v", file)
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/timeline/file?sha256=nothex", "token-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad hash = %d", rec.Code)
	}
	// Tenant B cannot reach tenant A's incident chain.
	if rec := f.do(t, http.MethodGet, "/api/v1/incidents/"+usbID+"/chain", "token-b"); rec.Code != http.StatusNotFound {
		t.Fatalf("tenant B chain = %d", rec.Code)
	}
}

func TestAnomalyDetectorsQueueIndicatorsForReview(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	for i := 0; i < 25; i++ {
		f.insiderEvent(t, "priya@alpha.example", "print", "print_job", "", now, false)
	}
	// A quiet person is not flagged.
	f.insiderEvent(t, "ravi@alpha.example", "print", "print_job", "", now, false)

	if rec := f.send(t, http.MethodPost, "/api/v1/insider-risk/anomalies/detect", "token-a-analyst", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst detect = %d", rec.Code)
	}
	res := decode(t, f.send(t, http.MethodPost, "/api/v1/insider-risk/anomalies/detect", "token-a", nil).Body)
	if res["new"].(float64) < 1 {
		t.Fatalf("detect = %v", res)
	}
	// Running again does not duplicate.
	if again := decode(t, f.send(t, http.MethodPost, "/api/v1/insider-risk/anomalies/detect", "token-a", nil).Body); again["new"].(float64) != 0 {
		t.Fatalf("rerun = %v", again)
	}
	list := decode(t, f.do(t, http.MethodGet, "/api/v1/insider-risk/anomalies?status=open", "token-a-auditor").Body)
	var printing map[string]any
	for _, raw := range list["anomalies"].([]any) {
		a := raw.(map[string]any)
		if a["detector"] == "printing" {
			printing = a
		}
		if a["user_ref"] == "ravi@alpha.example" {
			t.Fatalf("a quiet person was flagged: %v", a)
		}
	}
	if printing == nil || printing["observed"].(float64) != 25 || printing["user_ref"] != "priya@alpha.example" {
		t.Fatalf("anomalies = %v", list)
	}
	id := printing["id"].(string)
	if rec := f.send(t, http.MethodPost, "/api/v1/insider-risk/anomalies/"+id+"/review", "token-a-auditor", map[string]any{"status": "dismissed"}); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor review = %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/insider-risk/anomalies/"+id+"/review", "token-a-analyst", map[string]any{"status": "block"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("a review status that acts on the person was accepted: %d", rec.Code)
	}
	if rec := f.send(t, http.MethodPost, "/api/v1/insider-risk/anomalies/"+id+"/review", "token-a-analyst", map[string]any{"status": "dismissed", "note": "quarter-end statements"}); rec.Code != http.StatusOK {
		t.Fatalf("review = %d %s", rec.Code, rec.Body)
	}
	person := decode(t, f.do(t, http.MethodGet, "/api/v1/timeline/person?anomaly="+id, "token-a").Body)
	if !strings.Contains(person["notice"].(string), "administrator wrote") {
		t.Fatalf("timeline notice = %v", person["notice"])
	}
}
