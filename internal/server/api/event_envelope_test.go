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

// The events of one user action are listed together, and the event list
// carries the envelope (PRD 50).
func TestCorrelatedEventsEndpoint(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	devices, err := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v", err)
	}
	const corr = "copy-0190f5a0-aa"
	for i, path := range []string{`E:\a.xlsx`, `E:\b.xlsx`} {
		if _, err := f.env.DB.IngestEvent(ctx, f.tenantA.ID, store.IncomingEvent{
			EventID: uuid.NewString(), DeviceID: devices[0].ID,
			OccurredAt: time.Now().Add(time.Duration(i) * time.Second),
			Channel:    "usb", Operation: "file_copy", ObjectPath: path,
			Verdict: "warn", Severity: "medium", CorrelationID: corr, SourceComponent: "filewatch",
			EnvelopeSchema: 2,
		}, nil); err != nil {
			t.Fatal(err)
		}
	}

	rec := f.do(t, http.MethodGet, "/api/v1/correlations/"+corr+"/events", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("correlated = %d %s", rec.Code, rec.Body)
	}
	var body struct {
		Total  int `json:"total"`
		Events []struct {
			ObjectPath string `json:"object_path"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Total != 2 || len(body.Events) != 2 || body.Events[0].ObjectPath != `E:\a.xlsx` {
		t.Fatalf("correlated events = %+v", body)
	}
	// Another tenant sees none of it.
	rec = f.do(t, http.MethodGet, "/api/v1/correlations/"+corr+"/events", "token-b")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total":0`) {
		t.Fatalf("another tenant's view = %d %s", rec.Code, rec.Body)
	}

	list := f.do(t, http.MethodGet, "/api/v1/events", "token-a")
	for _, want := range []string{`"correlation_id":"` + corr + `"`, `"correlated_count":2`,
		`"source_component":"filewatch"`, `"provenance":"observed"`, `"os":"windows"`} {
		if !strings.Contains(list.Body.String(), want) {
			t.Errorf("event list lacks %s", want)
		}
	}
}
