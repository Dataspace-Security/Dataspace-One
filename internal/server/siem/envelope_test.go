package siem_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// envelopeEvent is an event carrying every common-envelope field (PRD 50).
func envelopeEvent() store.Event {
	e := event(`E:\backup\payroll.xlsx`)
	e.CorrelationID = "0190f5a0-0000-7000-8000-0000000000aa"
	e.Severity = "high"
	e.SourceComponent = "filewatch"
	e.OS = "windows"
	e.OSVersion = "10.0.22631"
	e.Provenance = "observed"
	e.AgentVersion = "1.4.0"
	e.EnvelopeSchema = 2
	return e
}

// CEF carries the envelope under our own prefixed keys.
func TestCEFCarriesTheEnvelope(t *testing.T) {
	line := siem.FormatCEF("edge-01", envelopeEvent())
	for _, want := range []string{
		"dsCorrelationId=0190f5a0-0000-7000-8000-0000000000aa",
		"dsSeverity=high", "dsSourceComponent=filewatch", "dsOs=windows",
		"dsOsVersion=10.0.22631", "dsProvenance=observed", "dsAgentVersion=1.4.0",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("%s missing from CEF:\n%s", want, line)
		}
	}
	// An event from an old agent has none of them, and none of the keys
	// appear empty.
	old := event(`C:\a.csv`)
	if line := siem.FormatCEF("edge-01", old); strings.Contains(line, "dsCorrelationId") || strings.Contains(line, "dsSourceComponent") {
		t.Errorf("empty envelope keys were written:\n%s", line)
	}
}

// The JSON webhook (and Splunk and LogScale, which marshal the same struct)
// carries the envelope under the wire protocol's names.
func TestTheWebhookCarriesTheEnvelope(t *testing.T) {
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink := webhookTo(t, srv.URL, nil)
	if err := sink.Send(context.Background(), "edge-01", []store.Event{envelopeEvent()}); err != nil {
		t.Fatal(err)
	}
	body := string(<-got)
	for _, want := range []string{
		`"correlation_id":"0190f5a0-0000-7000-8000-0000000000aa"`, `"severity":"high"`,
		`"source_component":"filewatch"`, `"os":"windows"`, `"os_version":"10.0.22631"`,
		`"provenance":"observed"`, `"agent_version":"1.4.0"`, `"schema":2`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("%s missing from the webhook payload:\n%s", want, body)
		}
	}
}
