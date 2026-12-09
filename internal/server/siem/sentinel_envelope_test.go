package siem

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// The Sentinel row carries the common envelope (PRD 50) in its own columns.
func TestSentinelRowCarriesTheEnvelope(t *testing.T) {
	az := newFakeAzure(t)
	e := sampleEvent("e1", 80)
	e.CorrelationID, e.Severity, e.SourceComponent = "corr-1", "critical", "shim"
	e.OS, e.OSVersion, e.Provenance, e.AgentVersion, e.EnvelopeSchema = "linux", "6.8.0", "observed", "1.4.0", 2
	if err := az.sink(t).Send(context.Background(), "dlp.example", []store.Event{e}); err != nil {
		t.Fatalf("Send: %v", err)
	}
	az.mu.Lock()
	defer az.mu.Unlock()
	row := az.ingests[0].rows[0]
	for k, want := range map[string]any{
		"CorrelationId": "corr-1", "EventSeverity": "critical", "SourceComponent": "shim",
		"Os": "linux", "OsVersion": "6.8.0", "Provenance": "observed", "AgentVersion": "1.4.0",
		"EnvelopeSchema": float64(2),
	} {
		if row[k] != want {
			t.Errorf("%s = %v, want %v", k, row[k], want)
		}
	}
}
