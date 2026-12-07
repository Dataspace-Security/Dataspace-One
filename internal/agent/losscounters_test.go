package agent

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// TestEvalErrorsAreCountedAndLoggedSparingly: DLP-5. An observation the loop
// cannot evaluate is counted every time and logged first and then every
// hundredth, so a systematic failure is visible without flooding the log.
func TestEvalErrorsAreCountedAndLoggedSparingly(t *testing.T) {
	var buf bytes.Buffer
	a := &Agent{log: slog.New(slog.NewTextHandler(&buf, nil))}
	obs := collector.Observation{Channel: collector.ChannelFile, Object: collector.Object{Path: "/x/report.xlsx"}}

	for i := 0; i < 150; i++ {
		a.evalFailed(obs, errors.New("boom"))
	}
	if got := a.evalErrors.Load(); got != 150 {
		t.Fatalf("eval errors = %d, want 150", got)
	}
	if lines := strings.Count(buf.String(), "could not evaluate"); lines != 2 {
		t.Fatalf("logged %d lines for 150 errors, want 2 (the first and the hundredth)", lines)
	}
}

// TestHeartbeatReportsTheLossCounters: DLP-5 (and DLP-2, DLP-4). Asserted by
// reading the source, as the discard-count test in agent_test.go is: what can
// regress is a line in heartbeat() going missing, and a counter nobody reads
// is exactly the defect being fixed.
func TestHeartbeatReportsTheLossCounters(t *testing.T) {
	source, err := os.ReadFile("agent.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(source)
	start := strings.Index(body, "func (a *Agent) heartbeat()")
	if start < 0 {
		t.Fatal("Agent.heartbeat has been renamed; this test needs updating")
	}
	beat := body[start:]
	if end := strings.Index(beat, "\nfunc "); end > 0 {
		beat = beat[:end]
	}
	for _, want := range []string{
		"EvalErrors:         a.evalErrors.Load()",
		"SpoolWriteFailures: a.dropped.Load()",
		"WatchOverflows:     collectors.WatchOverflows()",
		"VerdictFailOpen:    shim.FailOpen",
		"BrowserMissed:      web.Missed",
	} {
		if !strings.Contains(beat, want) {
			t.Errorf("the heartbeat no longer reports %q", want)
		}
	}
}
