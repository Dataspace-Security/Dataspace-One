package compliance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/google/uuid"
)

// stubProbe returns whatever it is told to.
type stubProbe struct {
	id     string
	status Status
	err    error
	runs   int
}

func (p *stubProbe) ID() string       { return p.id }
func (p *stubProbe) Question() string { return "stub" }
func (p *stubProbe) Run(context.Context, uuid.UUID) (Finding, error) {
	p.runs++
	if p.err != nil {
		return Finding{}, p.err
	}
	return finding(p.id, p.status, "stub summary", nil), nil
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// evaluateWith swaps the package catalogue for a fixture, runs, and restores.
func evaluateWith(t *testing.T, fixture []Framework, probes ...Probe) []FrameworkStatus {
	t.Helper()
	original := catalogue
	catalogue = fixture
	t.Cleanup(func() { catalogue = original })

	s := New(NewRegistry(probes...), quiet())
	got, err := s.Evaluate(context.Background(), uuid.New())
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	return got
}

// --- The honesty rule -------------------------------------------------------

// TestAControlNobodyCanCheckIsNeverSatisfied is the property the whole package
// exists for. A framework is mostly things a DLP product cannot see, and a page
// that quietly counted those as passing would be a document an auditor is shown
// that is wrong in the flattering direction.
func TestAControlNobodyCanCheckIsNeverSatisfied(t *testing.T) {
	got := evaluateWith(t, []Framework{{
		ID: "f", Name: "F", Authority: "A",
		Controls: []Control{{
			Ref: "1", Title: "Physical security", Requirement: "Doors lock.",
			Severity: SeverityHigh, Note: "not visible from software",
		}},
	}})

	if got[0].Controls[0].Status != StatusManual {
		t.Fatalf("a control with no probes is %q, want manual", got[0].Controls[0].Status)
	}
	if got[0].Summary.Satisfied != 0 {
		t.Errorf("an unverifiable control counted as satisfied")
	}
	if got[0].Summary.Manual != 1 {
		t.Errorf("summary = %+v, want one manual", got[0].Summary)
	}
}

// A probe that could not run is not a passing control and not a failing one.
// Collapsing "we could not check" into either direction is how an outage
// becomes a compliance breach, or worse, how one hides.
func TestAProbeThatErrorsIsUnknownNotSatisfiedAndNotAGap(t *testing.T) {
	got := evaluateWith(t,
		[]Framework{{ID: "f", Name: "F", Authority: "A", Controls: []Control{
			{Ref: "1", Title: "T", Requirement: "R", Severity: SeverityHigh, Probes: []string{"broken"}},
		}}},
		&stubProbe{id: "broken", err: errors.New("database on fire")})

	c := got[0].Controls[0]
	if c.Status != StatusUnknown {
		t.Fatalf("status = %q, want unknown", c.Status)
	}
	if got[0].Summary.Satisfied != 0 || got[0].Summary.Gaps != 0 {
		t.Errorf("an unrunnable probe was counted as satisfied or as a gap: %+v", got[0].Summary)
	}
	if c.Findings[0].Summary == "" {
		t.Error("the finding does not say why it could not be checked")
	}
}

// A control naming a probe nobody registered must not read as satisfied. The
// catalogue test catches this at build time; this is the runtime backstop.
func TestAMissingProbeIsNotSatisfied(t *testing.T) {
	got := evaluateWith(t,
		[]Framework{{ID: "f", Name: "F", Authority: "A", Controls: []Control{
			{Ref: "1", Title: "T", Requirement: "R", Severity: SeverityHigh,
				Probes: []string{"never_registered"}},
		}}})

	if got[0].Controls[0].Status == StatusSatisfied {
		t.Fatal("a control evidenced by a probe that does not exist rendered as satisfied")
	}
}

// --- Combining probes -------------------------------------------------------

// A control is only as good as its weakest evidence.
func TestOneFailingProbeFailsTheControl(t *testing.T) {
	got := evaluateWith(t,
		[]Framework{{ID: "f", Name: "F", Authority: "A", Controls: []Control{
			{Ref: "1", Title: "T", Requirement: "R", Severity: SeverityHigh,
				Probes: []string{"ok", "bad"}},
		}}},
		&stubProbe{id: "ok", status: StatusSatisfied},
		&stubProbe{id: "bad", status: StatusGap})

	if got[0].Controls[0].Status != StatusGap {
		t.Fatalf("status = %q; one satisfied probe out of two made the control pass",
			got[0].Controls[0].Status)
	}
}

// Half-evidenced is not satisfied. A control where one probe passes and the
// other cannot be checked is partly unverifiable, and a compliance officer
// needs to know which half.
func TestPartialEvidenceIsNotSatisfied(t *testing.T) {
	got := evaluateWith(t,
		[]Framework{{ID: "f", Name: "F", Authority: "A", Controls: []Control{
			{Ref: "1", Title: "T", Requirement: "R", Severity: SeverityHigh,
				Probes: []string{"ok", "cannot"}},
		}}},
		&stubProbe{id: "ok", status: StatusSatisfied},
		&stubProbe{id: "cannot", status: StatusManual})

	if got[0].Controls[0].Status != StatusManual {
		t.Fatalf("status = %q, want manual", got[0].Controls[0].Status)
	}
}

// Evidence is returned for passing controls too. "Why do you believe this" is
// the question the page answers, and answering it only for failures would make
// the green rows the ones nobody could check.
func TestSatisfiedControlsStillCarryTheirEvidence(t *testing.T) {
	got := evaluateWith(t,
		[]Framework{{ID: "f", Name: "F", Authority: "A", Controls: []Control{
			{Ref: "1", Title: "T", Requirement: "R", Severity: SeverityHigh,
				Probes: []string{"ok"}},
		}}},
		&stubProbe{id: "ok", status: StatusSatisfied})

	c := got[0].Controls[0]
	if c.Status != StatusSatisfied {
		t.Fatalf("status = %q", c.Status)
	}
	if len(c.Findings) != 1 || c.Findings[0].Summary == "" {
		t.Fatalf("a satisfied control carries no evidence: %+v", c.Findings)
	}
	if c.Findings[0].MeasuredAt.IsZero() {
		t.Error("the finding has no measurement time, so nobody can tell how stale it is")
	}
}

// A probe cited by several controls runs once. Re-verifying a hash chain per
// citation would turn one page load into a table scan per row.
func TestAProbeCitedTwiceRunsOnce(t *testing.T) {
	shared := &stubProbe{id: "shared", status: StatusSatisfied}
	evaluateWith(t,
		[]Framework{
			{ID: "a", Name: "A", Authority: "X", Controls: []Control{
				{Ref: "1", Title: "T", Requirement: "R", Severity: SeverityHigh, Probes: []string{"shared"}},
				{Ref: "2", Title: "T", Requirement: "R", Severity: SeverityHigh, Probes: []string{"shared"}},
			}},
			{ID: "b", Name: "B", Authority: "Y", Controls: []Control{
				{Ref: "1", Title: "T", Requirement: "R", Severity: SeverityHigh, Probes: []string{"shared"}},
			}},
		},
		shared)

	if shared.runs != 1 {
		t.Fatalf("the probe ran %d times for three citations, want once", shared.runs)
	}
}

// --- The remediation list ---------------------------------------------------

// TestGapsGroupByProbe. One weakness fails controls under several frameworks at
// once. Listing it once per control reads as several problems and hides that
// fixing one thing clears all of them.
func TestGapsGroupByProbe(t *testing.T) {
	original := catalogue
	catalogue = []Framework{
		{ID: "a", Name: "Framework A", Authority: "X", Controls: []Control{
			{Ref: "1", Title: "T1", Requirement: "R", Severity: SeverityMedium, Probes: []string{"bad"}},
		}},
		{ID: "b", Name: "Framework B", Authority: "Y", Controls: []Control{
			{Ref: "2", Title: "T2", Requirement: "R", Severity: SeverityCritical, Probes: []string{"bad"}},
		}},
	}
	t.Cleanup(func() { catalogue = original })

	s := New(NewRegistry(&stubProbe{id: "bad", status: StatusGap}), quiet())
	gaps, err := s.Gaps(context.Background(), uuid.New())
	if err != nil {
		t.Fatal(err)
	}

	if len(gaps) != 1 {
		t.Fatalf("got %d gaps for one failing probe, want 1 grouped entry", len(gaps))
	}
	if len(gaps[0].Controls) != 2 {
		t.Errorf("the gap names %d controls, want both", len(gaps[0].Controls))
	}
	// The worst severity any affected control assigns it: medium under A,
	// critical under B, so critical.
	if gaps[0].Severity != SeverityCritical {
		t.Errorf("severity = %q, want critical — it is critical under Framework B",
			gaps[0].Severity)
	}
}

// Worst first, then by how much fixing it buys.
func TestGapsAreOrderedByWhatTheyCost(t *testing.T) {
	original := catalogue
	catalogue = []Framework{{ID: "a", Name: "A", Authority: "X", Controls: []Control{
		{Ref: "1", Title: "T", Requirement: "R", Severity: SeverityMedium, Probes: []string{"medium"}},
		{Ref: "2", Title: "T", Requirement: "R", Severity: SeverityCritical, Probes: []string{"critical"}},
		{Ref: "3", Title: "T", Requirement: "R", Severity: SeverityHigh, Probes: []string{"high"}},
	}}}
	t.Cleanup(func() { catalogue = original })

	s := New(NewRegistry(
		&stubProbe{id: "medium", status: StatusGap},
		&stubProbe{id: "critical", status: StatusGap},
		&stubProbe{id: "high", status: StatusGap},
	), quiet())

	gaps, err := s.Gaps(context.Background(), uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"critical", "high", "medium"}
	for i, id := range want {
		if gaps[i].ProbeID != id {
			t.Errorf("position %d is %q, want %q", i, gaps[i].ProbeID, id)
		}
	}
}

// A satisfied control contributes nothing to the remediation list.
func TestPassingControlsAreNotGaps(t *testing.T) {
	original := catalogue
	catalogue = []Framework{{ID: "a", Name: "A", Authority: "X", Controls: []Control{
		{Ref: "1", Title: "T", Requirement: "R", Severity: SeverityHigh, Probes: []string{"ok"}},
		{Ref: "2", Title: "T", Requirement: "R", Severity: SeverityHigh, Note: "manual"},
	}}}
	t.Cleanup(func() { catalogue = original })

	s := New(NewRegistry(&stubProbe{id: "ok", status: StatusSatisfied}), quiet())
	gaps, err := s.Gaps(context.Background(), uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps) != 0 {
		t.Fatalf("got %d gaps with nothing failing: %+v", len(gaps), gaps)
	}
}

// A registry with two probes under one id would make a control's status depend
// on registration order.
func TestDuplicateProbeIDsAreRefused(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("two probes registered under one id were accepted")
		}
	}()
	NewRegistry(&stubProbe{id: "same"}, &stubProbe{id: "same"})
}

// TestFindingsIsNeverNull. A nil slice marshals to JSON null, and the one
// control shape guaranteed to have no findings is the manual one -- so the
// field would be null exactly on the rows a consumer is least likely to have
// tested. The console read .length on it and the entire page went blank.
func TestFindingsIsNeverNull(t *testing.T) {
	got := evaluateWith(t, []Framework{{
		ID: "f", Name: "F", Authority: "A",
		Controls: []Control{
			{Ref: "1", Title: "Manual", Requirement: "R", Severity: SeverityHigh,
				Note: "not visible from software"},
			{Ref: "2", Title: "Probed", Requirement: "R", Severity: SeverityHigh,
				Probes: []string{"ok"}},
		},
	}}, &stubProbe{id: "ok", status: StatusSatisfied})

	for _, c := range got[0].Controls {
		if c.Findings == nil {
			t.Errorf("control %s has nil findings, which serialises as null", c.Ref)
		}
	}

	// The serialised form is what actually reaches a consumer, so check that
	// rather than the Go value.
	body, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(`"findings":null`)) {
		t.Fatalf("the response carries a null findings array:\n%s", body)
	}
}
