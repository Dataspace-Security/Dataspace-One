package accuracy_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/corpus"
	"github.com/dataspace-security/dssone/internal/server/accuracy"
	"github.com/dataspace-security/dssone/internal/server/metrics"
)

func TestReportToPublishesGauges(t *testing.T) {
	reg := metrics.New()
	report := corpus.Build().Score(detection.Default(), detection.DefaultOptions())
	accuracy.ReportTo(reg, report)

	out := reg.Render()
	for _, want := range []string{
		"dssone_detection_precision",
		"dssone_detection_recall",
		"dssone_detection_f1",
		"dssone_corpus_documents",
		"dssone_corpus_positives",
		"dssone_corpus_negatives",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing metric %q in:\n%s", want, out)
		}
	}
}

func TestReportToIsNoopOnNilRegistry(t *testing.T) {
	// Must not panic.
	accuracy.ReportTo(nil, &corpus.Report{})
}

func TestReportToIsNoopOnNilReport(t *testing.T) {
	reg := metrics.New()
	accuracy.ReportTo(reg, nil)
	out := reg.Render()
	if strings.Contains(out, "dssone_detection_precision") {
		t.Error("a nil report produced metrics")
	}
}

func TestMeasurePublishesAndReturnsReport(t *testing.T) {
	reg := metrics.New()
	r := accuracy.Measure(reg, detection.Default())
	if r == nil {
		t.Fatal("Measure returned nil")
	}
	if r.Documents == 0 {
		t.Error("Measure returned an empty report")
	}
	out := reg.Render()
	if !strings.Contains(out, "dssone_detection_precision") {
		t.Error("precision metric not published")
	}
}

func TestMeasureValuesAreInRange(t *testing.T) {
	reg := metrics.New()
	r := accuracy.Measure(reg, detection.Default())
	p, rec, f1 := r.Overall().Precision(), r.Overall().Recall(), r.Overall().F1()
	if p < 0 || p > 1 {
		t.Errorf("precision out of range: %f", p)
	}
	if rec < 0 || rec > 1 {
		t.Errorf("recall out of range: %f", rec)
	}
	if f1 < 0 || f1 > 1 {
		t.Errorf("F1 out of range: %f", f1)
	}
}
