// Package accuracy publishes detection-accuracy metrics to a Prometheus registry.
//
// It is called from cmd/dssone-server's loadContent path so that a precision
// or recall regression ships with a visible signal — not a customer report.
package accuracy

import (
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/corpus"
	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// ReportTo publishes the accuracy report as gauges on the given registry.
// It is safe to call with a nil registry (no-ops).
//
// Gauges written:
//
//	dssone_detection_precision   — overall match-level precision (0..1)
//	dssone_detection_recall      — overall match-level recall (0..1)
//	dssone_detection_f1          — F1 score (0..1)
//	dssone_corpus_documents      — total documents in the corpus
//	dssone_corpus_positives      — positive documents
//	dssone_corpus_negatives      — negative documents
func ReportTo(reg *metrics.Registry, report *corpus.Report) {
	if reg == nil || report == nil {
		return
	}
	overall := report.Overall()
	reg.Gauge(metrics.DetectionPrecision, "Detection precision against the labelled corpus.", nil, overall.Precision())
	reg.Gauge(metrics.DetectionRecall, "Detection recall against the labelled corpus.", nil, overall.Recall())
	reg.Gauge(metrics.DetectionF1, "Detection F1 against the labelled corpus.", nil, overall.F1())
	reg.Gauge(metrics.CorpusDocuments, "Total documents in the labelled accuracy corpus.", nil, float64(report.Documents))
	reg.Gauge(metrics.CorpusPositives, "Positive documents in the labelled accuracy corpus.", nil, float64(report.PositiveDocs))
	reg.Gauge(metrics.CorpusNegatives, "Negative documents in the labelled accuracy corpus.", nil, float64(report.NegativeDocs))
}

// Measure runs the corpus against the given detector set and publishes the
// results. It returns the report so callers can log or act on it.
func Measure(reg *metrics.Registry, detectors *detection.Registry) *corpus.Report {
	report := corpus.Build().Score(detectors, detection.DefaultOptions())
	ReportTo(reg, report)
	return report
}
