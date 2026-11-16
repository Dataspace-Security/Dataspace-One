package main

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// The accuracy gauges are about the detector set in use, and most deployments run
// the built-in one. They were published only when a content pack was configured,
// which left the default deployment with a dashboard and no series.
func TestTheBuiltInDetectorSetPublishesItsAccuracy(t *testing.T) {
	reg := metrics.New()
	if _, _, err := loadContent(config{}, reg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("loadContent: %v", err)
	}
	out := reg.Render()
	for _, want := range []string{"dssone_detection_precision", "dssone_detection_recall", "dssone_corpus_documents"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %s after starting on the built-in detector set", want)
		}
	}
}
