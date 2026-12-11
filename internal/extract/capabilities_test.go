package extract

import "testing"

func TestCalibrateConfidenceAndQuality(t *testing.T) {
	if got := CalibrateConfidence("tesseract", 80); got < 0.84 || got > 0.86 {
		t.Fatalf("CalibrateConfidence(tesseract, 80) = %v, want ~0.85", got)
	}
	if got := CalibrateConfidence("rapidocr", 0.92); got != 0.92 {
		t.Fatalf("CalibrateConfidence(rapidocr, 0.92) = %v, want 0.92", got)
	}

	good := OCRResult{
		Engine: "rapidocr",
		Status: "success",
		Pages: []OCRPage{{
			PageNumber: 1,
			Text:       "Aadhaar: XXXX XXXX 1234",
			Blocks:     []OCRBlock{{Text: "Aadhaar: XXXX XXXX 1234", Confidence: 0.92}},
		}},
	}
	if got := AssessOCRQuality(good); got != QualityAccept {
		t.Fatalf("AssessOCRQuality(good) = %s, want accept", got)
	}

	timedOut := OCRResult{Status: "failed", Outcome: InspectionTimeout}
	if got := AssessOCRQuality(timedOut); got != QualityUninspected {
		t.Fatalf("AssessOCRQuality(timedOut) = %s, want uninspected", got)
	}
}

func TestProbeOCRCapabilities(t *testing.T) {
	caps := ProbeOCRCapabilities("/usr/bin/tesseract")
	if len(caps) != 2 {
		t.Fatalf("len(caps) = %d, want 2", len(caps))
	}
	if caps[1].Engine != "tesseract" || !caps[1].Available {
		t.Fatalf("unexpected tesseract cap: %+v", caps[1])
	}
}
