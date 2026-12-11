package extract

import "strings"

// OCRQualityAction is the router's decision after evaluating an OCRResult.
type OCRQualityAction string

const (
	QualityAccept      OCRQualityAction = "accept"
	QualityReprocess   OCRQualityAction = "reprocess"
	QualityEscalate    OCRQualityAction = "escalate"
	QualityPaddleOCR   OCRQualityAction = "paddleocr"
	QualityUncertain   OCRQualityAction = "uncertain"
	QualityUninspected OCRQualityAction = "uninspected"
)

// CalibrateConfidence normalizes an engine-specific raw confidence score
// (0..1 or 0..100) onto a calibrated 0.0–1.0 scale so downstream DLP rules
// behave consistently across Windows, macOS, and Linux.
func CalibrateConfidence(engine string, raw float64) float64 {
	if raw > 1.0 {
		raw = raw / 100.0
	}
	if raw < 0 {
		raw = 0
	}
	if raw > 1 {
		raw = 1
	}
	switch strings.ToLower(engine) {
	case "tesseract":
		// Tesseract word confidences tend to read ~5% lower than neural OCR.
		if raw > 0 && raw < 0.95 {
			raw += 0.05
		}
	case "winrt", "vision", "rapidocr", "paddleocr":
		// Already well-calibrated in [0, 1].
	}
	if raw > 1 {
		return 1
	}
	return raw
}

// AssessOCRQuality evaluates an OCRResult beyond raw confidence alone,
// considering inspection status, average calibrated confidence, and text
// coverage.
func AssessOCRQuality(res OCRResult) OCRQualityAction {
	if res.Status == "failed" || res.Outcome == InspectionTimeout || res.Outcome == InspectionEncrypted || res.Outcome == InspectionCorrupt || res.Outcome == InspectionOversized {
		return QualityUninspected
	}
	var totalConf float64
	var blocks int
	var chars int
	for _, p := range res.Pages {
		chars += len(strings.TrimSpace(p.Text))
		for _, b := range p.Blocks {
			totalConf += CalibrateConfidence(res.Engine, b.Confidence)
			blocks++
		}
	}
	if chars == 0 {
		return QualityReprocess
	}
	if blocks == 0 {
		// Text extracted without block confidence (e.g. CLI tesseract stdout).
		if chars >= 16 {
			return QualityAccept
		}
		return QualityReprocess
	}
	avg := totalConf / float64(blocks)
	switch {
	case avg >= 0.80 && chars >= 16:
		return QualityAccept
	case avg >= 0.55:
		return QualityEscalate
	default:
		return QualityReprocess
	}
}

// ProbeOCRCapabilities discovers available offline OCR engines on this host.
func ProbeOCRCapabilities(tesseractPath string) []OCRCapabilities {
	caps := []OCRCapabilities{nativeOCRCapabilities()}
	tessCap := OCRCapabilities{
		Engine:       "tesseract",
		Available:    tesseractPath != "",
		OfflineReady: tesseractPath != "",
	}
	if tessCap.Available {
		tessCap.SupportedLanguages = []string{"eng", "hin"}
	}
	caps = append(caps, tessCap)
	return caps
}
