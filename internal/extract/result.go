package extract

// OCRResult is the structured output of any OCR engine, page-aware and
// confidence-calibrated. All four tiers (OS-Native, Tesseract, RapidOCR,
// PaddleOCR) produce this shape so upstream code never branches on engine.
type OCRResult struct {
	// DocumentID is the content hash or other stable identifier for the
	// document that was processed.
	DocumentID string
	// Engine names the OCR engine that produced this result
	// (e.g. "winrt", "vision", "tesseract", "rapidocr", "paddleocr").
	Engine string
	// EngineVersion is the engine's own version string.
	EngineVersion string
	// Status is one of "success", "partial", or "failed".
	Status string `json:"status"`
	// Outcome is the first-class InspectionOutcome for policy evaluation.
	Outcome InspectionOutcome `json:"outcome,omitempty"`
	// Pages holds the per-page results, ordered by page number.
	Pages []OCRPage
	// Language are the BCP-47 codes the engine was asked to recognise.
	Language []string
	// ProcessingTimeMs is how long the OCR run took end to end.
	ProcessingTimeMs int64
	// Warnings are non-fatal issues the engine or wrapper observed
	// (timeout on a page, low coverage, fallback used, etc.).
	Warnings []string
}

// OCRPage is the result of one page or one image within a document.
type OCRPage struct {
	// PageNumber is 1-based within the document.
	PageNumber int
	// Text is the recognised text for this page.
	Text string
	// Blocks are the recognised text regions, each with calibrated
	// confidence and bounding box where the engine supplied them.
	Blocks []OCRBlock
	// Confidence is the page-level calibrated confidence 0.0-1.0,
	// synthesised from block coverage and engine-reported scores.
	Confidence float64
	// Status is "success", "partial", or "failed" for this page.
	Status string
}

// OCRBlock is a single recognised text region on a page.
type OCRBlock struct {
	// Text is the recognised text in this block.
	Text string
	// Confidence is the engine-reported confidence for this block,
	// calibrated onto 0.0-1.0.
	Confidence float64
	// BoundingBox is the block's location on the page, if the engine
	// supplied geometry, in pixel coordinates from the top-left corner.
	BoundingBox BoundingBox
}

// BoundingBox is a rectangle on a page in pixel coordinates.
type BoundingBox struct {
	X0 float64
	Y0 float64
	X1 float64
	Y1 float64
}

// OCRCapabilities describes what one OCR engine can do on this machine,
// probed at runtime. Never assume OS-native engines have Hindi or regional
// packs installed: probe every language.
type OCRCapabilities struct {
	// Engine is the engine name (same as OCRResult.Engine).
	Engine string
	// Available reports whether the engine binary or API is reachable.
	Available bool
	// SupportedLanguages are the BCP-47 codes this installation can process.
	SupportedLanguages []string
	// OfflineReady is true when the engine needs no network to run.
	OfflineReady bool
	// ModelVersion is the engine or model version string, "" when unknown.
	ModelVersion string
}

// InspectionOutcome is the inspection status for one file or page. It is the
// authoritative vocabulary: no ad-hoc string constants for inspection status
// elsewhere in the codebase.
type InspectionOutcome string

const (
	// InspectionScanned means the file was fully inspected (extracted text,
	// OCR'd where needed, and sent through detection).
	InspectionScanned InspectionOutcome = "Scanned"
	// InspectionPartiallyScanned means some content was inspected but a budget,
	// page cap, or timeout stopped before the end. Uninspected pages or images
	// are tracked separately.
	InspectionPartiallyScanned InspectionOutcome = "Partially scanned"
	// InspectionSkipped means the content type is not supported for inspection
	// (e.g. an .exe or .mp3).
	InspectionSkipped InspectionOutcome = "Skipped"
	// InspectionUnsupported means the file format is recognised but extraction
	// or OCR for it is not yet implemented.
	InspectionUnsupported InspectionOutcome = "Unsupported"
	// InspectionEncrypted means the file or archive member is encrypted and
	// cannot be read without a key.
	InspectionEncrypted InspectionOutcome = "Encrypted"
	// InspectionCorrupt means the file is malformed and could not be parsed.
	InspectionCorrupt InspectionOutcome = "Corrupt"
	// InspectionOversized means the file exceeds the size or page budget.
	InspectionOversized InspectionOutcome = "Oversized"
	// InspectionTimeout means the inspection ran past its budget without
	// finishing.
	InspectionTimeout InspectionOutcome = "Timeout"
	// InspectionUninspected is the first-class state for files that could not
	// be inspected for reasons outside the agent's control (locked, vanished
	// mid-read, OS error). These are held and evaluated against Uninspected
	// policy rules rather than silently treated as clean.
	InspectionUninspected InspectionOutcome = "Uninspected"
	// InspectionPendingHold is the timeout state: the inline budget expired
	// before a verdict could be produced, so the operation is held pending a
	// decision from the real-time policy.
	InspectionPendingHold InspectionOutcome = "Pending (Hold)"
)

// String returns the outcome as a human-readable label.
func (o InspectionOutcome) String() string { return string(o) }

// IsTerminal reports whether this outcome is final (no further inspection
// will change it). Pending (Hold) is the only non-terminal outcome.
func (o InspectionOutcome) IsTerminal() bool {
	return o != InspectionPendingHold
}

// IsFailure reports whether the outcome is a genuine inspection failure
// rather than a deliberate skip or a successful scan.
func (o InspectionOutcome) IsFailure() bool {
	switch o {
	case InspectionScanned, InspectionSkipped:
		return false
	}
	return true
}

// RequiresUninspectedPolicy reports whether an observation with this outcome
// should be evaluated against Uninspected policy rules rather than the normal
// content-based rules.
func (o InspectionOutcome) RequiresUninspectedPolicy() bool {
	return o == InspectionUninspected ||
		o == InspectionEncrypted ||
		o == InspectionCorrupt ||
		o == InspectionOversized ||
		o == InspectionTimeout
}
