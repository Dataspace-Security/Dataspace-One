package extract

// InspectionOutcome is the first-class result of attempting to inspect an
// endpoint object. Uninspected outcomes (encrypted, corrupt, oversized,
// timeout, unsupported) are passed explicitly to policy evaluation rather than
// silently treated as clean.
type InspectionOutcome string

const (
	OutcomeScanned          InspectionOutcome = "scanned"
	OutcomePartiallyScanned InspectionOutcome = "partially_scanned"
	OutcomeSkipped          InspectionOutcome = "skipped"
	OutcomeUnsupported      InspectionOutcome = "unsupported"
	OutcomeEncrypted        InspectionOutcome = "encrypted"
	OutcomeCorrupt          InspectionOutcome = "corrupt"
	OutcomeOversized        InspectionOutcome = "oversized"
	OutcomeTimeout          InspectionOutcome = "timeout"
	OutcomeFailed           InspectionOutcome = "failed"
)

// OCRBoundingBox locates a recognized text block on a page in pixel coordinates.
type OCRBoundingBox struct {
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

// OCRBlock is one recognized text region on a page with calibrated confidence.
type OCRBlock struct {
	Text        string         `json:"text"`
	Confidence  float64        `json:"confidence"`
	BoundingBox OCRBoundingBox `json:"bounding_box"`
}

// OCRPage holds the extracted text and block metadata for one page or image.
type OCRPage struct {
	PageNumber int        `json:"page_number"`
	Text       string     `json:"text"`
	Blocks     []OCRBlock `json:"blocks,omitempty"`
}

// OCRResult is the structured, page-aware output produced by the offline OCR
// router so downstream detection, redaction, and audit have provenance and
// completeness without coupling to any specific OCR engine.
type OCRResult struct {
	DocumentID       string            `json:"document_id"`
	Engine           string            `json:"engine"`
	EngineVersion    string            `json:"engine_version,omitempty"`
	Status           string            `json:"status"` // "success" | "partial" | "failed"
	Outcome          InspectionOutcome `json:"outcome"`
	Pages            []OCRPage         `json:"pages,omitempty"`
	Language         []string          `json:"language,omitempty"`
	ProcessingTimeMs int64             `json:"processing_time_ms"`
	Warnings         []string          `json:"warnings,omitempty"`
}

// OCRCapabilities reports what an OCR engine can run locally at runtime.
type OCRCapabilities struct {
	Engine             string   `json:"engine"`
	Available          bool     `json:"available"`
	SupportedLanguages []string `json:"supported_languages,omitempty"`
	OfflineReady       bool     `json:"offline_ready"`
	ModelVersion       string   `json:"model_version,omitempty"`
}

// EnforcementCapability describes what an endpoint OS adapter actually
// intercepts and enforces, reported to the console without overclaiming.
type EnforcementCapability struct {
	Platform          string   `json:"platform"`
	Operation         string   `json:"operation"`
	Supported         bool     `json:"supported"`
	InterceptionMode  string   `json:"interception_mode"`
	CanBlock          bool     `json:"can_block"`
	RequiresPrivilege bool     `json:"requires_privilege"`
	RequiresExtension bool     `json:"requires_extension"`
	Limitations       []string `json:"limitations,omitempty"`
	TestedVersions    []string `json:"tested_versions,omitempty"`
}
