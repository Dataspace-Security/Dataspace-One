package extract

import (
	"encoding/json"
	"testing"
)

func TestOCRResultJSONContract(t *testing.T) {
	in := OCRResult{
		DocumentID:       "doc-1",
		Engine:           "rapidocr",
		EngineVersion:    "1.4.0",
		Status:           "partial",
		Outcome:          OutcomePartiallyScanned,
		Language:         []string{"eng", "hin"},
		ProcessingTimeMs: 420,
		Warnings:         []string{"page 35 skipped due to budget"},
		Pages: []OCRPage{
			{
				PageNumber: 1,
				Text:       "Aadhaar: XXXX XXXX 1234",
				Blocks: []OCRBlock{
					{
						Text:       "Aadhaar: XXXX XXXX 1234",
						Confidence: 0.94,
						BoundingBox: OCRBoundingBox{
							X: 10, Y: 20, Width: 200, Height: 30,
						},
					},
				},
			},
		},
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out OCRResult
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Outcome != OutcomePartiallyScanned || out.Status != "partial" || len(out.Pages) != 1 {
		t.Fatalf("roundtrip mismatch: %+v", out)
	}
}
