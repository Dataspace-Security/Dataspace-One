package extract

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type stubTierRunner struct {
	calls   []OCRTier
	results map[OCRTier]OCRResult
	errs    map[OCRTier]error
}

func (s *stubTierRunner) Run(_ context.Context, tier OCRTier, _ []byte, _ []string) (OCRResult, error) {
	s.calls = append(s.calls, tier)
	if err := s.errs[tier]; err != nil {
		return s.results[tier], err
	}
	return s.results[tier], nil
}

func TestOCRRouterBoundedEscalation(t *testing.T) {
	runner := &stubTierRunner{
		results: map[OCRTier]OCRResult{
			TierOSNative: {
				Engine:  string(TierOSNative),
				Status:  "success",
				Outcome: InspectionScanned,
				Pages:   []OCRPage{{PageNumber: 1, Text: "ab", Blocks: []OCRBlock{{Text: "ab", Confidence: 0.30}}}},
			},
			TierTesseract: {
				Engine:  string(TierTesseract),
				Status:  "success",
				Outcome: InspectionScanned,
				Pages:   []OCRPage{{PageNumber: 1, Text: "Aadhaar 1234 5678 9012", Blocks: []OCRBlock{{Text: "Aadhaar 1234 5678 9012", Confidence: 0.96}}}},
			},
			TierRapidOCR: {
				Engine:  string(TierRapidOCR),
				Status:  "success",
				Outcome: InspectionScanned,
				Pages:   []OCRPage{{PageNumber: 1, Text: "should not run in realtime cap=1", Blocks: []OCRBlock{{Text: "ok", Confidence: 0.99}}}},
			},
		},
	}

	rt := &OCRRouter{
		Runner: runner,
		Config: OCRRouterConfig{
			Mode:           ModeRealtime,
			MaxEscalations: 1,
		},
	}
	res, err := rt.Route(context.Background(), []byte("img"), []string{"eng"})
	if err != nil {
		t.Fatalf("Route returned error: %v", err)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 tier calls (initial + 1 escalation), got %d (%v)", len(runner.calls), runner.calls)
	}
	if res.Engine != string(TierTesseract) {
		t.Fatalf("expected %s result, got %s", TierTesseract, res.Engine)
	}
}

func TestOCRRouterRealtimeTimeoutFailsClosed(t *testing.T) {
	runner := &stubTierRunner{
		results: map[OCRTier]OCRResult{
			TierOSNative: {Engine: string(TierOSNative), Status: "failed", Outcome: InspectionTimeout},
		},
		errs: map[OCRTier]error{
			TierOSNative: errors.New("deadline exceeded"),
		},
	}
	rt := &OCRRouter{
		Runner: runner,
		Config: OCRRouterConfig{Mode: ModeRealtime},
	}
	res, err := rt.Route(context.Background(), []byte("img"), nil)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if res.Outcome != InspectionTimeout {
		t.Fatalf("expected InspectionTimeout, got %s", res.Outcome)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("realtime timeout must not cascade endlessly, got %d calls", len(runner.calls))
	}
}

func TestVerifyModelSHA256(t *testing.T) {
	dir := t.TempDir()
	modelPath := filepath.Join(dir, "rapidocr_det.onnx")
	content := []byte("offline-onnx-model-bytes")
	if err := os.WriteFile(modelPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])

	if err := VerifyModelSHA256(ModelManifest{Engine: TierRapidOCR, Version: "1.0", Path: modelPath, SHA256: digest}); err != nil {
		t.Fatalf("expected valid model manifest to pass, got %v", err)
	}

	if err := os.WriteFile(modelPath, []byte("tampered-model"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyModelSHA256(ModelManifest{Engine: TierRapidOCR, Version: "1.0", Path: modelPath, SHA256: digest}); err == nil {
		t.Fatal("expected tampered model to fail SHA-256 verification")
	}
}

func TestValidateWorkerResponseBoundsAndSchema(t *testing.T) {
	valid, err := json.Marshal(WorkerResponse{
		Result: OCRResult{
			Engine:  string(TierRapidOCR),
			Status:  "success",
			Outcome: InspectionScanned,
			Pages:   []OCRPage{{PageNumber: 1, Text: "ok"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateWorkerResponse(valid); err != nil {
		t.Fatalf("expected valid response, got %v", err)
	}

	if _, err := ValidateWorkerResponse([]byte(strings.Repeat("x", MaxWorkerOutputBytes+1))); err == nil {
		t.Fatal("expected oversized response to be rejected")
	}

	badStatus, _ := json.Marshal(WorkerResponse{
		Result: OCRResult{Engine: string(TierRapidOCR), Status: "bogus"},
	})
	if _, err := ValidateWorkerResponse(badStatus); err == nil {
		t.Fatal("expected invalid status to be rejected")
	}
}
