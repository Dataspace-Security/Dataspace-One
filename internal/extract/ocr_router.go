package extract

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// OCRTier identifies an offline OCR execution tier in priority order.
type OCRTier string

const (
	TierOSNative  OCRTier = "os-native"
	TierTesseract OCRTier = "tesseract"
	TierRapidOCR  OCRTier = "rapidocr"
	TierPaddleOCR OCRTier = "paddleocr"
)

// OCRExecutionMode distinguishes real-time inline/DIU paths from async DAR paths
// so escalation counts stay bounded per latency budget.
type OCRExecutionMode string

const (
	ModeRealtime OCRExecutionMode = "realtime"
	ModeAsyncDAR OCRExecutionMode = "async-dar"
)

const (
	// MaxWorkerOutputBytes bounds IPC output from out-of-process OCR workers.
	MaxWorkerOutputBytes = 4 << 20 // 4 MiB
	// MaxWorkerInputBytes bounds image payload passed to out-of-process OCR workers.
	MaxWorkerInputBytes = 16 << 20 // 16 MiB
)

// ModelManifest describes an offline OCR model artifact pinned by SHA-256.
type ModelManifest struct {
	Engine  OCRTier `json:"engine"`
	Version string  `json:"version"`
	Path    string  `json:"path"`
	SHA256  string  `json:"sha256"`
}

// VerifyModelSHA256 verifies a local model file against its pinned SHA-256 hex digest.
func VerifyModelSHA256(m ModelManifest) error {
	if strings.TrimSpace(m.Path) == "" {
		return errors.New("model path is empty")
	}
	expected := strings.ToLower(strings.TrimSpace(m.SHA256))
	if len(expected) != 64 {
		return fmt.Errorf("invalid sha256 digest length for %s", m.Path)
	}
	f, err := os.Open(m.Path)
	if err != nil {
		return fmt.Errorf("open model %s: %w", m.Path, err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash model %s: %w", m.Path, err)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if actual != expected {
		return fmt.Errorf("model %s sha256 mismatch: got %s want %s", filepath.Base(m.Path), actual, expected)
	}
	return nil
}

// WorkerRequest is the schema-validated stdin payload sent to dssone-ocr-worker.
type WorkerRequest struct {
	Engine    OCRTier  `json:"engine"`
	Languages []string `json:"languages,omitempty"`
	ImageData []byte   `json:"image_data"`
	MaxBytes  int      `json:"max_bytes"`
}

// WorkerResponse is the schema-validated stdout payload returned by dssone-ocr-worker.
type WorkerResponse struct {
	Result OCRResult `json:"result"`
	Error  string    `json:"error,omitempty"`
}

// ValidateWorkerResponse enforces strict schema and size bounds on worker IPC output.
func ValidateWorkerResponse(raw []byte) (WorkerResponse, error) {
	if len(raw) == 0 {
		return WorkerResponse{}, errors.New("empty worker response")
	}
	if len(raw) > MaxWorkerOutputBytes {
		return WorkerResponse{}, fmt.Errorf("worker response exceeds %d bytes", MaxWorkerOutputBytes)
	}
	var resp WorkerResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return WorkerResponse{}, fmt.Errorf("invalid worker json: %w", err)
	}
	if resp.Error != "" {
		return resp, errors.New(resp.Error)
	}
	if resp.Result.Engine == "" {
		return WorkerResponse{}, errors.New("worker response missing engine")
	}
	switch resp.Result.Status {
	case "success", "partial", "failed":
	default:
		return WorkerResponse{}, fmt.Errorf("worker response invalid status %q", resp.Result.Status)
	}
	return resp, nil
}

// TierRunner executes OCR for a single tier on preprocessed image bytes.
type TierRunner interface {
	Run(ctx context.Context, tier OCRTier, data []byte, langs []string) (OCRResult, error)
}

// SubprocessWorkerRunner invokes the sandboxed dssone-ocr-worker binary over stdin/stdout.
type SubprocessWorkerRunner struct {
	WorkerBinary  string
	Manifests     map[OCRTier]ModelManifest
	Timeout       time.Duration
	MaxConcurrent int

	semOnce sync.Once
	sem     chan struct{}
}

func (r *SubprocessWorkerRunner) acquire(ctx context.Context) (func(), error) {
	r.semOnce.Do(func() {
		n := r.MaxConcurrent
		if n <= 0 {
			n = 2
		}
		r.sem = make(chan struct{}, n)
	})
	select {
	case r.sem <- struct{}{}:
		return func() { <-r.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Run executes RapidOCR or PaddleOCR inside an isolated subprocess with verified offline models.
func (r *SubprocessWorkerRunner) Run(ctx context.Context, tier OCRTier, data []byte, langs []string) (OCRResult, error) {
	if len(data) == 0 {
		return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionUninspected}, errors.New("empty image payload")
	}
	if len(data) > MaxWorkerInputBytes {
		return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionOversized}, fmt.Errorf("image exceeds %d bytes", MaxWorkerInputBytes)
	}
	if r.WorkerBinary == "" {
		return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionUninspected}, errors.New("ocr worker binary not configured")
	}
	if m, ok := r.Manifests[tier]; ok {
		if err := VerifyModelSHA256(m); err != nil {
			return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionUninspected, Warnings: []string{err.Error()}}, err
		}
	}

	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	release, err := r.acquire(cctx)
	if err != nil {
		return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionTimeout, Warnings: []string{"worker-concurrency-timeout"}}, err
	}
	defer release()

	reqBytes, err := json.Marshal(WorkerRequest{
		Engine:    tier,
		Languages: langs,
		ImageData: data,
		MaxBytes:  MaxWorkerOutputBytes,
	})
	if err != nil {
		return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionUninspected}, err
	}

	cmd := exec.CommandContext(cctx, r.WorkerBinary, "--offline", "--engine", string(tier))
	cmd.Stdin = bytes.NewReader(reqBytes)
	// Strip environment to avoid leaking host tokens/proxies; workers are strictly offline.
	cmd.Env = []string{"DSS_OCR_OFFLINE=1", "NO_PROXY=*"}
	cmd.WaitDelay = 500 * time.Millisecond

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, limit: MaxWorkerOutputBytes + 1}
	cmd.Stderr = &limitedWriter{w: &stderr, limit: 64 << 10}

	if err := cmd.Run(); err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionTimeout, Warnings: []string{"worker-timeout"}}, cctx.Err()
		}
		return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionUninspected, Warnings: []string{strings.TrimSpace(stderr.String())}}, err
	}

	resp, err := ValidateWorkerResponse(stdout.Bytes())
	if err != nil {
		return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionUninspected, Warnings: []string{err.Error()}}, err
	}
	return resp.Result, nil
}

type limitedWriter struct {
	w     *bytes.Buffer
	limit int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.w.Len()+len(p) > l.limit {
		return 0, errors.New("output limit exceeded")
	}
	return l.w.Write(p)
}

// MultiTierRunner routes TierTesseract to local Tesseract and worker tiers
// (TierRapidOCR, TierPaddleOCR) to the sandboxed SubprocessWorkerRunner.
type MultiTierRunner struct {
	TesseractPath string
	Worker        *SubprocessWorkerRunner
}

// Run executes the requested tier.
func (m *MultiTierRunner) Run(ctx context.Context, tier OCRTier, data []byte, langs []string) (OCRResult, error) {
	switch tier {
	case TierTesseract:
		if m.TesseractPath == "" {
			return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionUninspected}, errors.New("tesseract not configured")
		}
		o := NewOCR(m.TesseractPath)
		txt, err := o.runTesseract(ctx, data, ".png")
		if err != nil {
			outcome := InspectionUninspected
			if errors.Is(err, ErrOCRTimeout) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				outcome = InspectionTimeout
			}
			return OCRResult{Engine: string(tier), Status: "failed", Outcome: outcome}, err
		}
		return OCRResult{
			Engine:   string(TierTesseract),
			Status:   "success",
			Outcome:  InspectionScanned,
			Language: langs,
			Pages:    []OCRPage{{PageNumber: 1, Text: txt, Status: "success"}},
		}, nil
	case TierRapidOCR, TierPaddleOCR:
		if m.Worker == nil || m.Worker.WorkerBinary == "" {
			return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionUninspected}, errors.New("ocr worker not configured")
		}
		return m.Worker.Run(ctx, tier, data, langs)
	default:
		return OCRResult{Engine: string(tier), Status: "failed", Outcome: InspectionUninspected}, fmt.Errorf("unsupported tier %q", tier)
	}
}

// OCRRouterConfig configures bounded 4-tier offline OCR routing.
type OCRRouterConfig struct {
	Mode              OCRExecutionMode
	EnablePaddleOCR   bool
	MaxEscalations    int
	PreferredOrder    []OCRTier
	Capabilities      []OCRCapabilities
	ComplexLayoutHint bool
}

// OCRRouter orchestrates bounded escalation across OS-Native -> Tesseract -> RapidOCR -> PaddleOCR.
type OCRRouter struct {
	Runner TierRunner
	Config OCRRouterConfig
}

// Route runs tiered OCR with bounded escalations based on execution mode and OCRQualityAction.
func (rt *OCRRouter) Route(ctx context.Context, data []byte, langs []string) (OCRResult, error) {
	if rt == nil || rt.Runner == nil {
		return OCRResult{Status: "failed", Outcome: InspectionUninspected}, errors.New("ocr router has no runner")
	}
	order := rt.effectiveOrder()
	if len(order) == 0 {
		return OCRResult{Status: "failed", Outcome: InspectionUninspected}, errors.New("no ocr tiers configured")
	}

	maxEsc := rt.Config.MaxEscalations
	if maxEsc <= 0 {
		if rt.Config.Mode == ModeAsyncDAR {
			maxEsc = 2
		} else {
			maxEsc = 1
		}
	}

	var best OCRResult
	var lastErr error
	attempts := 0
	maxAttempts := 1 + maxEsc

	for i := 0; i < len(order) && attempts < maxAttempts; i++ {
		tier := order[i]
		if !rt.tierAvailable(tier) {
			continue
		}
		attempts++
		res, err := rt.Runner.Run(ctx, tier, data, langs)
		if err != nil {
			lastErr = err
			if res.Outcome == InspectionTimeout && rt.Config.Mode == ModeRealtime {
				return res, err
			}
			continue
		}
		if best.Engine == "" || res.TotalChars() > best.TotalChars() {
			best = res
		}
		action := AssessOCRQuality(res)
		switch action {
		case QualityAccept:
			return res, nil
		case QualityPaddleOCR:
			if rt.Config.EnablePaddleOCR && tier != TierPaddleOCR && attempts < maxAttempts {
				// Jump directly to PaddleOCR when layout requires it.
				for j := i + 1; j < len(order); j++ {
					if order[j] == TierPaddleOCR {
						i = j - 1
						break
					}
				}
			}
		case QualityEscalate, QualityReprocess, QualityUncertain, QualityUninspected:
			// Continue to next tier if budget remains.
		}
	}

	if best.Engine != "" {
		if best.Status == "" {
			best.Status = "partial"
		}
		if best.Outcome == "" {
			best.Outcome = InspectionPartiallyScanned
		}
		return best, nil
	}
	if lastErr != nil {
		return OCRResult{Status: "failed", Outcome: InspectionUninspected}, lastErr
	}
	return OCRResult{Status: "failed", Outcome: InspectionUninspected}, errors.New("all ocr tiers unavailable")
}

func (rt *OCRRouter) effectiveOrder() []OCRTier {
	if len(rt.Config.PreferredOrder) > 0 {
		return rt.Config.PreferredOrder
	}
	if rt.Config.ComplexLayoutHint && rt.Config.EnablePaddleOCR {
		return []OCRTier{TierPaddleOCR, TierRapidOCR, TierTesseract}
	}
	order := []OCRTier{TierOSNative, TierTesseract, TierRapidOCR}
	if rt.Config.EnablePaddleOCR {
		order = append(order, TierPaddleOCR)
	}
	return order
}

func (rt *OCRRouter) tierAvailable(tier OCRTier) bool {
	if tier == TierPaddleOCR && !rt.Config.EnablePaddleOCR {
		return false
	}
	if len(rt.Config.Capabilities) == 0 {
		return true
	}
	for _, c := range rt.Config.Capabilities {
		if OCRTier(c.Engine) == tier {
			return c.Available && c.OfflineReady
		}
	}
	// RapidOCR and PaddleOCR worker tiers may not be in OS probe list; allow if configured.
	return tier == TierRapidOCR || (tier == TierPaddleOCR && rt.Config.EnablePaddleOCR)
}

// TotalChars returns the sum of extracted text lengths across pages.
func (r OCRResult) TotalChars() int {
	n := 0
	for _, p := range r.Pages {
		n += len(strings.TrimSpace(p.Text))
	}
	return n
}
