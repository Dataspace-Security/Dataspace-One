// Command dssone-ocr-worker is a sandboxed out-of-process offline OCR worker.
// It reads a single JSON WorkerRequest from stdin and writes a single JSON
// WorkerResponse to stdout with strict input/output size bounds and zero
// network access.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/extract"
)

func main() {
	offline := flag.Bool("offline", true, "enforce offline-only execution")
	engineFlag := flag.String("engine", string(extract.TierRapidOCR), "ocr engine backend (rapidocr|paddleocr)")
	flag.Parse()

	if !*offline {
		writeErr("networked OCR execution is prohibited")
		os.Exit(2)
	}

	raw, err := io.ReadAll(io.LimitReader(os.Stdin, extract.MaxWorkerInputBytes+64<<10))
	if err != nil {
		writeErr(fmt.Sprintf("read stdin: %v", err))
		os.Exit(1)
	}

	var req extract.WorkerRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(fmt.Sprintf("decode request: %v", err))
		os.Exit(1)
	}
	if len(req.ImageData) == 0 {
		writeErr("empty image_data")
		os.Exit(1)
	}
	if len(req.ImageData) > extract.MaxWorkerInputBytes {
		writeErr("image_data exceeds max limit")
		os.Exit(1)
	}

	engine := req.Engine
	if engine == "" {
		engine = extract.OCRTier(*engineFlag)
	}
	if engine != extract.TierRapidOCR && engine != extract.TierPaddleOCR {
		writeErr(fmt.Sprintf("unsupported worker engine %q", engine))
		os.Exit(2)
	}

	start := time.Now()
	res, err := runOfflineBackend(engine, req.ImageData, req.Languages)
	if err != nil {
		writeErr(err.Error())
		os.Exit(1)
	}
	res.ProcessingTimeMs = time.Since(start).Milliseconds()
	_ = json.NewEncoder(os.Stdout).Encode(extract.WorkerResponse{Result: res})
}

func runOfflineBackend(engine extract.OCRTier, img []byte, langs []string) (extract.OCRResult, error) {
	tmp, err := os.CreateTemp("", "dssone-ocr-*.png")
	if err != nil {
		return extract.OCRResult{}, fmt.Errorf("create temp image: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return extract.OCRResult{}, err
	}
	if _, err := tmp.Write(img); err != nil {
		tmp.Close()
		return extract.OCRResult{}, err
	}
	if err := tmp.Close(); err != nil {
		return extract.OCRResult{}, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Prefer dedicated offline native binary when packaged via env hook.
	envBin := "DSS_RAPIDOCR_BIN"
	if engine == extract.TierPaddleOCR {
		envBin = "DSS_PADDLEOCR_BIN"
	}
	if bin := strings.TrimSpace(os.Getenv(envBin)); bin != "" {
		cmd := exec.CommandContext(ctx, bin, "--offline", tmpPath)
		cmd.Env = offlineEnv()
		var out bytes.Buffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil {
			return extract.OCRResult{}, fmt.Errorf("%s binary failed: %w", engine, err)
		}
		return buildWorkerResult(engine, langs, out.String()), nil
	}

	// 2. Fallback to offline local Python runtime if rapidocr_onnxruntime / paddleocr is installed.
	if py, err := exec.LookPath("python3"); err == nil {
		script := rapidOCRPyScript
		if engine == extract.TierPaddleOCR {
			script = paddleOCRPyScript
		}
		cmd := exec.CommandContext(ctx, py, "-c", script, tmpPath)
		cmd.Env = offlineEnv()
		var out, stderr bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		if err := cmd.Run(); err == nil {
			return buildWorkerResult(engine, langs, out.String()), nil
		}
	}

	return extract.OCRResult{}, fmt.Errorf("%s offline runtime not bundled on host", engine)
}

func offlineEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"DSS_OCR_OFFLINE=1",
		"NO_PROXY=*",
		"HTTP_PROXY=",
		"HTTPS_PROXY=",
		"HF_HUB_OFFLINE=1",
		"PADDLE_PDX_DISABLE_MODEL_SOURCE_CHECK=True",
	}
}

func buildWorkerResult(engine extract.OCRTier, langs []string, stdout string) extract.OCRResult {
	var parsed extract.OCRResult
	if json.Unmarshal([]byte(stdout), &parsed) == nil && parsed.Engine != "" {
		if parsed.Status == "" {
			parsed.Status = "success"
		}
		if parsed.Outcome == "" {
			parsed.Outcome = extract.InspectionScanned
		}
		return parsed
	}
	text := strings.TrimSpace(stdout)
	return extract.OCRResult{
		Engine:   string(engine),
		Status:   "success",
		Outcome:  extract.InspectionScanned,
		Language: langs,
		Pages: []extract.OCRPage{{
			PageNumber: 1,
			Text:       text,
			Status:     "success",
		}},
	}
}

const rapidOCRPyScript = `import sys, json
from rapidocr_onnxruntime import RapidOCR
ocr = RapidOCR()
res, _ = ocr(sys.argv[1])
blocks = []
lines = []
for item in (res or []):
    txt = str(item[1])
    conf = float(item[2])
    lines.append(txt)
    blocks.append({"Text": txt, "Confidence": conf})
print(json.dumps({"Engine": "rapidocr", "Status": "success", "Outcome": "Scanned", "Pages": [{"PageNumber": 1, "Text": "\n".join(lines), "Blocks": blocks, "Status": "success"}]}))`

const paddleOCRPyScript = `import sys, json
from paddleocr import PaddleOCR
ocr = PaddleOCR(use_angle_cls=True, show_log=False)
res = ocr.ocr(sys.argv[1], cls=True)
blocks = []
lines = []
for page in (res or []):
    for item in (page or []):
        txt = str(item[1][0])
        conf = float(item[1][1])
        lines.append(txt)
        blocks.append({"Text": txt, "Confidence": conf})
print(json.dumps({"Engine": "paddleocr", "Status": "success", "Outcome": "Scanned", "Pages": [{"PageNumber": 1, "Text": "\n".join(lines), "Blocks": blocks, "Status": "success"}]}))`

func writeErr(msg string) {
	_ = json.NewEncoder(os.Stdout).Encode(extract.WorkerResponse{
		Result: extract.OCRResult{Status: "failed", Outcome: extract.InspectionUninspected},
		Error:  msg,
	})
}
