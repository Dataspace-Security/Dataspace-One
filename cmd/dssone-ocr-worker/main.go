// Command dssone-ocr-worker is a sandboxed out-of-process offline OCR worker.
// It reads a single JSON WorkerRequest from stdin and writes a single JSON
// WorkerResponse to stdout with strict input/output size bounds and zero
// network access.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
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

	start := time.Now()
	var res extract.OCRResult
	switch engine {
	case extract.TierRapidOCR, extract.TierPaddleOCR:
		// Runtime backend dispatch hook: bundled ONNX/Paddle runtime binds here when packaged.
		// Fail closed with explicit uninspected status when native runtime libraries are absent.
		writeErr(fmt.Sprintf("%s offline runtime not bundled on host", engine))
		os.Exit(1)
	default:
		writeErr(fmt.Sprintf("unsupported worker engine %q", engine))
		os.Exit(2)
	}
	res.ProcessingTimeMs = time.Since(start).Milliseconds()
	_ = json.NewEncoder(os.Stdout).Encode(extract.WorkerResponse{Result: res})
}

func writeErr(msg string) {
	_ = json.NewEncoder(os.Stdout).Encode(extract.WorkerResponse{
		Result: extract.OCRResult{Status: "failed", Outcome: extract.InspectionUninspected},
		Error:  msg,
	})
}
