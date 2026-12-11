package extract

import (
	"archive/zip"
	"bytes"
	"context"
	"testing"
)

func TestSecurityMalformedImageDoesNotPanic(t *testing.T) {
	// Corrupt PNG: correct IHDR magic but the length field is invalid so
	// image.DecodeConfig returns an error. PreprocessImage must return the
	// original bytes and false without panicking.
	corrupt := []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0xFF, 0xFF, 0xFF, 0xFF}
	out, ok := PreprocessImage(corrupt)
	if ok || !bytes.Equal(out, corrupt) {
		t.Fatalf("expected corrupt PNG to return original bytes with ok=false, got ok=%v len=%d", ok, len(out))
	}
}

func TestSecurityOfficeArchiveMediaBounds(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i < 20; i++ {
		w, err := zw.Create("word/media/image" + string(rune('a'+i)) + ".png")
		if err != nil {
			t.Fatal(err)
		}
		// PNG magic header + padding
		_, _ = w.Write([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4})
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	imgs, total := officeImages(buf.Bytes(), 5, 1<<20)
	if total != 20 {
		t.Fatalf("expected 20 total embedded images, got %d", total)
	}
	if len(imgs) != 5 {
		t.Fatalf("expected officeImages to cap at 5, got %d", len(imgs))
	}
}

func TestSecurityWorkerRejectsOversizedPayloadOffline(t *testing.T) {
	runner := &SubprocessWorkerRunner{WorkerBinary: "/nonexistent/dssone-ocr-worker"}
	oversized := make([]byte, MaxWorkerInputBytes+1)
	res, err := runner.Run(context.Background(), TierRapidOCR, oversized, []string{"eng"})
	if err == nil {
		t.Fatal("expected oversized worker payload to fail")
	}
	if res.Outcome != InspectionOversized {
		t.Fatalf("expected InspectionOversized, got %s", res.Outcome)
	}
}
