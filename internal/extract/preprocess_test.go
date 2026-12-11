package extract

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestPreprocessImageUpscalesSmallImage(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 100, 60))
	for y := 0; y < 60; y++ {
		for x := 0; x < 100; x++ {
			img.Set(x, y, color.RGBA{R: 120, G: 120, B: 120, A: 255})
		}
	}
	img.Set(10, 10, color.RGBA{R: 40, G: 40, B: 40, A: 255})
	img.Set(20, 20, color.RGBA{R: 200, G: 200, B: 200, A: 255})

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode: %v", err)
	}
	out, ok := PreprocessImage(buf.Bytes())
	if !ok {
		t.Fatal("PreprocessImage returned false on valid PNG")
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if cfg.Width != 200 || cfg.Height != 120 {
		t.Fatalf("got %dx%d, want 200x120", cfg.Width, cfg.Height)
	}
}

func TestPreprocessImageRejectsCorruptBytes(t *testing.T) {
	raw := []byte("not an image")
	out, ok := PreprocessImage(raw)
	if ok {
		t.Fatal("expected false on non-image bytes")
	}
	if !bytes.Equal(out, raw) {
		t.Fatal("expected original bytes returned unchanged")
	}
}
