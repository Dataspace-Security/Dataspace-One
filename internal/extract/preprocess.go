package extract

import (
	"bytes"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
)

const (
	// minPreprocessDim is the minimum width/height below which small crops
	// (such as Aadhaar/PAN screenshots) are upscaled 2x for better OCR recall.
	minPreprocessDim = 800
	// maxPreprocessPixels caps decoded image memory (~16M pixels = ~16 MB gray).
	maxPreprocessPixels = 16 << 20
)

// PreprocessImage normalizes contrast, converts to grayscale, and 2x upscales
// small images (under minPreprocessDim) so OCR engines read low-DPI crops and
// screenshots more reliably. Returns PNG bytes and true when transformed; on
// unsupported formats or oversized images it returns the original bytes and false.
func PreprocessImage(data []byte) ([]byte, bool) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return data, false
	}
	if int64(cfg.Width)*int64(cfg.Height) > maxPreprocessPixels {
		return data, false
	}
	src, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return data, false
	}

	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	scale := 1
	if (w < minPreprocessDim || h < minPreprocessDim) && int64(w*2)*int64(h*2) <= maxPreprocessPixels {
		scale = 2
	}

	// Pass 1: find luminance min/max for contrast stretch.
	minL, maxL := uint8(255), uint8(0)
	gray := image.NewGray(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := color.GrayModel.Convert(src.At(b.Min.X+x, b.Min.Y+y)).(color.Gray)
			gray.SetGray(x, y, c)
			if c.Y < minL {
				minL = c.Y
			}
			if c.Y > maxL {
				maxL = c.Y
			}
		}
	}

	// Stretch contrast when the image has a compressed dynamic range.
	if span := int(maxL) - int(minL); span > 8 && span < 220 {
		for i, v := range gray.Pix {
			scaled := (int(v) - int(minL)) * 255 / span
			if scaled < 0 {
				scaled = 0
			} else if scaled > 255 {
				scaled = 255
			}
			gray.Pix[i] = uint8(scaled)
		}
	}

	outImg := gray
	if scale == 2 {
		up := image.NewGray(image.Rect(0, 0, w*2, h*2))
		for y := 0; y < h*2; y++ {
			sy := y / 2
			for x := 0; x < w*2; x++ {
				up.SetGray(x, y, gray.GrayAt(x/2, sy))
			}
		}
		outImg = up
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, outImg); err != nil {
		return data, false
	}
	return buf.Bytes(), true
}
