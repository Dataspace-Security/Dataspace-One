package extract

import (
	"archive/zip"
	"bytes"
	"io"
	"sort"
	"strings"
)

// officeImages extracts up to max embedded images from an OOXML or ODF ZIP
// container (word/media/*, xl/media/*, ppt/media/*, Pictures/*), largest
// first, bounded by maxBytes per image and maxMembers total entries.
// Returns the selected images and total eligible image count.
func officeImages(data []byte, max, maxBytes int) ([]pdfImage, int) {
	if !bytes.HasPrefix(data, zipMagic) || max <= 0 || maxBytes <= 0 {
		return nil, 0
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, 0
	}
	var candidates []*zip.File
	for i, f := range zr.File {
		if i >= maxMembers {
			break
		}
		if f.FileInfo().IsDir() {
			continue
		}
		name := strings.ToLower(f.Name)
		if !isOfficeMediaPath(name) {
			continue
		}
		if f.UncompressedSize64 > uint64(maxBytes) {
			continue
		}
		candidates = append(candidates, f)
	}
	// Deterministic prioritization: largest image first, then path order.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].UncompressedSize64 != candidates[j].UncompressedSize64 {
			return candidates[i].UncompressedSize64 > candidates[j].UncompressedSize64
		}
		return candidates[i].Name < candidates[j].Name
	})

	var out []pdfImage
	total := 0
	for _, f := range candidates {
		rc, err := f.Open()
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, int64(maxBytes)+1))
		_ = rc.Close()
		if err != nil || len(raw) > maxBytes {
			continue
		}
		ext, ok := ImageKind(raw)
		if !ok {
			continue
		}
		total++
		if len(out) < max {
			out = append(out, pdfImage{data: raw, ext: ext})
		}
	}
	return out, total
}

func isOfficeMediaPath(lowerName string) bool {
	return strings.HasPrefix(lowerName, "word/media/") ||
		strings.HasPrefix(lowerName, "xl/media/") ||
		strings.HasPrefix(lowerName, "ppt/media/") ||
		strings.HasPrefix(lowerName, "pictures/")
}

func isOfficeKind(kind string) bool {
	switch kind {
	case "docx", "xlsx", "pptx", "odf":
		return true
	default:
		return false
	}
}
