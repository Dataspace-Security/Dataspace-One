package extract

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
	"strconv"
)

// The images in a PDF, for OCR when the PDF has no text of its own -- a
// scanned statement, a photographed ID card saved as PDF.
//
// Only the encodings a scanner writes are handled, each handed to tesseract
// in a form it reads without a renderer:
//
//   - DCTDecode: the stream is a JPEG file already.
//   - JPXDecode: the stream is a JPEG 2000 file already.
//   - CCITTFaxDecode: wrapped in a minimal one-strip TIFF (Group 3 or 4).
//   - FlateDecode, 8-bit grey or RGB: inflated and wrapped in a PGM or PPM.
//
// Anything else (indexed colour, 16-bit, a predictor, masks, inline images)
// is skipped: the page is then not read, which is where it stood before OCR.

// pdfImage is one image, ready for tesseract, with the file extension that
// tells it the format.
type pdfImage struct {
	data []byte
	ext  string
}

// pdfImages returns up to max images from a PDF, largest first (a page scan
// before a logo), none bigger than maxBytes.
func pdfImages(data []byte, max, maxBytes int) []pdfImage {
	imgs, _ := pdfImagesWithTotal(data, max, maxBytes)
	return imgs
}

// pdfImagesWithTotal returns up to max decodable images from a PDF (largest
// first) along with the total number of decodable image objects found so the
// caller can report PartiallyScanned when the cap is hit.
func pdfImagesWithTotal(data []byte, max, maxBytes int) ([]pdfImage, int) {
	if !bytes.HasPrefix(data, pdfMagic) || bytes.Contains(data, []byte("/Encrypt")) {
		return nil, 0
	}
	d := &pdfDoc{objs: map[int]pdfObject{}, budget: maxBytes, cmaps: map[int]*cmap{}, w: &writer{limit: maxBytes}}
	d.index(data)

	nums := make([]int, 0)
	for n, obj := range d.objs {
		if obj.stream != nil && nameIs(obj.dict, "/Subtype", "/Image") {
			nums = append(nums, n)
		}
	}
	sort.Slice(nums, func(i, j int) bool {
		a, b := len(d.objs[nums[i]].stream), len(d.objs[nums[j]].stream)
		if a != b {
			return a > b
		}
		return nums[i] < nums[j]
	})

	var out []pdfImage
	total := 0
	for _, n := range nums {
		if img, ok := imageOf(d.objs[n], maxBytes); ok {
			total++
			if len(out) < max {
				out = append(out, img)
			}
		}
	}
	return out, total
}

// maxImageSide is the largest width or height read from a PDF image: past
// any scanner's page at 1200 dpi, and small enough that width*height*3 fits.
const maxImageSide = 1 << 16

func imageOf(obj pdfObject, maxBytes int) (pdfImage, bool) {
	if len(obj.stream) > maxBytes {
		return pdfImage{}, false
	}
	filter := string(bytes.TrimSpace(dictValue(obj.dict, "/Filter")))
	width := dictInt(obj.dict, "/Width")
	height := dictInt(obj.dict, "/Height")
	// Width and height come from the file. Bounded before anything multiplies
	// or narrows them: an unbounded product can wrap to a small number that
	// passes the size check while the image is built at the huge size.
	if width > maxImageSide || height > maxImageSide {
		return pdfImage{}, false
	}
	switch filter {
	case "/DCTDecode", "[/DCTDecode]":
		return pdfImage{data: obj.stream, ext: ".jpg"}, true
	case "/JPXDecode", "[/JPXDecode]":
		return pdfImage{data: obj.stream, ext: ".jp2"}, true
	case "/CCITTFaxDecode", "[/CCITTFaxDecode]":
		if width <= 0 || height <= 0 {
			return pdfImage{}, false
		}
		parms := dictValue(obj.dict, "/DecodeParms")
		k := dictInt(parms, "/K")
		blackIs1 := string(bytes.TrimSpace(dictValue(parms, "/BlackIs1"))) == "true"
		return pdfImage{data: faxTIFF(obj.stream, width, height, k, blackIs1), ext: ".tif"}, true
	case "/FlateDecode", "[/FlateDecode]":
		if dictValue(obj.dict, "/DecodeParms") != nil || dictInt(obj.dict, "/BitsPerComponent") != 8 {
			return pdfImage{}, false
		}
		channels := 0
		switch string(bytes.TrimSpace(dictValue(obj.dict, "/ColorSpace"))) {
		case "/DeviceGray":
			channels = 1
		case "/DeviceRGB":
			channels = 3
		default:
			return pdfImage{}, false
		}
		want := width * height * channels
		if width <= 0 || height <= 0 || want > maxBytes*8 {
			return pdfImage{}, false
		}
		r, err := zlib.NewReader(bytes.NewReader(obj.stream))
		if err != nil {
			return pdfImage{}, false
		}
		pixels, _ := io.ReadAll(io.LimitReader(r, int64(want)))
		if len(pixels) != want {
			return pdfImage{}, false
		}
		magic, ext := "P5", ".pgm"
		if channels == 3 {
			magic, ext = "P6", ".ppm"
		}
		header := fmt.Sprintf("%s\n%d %d\n255\n", magic, width, height)
		return pdfImage{data: append([]byte(header), pixels...), ext: ext}, true
	}
	return pdfImage{}, false
}

func dictInt(dict []byte, key string) int {
	if dict == nil {
		return 0
	}
	n, err := strconv.Atoi(string(bytes.TrimSpace(dictValue(dict, key))))
	if err != nil {
		return 0
	}
	return n
}

// faxTIFF wraps CCITT fax data in the smallest TIFF leptonica reads: one
// strip, little-endian. K < 0 is Group 4, K = 0 one-dimensional Group 3, K >
// 0 two-dimensional Group 3 -- PDF's own convention.
func faxTIFF(fax []byte, width, height, k int, blackIs1 bool) []byte {
	compression, t4 := uint32(4), uint32(0)
	if k >= 0 {
		compression = 3
		if k > 0 {
			t4 = 1
		}
	}
	photometric := uint32(0) // WhiteIsZero, the fax convention
	if blackIs1 {
		photometric = 1
	}
	type entry struct {
		tag, typ uint16
		value    uint32
	}
	const short, long = 3, 4
	entries := []entry{
		{256, long, uint32(width)},
		{257, long, uint32(height)},
		{258, short, 1},
		{259, short, compression},
		{262, short, photometric},
		{273, long, 0}, // strip offset, filled below
		{277, short, 1},
		{278, long, uint32(height)},
		{279, long, uint32(len(fax))},
	}
	if compression == 3 {
		entries = append(entries, entry{292, long, t4})
	}
	ifdSize := 2 + len(entries)*12 + 4
	dataOffset := uint32(8 + ifdSize)

	var b bytes.Buffer
	b.WriteString("II")
	_ = binary.Write(&b, binary.LittleEndian, uint16(42))
	_ = binary.Write(&b, binary.LittleEndian, uint32(8))
	_ = binary.Write(&b, binary.LittleEndian, uint16(len(entries)))
	for _, e := range entries {
		v := e.value
		if e.tag == 273 {
			v = dataOffset
		}
		_ = binary.Write(&b, binary.LittleEndian, e.tag)
		_ = binary.Write(&b, binary.LittleEndian, e.typ)
		_ = binary.Write(&b, binary.LittleEndian, uint32(1))
		if e.typ == short {
			_ = binary.Write(&b, binary.LittleEndian, uint16(v))
			_ = binary.Write(&b, binary.LittleEndian, uint16(0))
		} else {
			_ = binary.Write(&b, binary.LittleEndian, v)
		}
	}
	_ = binary.Write(&b, binary.LittleEndian, uint32(0)) // no next IFD
	b.Write(fax)
	return b.Bytes()
}
