package extract

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// OCR: text out of scanned images and image-only PDFs, through tesseract
// when the machine has it.
//
// Optional by design. tesseract is not shipped with the agent -- whether to
// package it (and its language data, some tens of megabytes) is a decision
// for later; see docs/features/01-detection-classification.md. Where it is
// installed the agent finds it and uses it; where it is not, images pass as
// they always have and the agent says "OCR unavailable" in its health, which
// the console's coverage view shows.
//
// Bounded and local:
//
//   - one tesseract at a time, each under a deadline the caller sets (a
//     browser upload waits on it; a file on disk can wait longer);
//   - images over MaxOCRImageBytes are not read, nor more than MaxOCRImages
//     out of one PDF;
//   - tesseract reads one temporary file the agent wrote, private to the
//     agent, and writes to standard output, capped; it is given only a
//     minimal environment, is passed nothing it could treat as a URL or a
//     file list, and needs no network for any of this.

const (
	// MaxOCRImageBytes is the largest image read. A larger one is not read,
	// and the event says so; the image bytes are not scanned instead.
	MaxOCRImageBytes = 20 << 20
	// MaxOCRImages is how many images of one PDF are read.
	MaxOCRImages = 10
	// maxOCROutput caps what one image's text may be.
	maxOCROutput = 1 << 20
	// minPDFText is how little text a PDF has before it counts as a scan.
	minPDFText = 32
)

// OCR runs tesseract and/or the tiered offline OCRRouter. The zero value and
// nil both mean "unavailable".
type OCR struct {
	// Path is the tesseract binary.
	Path string
	// Router, when set, orchestrates multi-tier offline OCR (OS-Native ->
	// Tesseract -> RapidOCR -> PaddleOCR).
	Router *OCRRouter
	// slot admits one run at a time.
	slot chan struct{}
}

// NewOCR returns an OCR for the tesseract at path, or nil when path is "".
func NewOCR(path string) *OCR {
	if path == "" {
		return nil
	}
	return &OCR{Path: path, slot: make(chan struct{}, 1)}
}

// FindOCRWorker locates the sandboxed dssone-ocr-worker binary if installed.
func FindOCRWorker() string {
	if p := strings.TrimSpace(os.Getenv("DSS_OCR_WORKER_BIN")); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), "dssone-ocr-worker")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if p, err := exec.LookPath("dssone-ocr-worker"); err == nil {
		return p
	}
	return ""
}

// NewEnterpriseOCR constructs an OCR instance combining Tesseract and the
// sandboxed out-of-process OCRRouter when dssone-ocr-worker is present.
func NewEnterpriseOCR(tesseractPath, workerPath string) *OCR {
	if tesseractPath == "" && workerPath == "" {
		return nil
	}
	o := &OCR{Path: tesseractPath, slot: make(chan struct{}, 1)}
	if workerPath != "" {
		var order []OCRTier
		if tesseractPath != "" {
			order = append(order, TierTesseract)
		}
		order = append(order, TierRapidOCR)
		o.Router = &OCRRouter{
			Runner: &MultiTierRunner{
				TesseractPath: tesseractPath,
				Worker:        &SubprocessWorkerRunner{WorkerBinary: workerPath, MaxConcurrent: 2},
			},
			Config: OCRRouterConfig{
				Mode:           ModeRealtime,
				MaxEscalations: 1,
				PreferredOrder: order,
				Capabilities:   ProbeOCRCapabilities(tesseractPath),
			},
		}
	}
	return o
}

// Available reports whether OCR can run.
func (o *OCR) Available() bool { return o != nil && (o.Path != "" || o.Router != nil) }

// FindTesseract locates tesseract: on PATH, or where its installers put it,
// which a service account's PATH often does not include. A found binary is
// used only where it is trusted (TrustedTesseract): the agent execs it as
// root, so one a local user could have replaced in a user-writable prefix
// would be code execution for that user. An untrusted binary is as good as
// absent -- OCR is "unavailable" rather than a hand-off to untrusted code.
func FindTesseract() string {
	if p, err := exec.LookPath("tesseract"); err == nil {
		if ok, _ := TrustedTesseract(p); ok {
			return p
		}
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), `C:\Program Files`} {
			if base != "" {
				candidates = append(candidates, filepath.Join(base, "Tesseract-OCR", "tesseract.exe"))
			}
		}
	case "darwin":
		candidates = []string{"/opt/homebrew/bin/tesseract", "/usr/local/bin/tesseract", "/opt/local/bin/tesseract"}
	default:
		candidates = []string{"/usr/bin/tesseract", "/usr/local/bin/tesseract"}
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() { // #nosec G703 -- probing fixed OCR tool locations
			if ok, _ := TrustedTesseract(c); ok {
				return c
			}
		}
	}
	return ""
}

// ImageKind returns the file extension tesseract needs for an image, and
// whether data is one: PNG, JPEG, TIFF, BMP, GIF, WebP.
func ImageKind(data []byte) (string, bool) {
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		return ".png", true
	case bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF}):
		return ".jpg", true
	case bytes.HasPrefix(data, []byte("II*\x00")), bytes.HasPrefix(data, []byte("MM\x00*")):
		return ".tif", true
	case bytes.HasPrefix(data, []byte("BM")) && len(data) > 14:
		return ".bmp", true
	case bytes.HasPrefix(data, []byte("GIF87a")), bytes.HasPrefix(data, []byte("GIF89a")):
		return ".gif", true
	case len(data) > 12 && bytes.HasPrefix(data, []byte("RIFF")) && string(data[8:12]) == "WEBP":
		return ".webp", true
	}
	return "", false
}

// IsImageExtension reports whether a file name looks like an image OCR may
// read, so a caller that skips images by name can stop skipping them.
func IsImageExtension(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png", ".jpg", ".jpeg", ".tif", ".tiff", ".bmp", ".gif", ".webp":
		return true
	}
	return false
}

// ImageNotRead is the sentence an event carries when an image was over the
// cap. It is the whole statement: the file was not read.
const ImageNotRead = "the file was not read"

// ErrOCRBusy is another OCR run holding the slot until the deadline.
var ErrOCRBusy = errors.New("extract: OCR is busy")

// ErrOCRTimeout is returned when the context deadline expires during OCR
// processing. Callers use this to distinguish a budget expiry from other
// failures so they can enter the Pending (Hold) state.
var ErrOCRTimeout = errors.New("extract: OCR timed out")

// Image reads the text of one image under the deadline.
func (o *OCR) Image(ctx context.Context, data []byte, ext string) (string, error) {
	if !o.Available() {
		return "", errors.New("extract: OCR unavailable")
	}
	if len(data) == 0 || len(data) > MaxOCRImageBytes {
		return "", errors.New("extract: image too large for OCR")
	}
	select {
	case o.slot <- struct{}{}:
		defer func() { <-o.slot }()
	case <-ctx.Done():
		return "", ErrOCRBusy
	}

	if pre, ok := PreprocessImage(data); ok {
		data = pre
		ext = ".png"
	}

	if o.Router != nil {
		res, err := o.Router.Route(ctx, data, nil)
		if err == nil && res.TotalChars() > 0 {
			var sb strings.Builder
			for i, p := range res.Pages {
				if i > 0 {
					sb.WriteByte('\n')
				}
				sb.WriteString(p.Text)
			}
			return strings.TrimSpace(sb.String()), nil
		}
		if errors.Is(err, context.DeadlineExceeded) || res.Outcome == InspectionTimeout {
			return "", ErrOCRTimeout
		}
		if o.Path == "" {
			if err != nil {
				return "", err
			}
			return "", nil
		}
	}

	return o.runTesseract(ctx, data, ext)
}

func (o *OCR) runTesseract(ctx context.Context, data []byte, ext string) (string, error) {
	if o.Path == "" {
		return "", errors.New("extract: tesseract unavailable")
	}

	dir, err := os.MkdirTemp("", "dssone-ocr-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	in := filepath.Join(dir, "image"+ext)
	if err := os.WriteFile(in, data, 0o600); err != nil {
		return "", err
	}

	cmd := exec.CommandContext(ctx, o.Path, in, "stdout") // #nosec G204 -- the configured OCR tool with a temp file path
	cmd.Env = ocrEnv()
	cmd.Dir = dir
	// Past the deadline the process is killed; this bounds the wait for its
	// output to close as well, should it have left a child holding it.
	cmd.WaitDelay = 500 * time.Millisecond
	var out capped
	out.max = maxOCROutput
	cmd.Stdout = &out
	cmd.Stderr = nil
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ErrOCRTimeout
		}
		return "", err
	}
	return strings.TrimSpace(out.b.String()), nil
}

// ocrEnv is what tesseract is given: where it finds its language data, how
// many threads, and nothing else of the agent's environment.
func ocrEnv() []string {
	env := []string{"OMP_THREAD_LIMIT=1"}
	for _, k := range []string{"TESSDATA_PREFIX", "PATH", "SystemRoot", "TMP", "TEMP", "HOME"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// Augment adds OCR text to what Text found: an image is read whole, and a
// PDF with almost no text of its own has its images read. Everything else is
// returned as it was. A nil OCR, a timeout or a tesseract failure leave the
// result as Text gave it.
//
// On a timeout the result's Kind is set to a timeout marker and Truncated is
// true. The caller uses this to enter the Pending (Hold) state rather than
// silently allowing the operation.
func (o *OCR) Augment(data []byte, r Result, ok bool, limit int, timeout time.Duration) (Result, bool) {
	if !o.Available() || timeout <= 0 {
		return r, ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if ext, isImage := ImageKind(data); isImage && !ok {
		if len(data) > MaxOCRImageBytes {
			return Result{Kind: "image-unread", NotRead: true}, true
		}
		text, err := o.Image(ctx, data, ext)
		if err != nil {
			if errors.Is(err, ErrOCRTimeout) {
				return Result{Kind: "image-ocr-timeout", Truncated: true}, true
			}
			return r, ok
		}
		if text == "" {
			return r, ok
		}
		return Result{Text: clipText(text, limit), Kind: "image-ocr", Truncated: len(text) > limit}, true
	}

	isPDF := ok && r.Kind == "pdf" && !r.Encrypted
	isOffice := ok && isOfficeKind(r.Kind) && !r.Encrypted
	if !isPDF && !isOffice {
		return r, ok
	}

	var imgs []pdfImage
	var totalImgs int
	if isPDF {
		imgs, totalImgs = pdfImagesWithTotal(data, MaxOCRImages, MaxOCRImageBytes)
	} else {
		imgs, totalImgs = officeImages(data, MaxOCRImages, MaxOCRImageBytes)
	}
	if len(imgs) == 0 {
		return r, ok
	}

	var b strings.Builder
	b.WriteString(r.Text)
	seen := make(map[string]bool)
	for _, line := range strings.Split(r.Text, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			seen[t] = true
		}
	}

	scanned := 0
	for i, img := range imgs {
		if ctx.Err() != nil || b.Len() >= limit {
			r.Truncated = true
			r.PagesScanned = scanned
			r.PagesTotal = totalImgs
			break
		}
		text, err := o.Image(ctx, img.data, img.ext)
		if err != nil {
			if errors.Is(err, ErrOCRTimeout) {
				if isPDF {
					r.Kind = "pdf-ocr-timeout"
				} else {
					r.Kind = "office-ocr-timeout"
				}
				r.Truncated = true
				r.PagesScanned = i
				r.PagesTotal = totalImgs
				break
			}
			continue
		}
		scanned++
		if text == "" {
			continue
		}
		for _, line := range strings.Split(text, "\n") {
			t := strings.TrimSpace(line)
			if t == "" || seen[t] {
				continue
			}
			seen[t] = true
			if b.Len() > 0 {
				b.WriteString("\n")
			}
			b.WriteString(t)
		}
	}
	if totalImgs > len(imgs) {
		r.Truncated = true
		if r.PagesTotal == 0 {
			r.PagesScanned = scanned
			r.PagesTotal = totalImgs
		}
	}
	if b.Len() == len(r.Text) && r.Kind != "pdf-ocr-timeout" && r.Kind != "office-ocr-timeout" {
		return r, ok
	}
	r.Text = clipText(b.String(), limit)
	if r.Kind != "pdf-ocr-timeout" && r.Kind != "office-ocr-timeout" {
		if isPDF {
			r.Kind = "pdf-ocr"
		} else {
			r.Kind = r.Kind + "-ocr"
		}
	}
	return r, true
}

func clipText(s string, n int) string {
	if n > 0 && len(s) > n {
		return s[:n]
	}
	return s
}

// capped is a writer that keeps the first max bytes and discards the rest,
// so a runaway process cannot make the agent buffer without end.
type capped struct {
	b   bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room > 0 {
		if len(p) > room {
			c.b.Write(p[:room])
		} else {
			c.b.Write(p)
		}
	}
	return len(p), nil
}
