// Package extract turns a container file into the text inside it, so the
// detectors see what a person would see when they open the file.
//
// Without this every detector runs on raw bytes, and a card number in a
// spreadsheet, a PAN in a Word document or a patient list in a ZIP is
// invisible: OOXML and ODF are deflated XML inside a zip. That is most of
// the data that actually leaves an organisation.
//
// Read: Word (.docx), Excel (.xlsx), PowerPoint (.pptx), OpenDocument
// (.odt/.ods/.odp), PDF (pdf.go: text through each font's ToUnicode map),
// ZIP archives (member by member, nested documents and archives included,
// to a bounded depth). Reported but not read: encrypted ZIP members,
// password-protected Office files and encrypted PDFs -- encrypting before
// exfiltrating is the oldest trick, so its presence is a signal in itself.
//
// Everything is bounded by the caller's byte budget: a 40 KB archive that
// inflates to gigabytes stops at the budget and says it was truncated. Only
// the standard library is used; nothing here executes or renders content.
package extract

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// maxDepth bounds archives within archives. Three covers a zip of
	// exports that themselves contain a document; anything deeper is far
	// more often an evasion or a bomb than a filing system.
	maxDepth = 3
	// maxMembers bounds how many archive entries one file may make us open.
	maxMembers = 2000
)

// Result is what was found inside a container.
type Result struct {
	// Text is the readable content, rows and paragraphs on their own lines
	// and table cells separated by tabs, so record-level matching (EDM)
	// still sees one record per line.
	Text string
	// Kind names the container: docx, xlsx, pptx, odf, pdf, zip, or
	// office-encrypted.
	Kind string
	// Members counts the top-level entries of a plain archive.
	Members int
	// Truncated means the budget, the member limit or the nesting limit
	// stopped extraction before the end.
	Truncated bool
	// Encrypted means something inside could not be read because it is
	// encrypted.
	Encrypted bool
	// NotRead means the file was an image over the OCR cap. Text is empty
	// and the caller must not scan the image bytes instead.
	NotRead bool
	// PagesScanned is how many pages/images were processed before the
	// timeout or budget cap stopped. Only meaningful when Truncated is
	// true and Kind indicates an OCR path.
	PagesScanned int
	// PagesTotal is the total pages/images in the document. Used together
	// with PagesScanned to produce "Partially scanned".
	PagesTotal int
}

var (
	zipMagic   = []byte("PK\x03\x04")
	oleMagic   = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
	encPackage = utf16le("EncryptedPackage")
)

// Text extracts the text of data when it is a container this package reads.
// ok is false for anything else -- plain text, an image, a corrupt archive
// -- and the caller should scan the raw bytes as before.
func Text(data []byte, limit int) (Result, bool) {
	if bytes.HasPrefix(data, oleMagic) {
		// An OLE compound file: legacy .doc/.xls, or a modern Office file
		// with a password, which Office stores as an EncryptedPackage
		// stream inside one. Only the second is reported; legacy binary
		// formats are scanned raw, which still finds plain ASCII runs.
		if bytes.Contains(data, encPackage) {
			return Result{Kind: "office-encrypted", Encrypted: true}, true
		}
		return Result{}, false
	}
	if bytes.HasPrefix(data, pdfMagic) {
		return pdfText(data, limit)
	}
	if !bytes.HasPrefix(data, zipMagic) {
		return Result{}, false
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return Result{}, false
	}
	w := &writer{limit: limit}
	kind := w.archive(zr, 0)
	return Result{
		Text: w.b.String(), Kind: kind, Members: w.members,
		Truncated: w.truncated, Encrypted: w.encrypted,
	}, true
}

// IsContainer reports whether data is a file Text reads as a container (or
// would report as encrypted) rather than as text -- a cheap prefix check for
// callers that only need to know, such as a redaction that must not rewrite
// a document as plain text.
func IsContainer(data []byte) bool {
	return bytes.HasPrefix(data, zipMagic) || bytes.HasPrefix(data, oleMagic) || bytes.HasPrefix(data, pdfMagic)
}

// IsEncrypted reports whether data is a password-protected ZIP (any member
// flagged encrypted), Office file (an OLE container holding an
// EncryptedPackage) or PDF (an /Encrypt dictionary). It reads only the
// archive directory or scans for the marker; nothing is decompressed.
func IsEncrypted(data []byte) bool {
	switch {
	case bytes.HasPrefix(data, oleMagic):
		return bytes.Contains(data, encPackage)
	case bytes.HasPrefix(data, pdfMagic):
		return bytes.Contains(data, []byte("/Encrypt"))
	case bytes.HasPrefix(data, zipMagic):
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return false
		}
		for _, f := range zr.File {
			if f.Flags&0x1 != 0 {
				return true
			}
		}
	}
	return false
}

// writer accumulates text up to the budget.
type writer struct {
	b         strings.Builder
	limit     int
	members   int
	opened    int
	truncated bool
	encrypted bool
}

func (w *writer) full() bool { return w.b.Len() >= w.limit }

func (w *writer) write(s string) {
	if room := w.limit - w.b.Len(); len(s) > room {
		if room > 0 {
			w.b.WriteString(s[:room])
		}
		w.truncated = true
		return
	}
	w.b.WriteString(s)
}

// sep ends a cell or a line: trailing spaces are dropped first so a cell
// reads "Aadhaar\t2345..." rather than "Aadhaar \t2345...".
func (w *writer) sep(s string) {
	cur := w.b.String()
	trimmed := strings.TrimRight(cur, " ")
	if len(trimmed) != len(cur) {
		w.b.Reset()
		w.b.WriteString(trimmed)
	}
	w.write(s)
}

// read returns a member's bytes, at most what the budget still allows plus
// one, so a member bigger than the budget is visibly truncated.
func (w *writer) read(f *zip.File, max int) ([]byte, bool) {
	if f.Flags&0x1 != 0 {
		w.encrypted = true
		return nil, false
	}
	w.opened++
	if w.opened > maxMembers {
		w.truncated = true
		return nil, false
	}
	rc, err := f.Open()
	if err != nil {
		return nil, false
	}
	defer rc.Close()
	body, err := io.ReadAll(io.LimitReader(rc, int64(max)+1))
	if err != nil && len(body) == 0 {
		return nil, false
	}
	if len(body) > max {
		body = body[:max]
		w.truncated = true
	}
	return body, true
}

func (w *writer) room() int {
	if r := w.limit - w.b.Len(); r > 0 {
		return r
	}
	return 0
}

// archive reads one zip: an Office or OpenDocument package as a document,
// anything else member by member. It returns the kind it read it as.
func (w *writer) archive(zr *zip.Reader, depth int) string {
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}
	if _, ok := files["[Content_Types].xml"]; ok {
		switch {
		case hasPrefix(zr, "word/"):
			w.docx(zr)
			return "docx"
		case hasPrefix(zr, "xl/"):
			w.xlsx(zr, files)
			return "xlsx"
		case hasPrefix(zr, "ppt/"):
			w.pptx(zr)
			return "pptx"
		}
	}
	if f, ok := files["content.xml"]; ok {
		if m, ok := files["mimetype"]; ok {
			if b, ok := w.read(m, 256); ok && strings.HasPrefix(string(b), "application/vnd.oasis.opendocument") {
				w.xmlPart(f, docTags)
				return "odf"
			}
		}
	}

	for _, f := range zr.File {
		if w.full() {
			w.truncated = true
			break
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if depth == 0 {
			w.members++
		}
		body, ok := w.read(f, w.room())
		if !ok {
			continue
		}
		if bytes.HasPrefix(body, zipMagic) || bytes.HasPrefix(body, oleMagic) {
			if depth+1 >= maxDepth {
				w.truncated = true
				continue
			}
			if bytes.HasPrefix(body, oleMagic) {
				if bytes.Contains(body, encPackage) {
					w.encrypted = true
				}
				continue
			}
			if nested, err := zip.NewReader(bytes.NewReader(body), int64(len(body))); err == nil {
				w.sep("\n")
				w.archive(nested, depth+1)
			}
			continue
		}
		if looksText(body) {
			w.sep("\n")
			w.write(string(body))
		}
	}
	return "zip"
}

// --- Office Open XML -----------------------------------------------------

// docTags says which elements end a cell or a line in WordprocessingML,
// DrawingML (slides) and OpenDocument, and which stand for a tab or break.
var docTags = tags{
	line: set("p", "tr", "br", "line-break", "table-row", "h", "list-item"),
	cell: set("tc", "table-cell"),
	tab:  set("tab"),
}

func (w *writer) docx(zr *zip.Reader) {
	// The body first, then what surrounds it: headers and footers are where
	// "Confidential" and account references live.
	order := []string{"word/document.xml"}
	for _, f := range sortedMatching(zr, regexp.MustCompile(`^word/(header|footer|footnotes|endnotes|comments)\d*\.xml$`)) {
		order = append(order, f.Name)
	}
	for _, name := range order {
		for _, f := range zr.File {
			if f.Name == name {
				w.xmlPart(f, docTags)
				w.sep("\n")
			}
		}
	}
}

func (w *writer) pptx(zr *zip.Reader) {
	for _, f := range sortedMatching(zr, regexp.MustCompile(`^ppt/(slides/slide|notesSlides/notesSlide)\d+\.xml$`)) {
		w.xmlPart(f, docTags)
		w.sep("\n")
	}
}

func (w *writer) xlsx(zr *zip.Reader, files map[string]*zip.File) {
	var shared []string
	if f, ok := files["xl/sharedStrings.xml"]; ok {
		if body, ok := w.read(f, w.limit*4+1<<20); ok {
			shared = sharedStrings(body)
		}
	}
	for _, f := range sortedMatching(zr, regexp.MustCompile(`^xl/worksheets/sheet\d+\.xml$`)) {
		body, ok := w.read(f, w.room()*4+1<<16)
		if !ok {
			continue
		}
		w.sheet(body, shared)
		if w.full() {
			return
		}
	}
}

// sharedStrings reads xl/sharedStrings.xml: one string per <si>, its <t>
// runs joined.
func sharedStrings(body []byte) []string {
	var out []string
	var cur strings.Builder
	inT := false
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "si":
				cur.Reset()
			case "t":
				inT = true
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "si":
				out = append(out, cur.String())
			case "t":
				inT = false
			}
		case xml.CharData:
			if inT {
				cur.Write(t)
			}
		}
	}
	return out
}

// sheet writes one worksheet: a row per line, cells tab-separated, shared
// strings resolved.
func (w *writer) sheet(body []byte, shared []string) {
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false
	cellType := ""
	inV, inT := false, false
	for !w.full() {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "c":
				cellType = attr(t, "t")
			case "v":
				inV = true
			case "t":
				inT = true
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "c":
				w.sep("\t")
			case "row":
				w.sep("\n")
			case "v":
				inV = false
			case "t":
				inT = false
			}
		case xml.CharData:
			switch {
			case inV && cellType == "s":
				if i, err := strconv.Atoi(strings.TrimSpace(string(t))); err == nil && i >= 0 && i < len(shared) {
					w.write(shared[i])
				}
			case inV, inT:
				w.write(string(t))
			}
		}
	}
}

// --- shared XML walking ----------------------------------------------------

type tags struct{ line, cell, tab map[string]bool }

// xmlPart writes the character data of one XML part, turning the elements
// that end paragraphs, rows and cells into newlines and tabs.
func (w *writer) xmlPart(f *zip.File, tg tags) {
	body, ok := w.read(f, w.room()*4+1<<16)
	if !ok {
		return
	}
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = false
	cellDepth := 0
	for !w.full() {
		tok, err := d.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := t.Name.Local
			switch {
			case tg.cell[n]:
				cellDepth++
			case tg.tab[n]:
				w.write("\t")
			case n == "s" && t.Name.Space != "": // OpenDocument <text:s/>: a space
				w.write(" ")
			}
		case xml.EndElement:
			n := t.Name.Local
			switch {
			case tg.cell[n]:
				cellDepth--
				w.sep("\t")
			case tg.line[n]:
				// A paragraph inside a table cell ends the paragraph, not
				// the row: the row is the record.
				if cellDepth > 0 && n != "tr" && n != "table-row" {
					w.write(" ")
				} else {
					w.sep("\n")
				}
			}
		case xml.CharData:
			if len(bytes.TrimSpace(t)) == 0 && !bytes.ContainsAny(t, " ") {
				continue
			}
			if len(bytes.TrimSpace(t)) == 0 && len(t) > 1 {
				continue // indentation between elements, not content
			}
			w.write(string(t))
		}
	}
}

// --- helpers ---------------------------------------------------------------

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func hasPrefix(zr *zip.Reader, prefix string) bool {
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, prefix) {
			return true
		}
	}
	return false
}

var trailingNumber = regexp.MustCompile(`(\d+)\.xml$`)

// sortedMatching returns the members whose names match re, in numeric order
// (slide2 before slide10).
func sortedMatching(zr *zip.Reader, re *regexp.Regexp) []*zip.File {
	var out []*zip.File
	for _, f := range zr.File {
		if re.MatchString(f.Name) {
			out = append(out, f)
		}
	}
	num := func(name string) int {
		if m := trailingNumber.FindStringSubmatch(path.Base(name)); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
		return 0
	}
	sort.SliceStable(out, func(i, j int) bool {
		di, dj := path.Dir(out[i].Name), path.Dir(out[j].Name)
		if di != dj {
			return di < dj
		}
		return num(out[i].Name) < num(out[j].Name)
	})
	return out
}

// looksText reports whether an archive member is text worth scanning: valid
// UTF-8 with no NUL bytes in its first 8 KiB. Images, executables and other
// binaries are skipped rather than scanned as noise.
func looksText(b []byte) bool {
	head := b
	if len(head) > 8<<10 {
		head = head[:8<<10]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return false
	}
	// A cut in the middle of a multi-byte rune at the 8 KiB mark is fine.
	for i := 0; i < 3 && len(head) > 0 && !utf8.Valid(head); i++ {
		head = head[:len(head)-1]
	}
	return utf8.Valid(head)
}

func utf16le(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		out = append(out, byte(r), 0)
	}
	return out
}
