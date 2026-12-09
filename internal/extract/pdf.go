package extract

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/hex"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// PDF text extraction.
//
// Bank statements, lab reports and discharge summaries travel as PDF, and
// their text is not in the file as text: each run is a string of glyph codes
// in a compressed content stream, and for the subset fonts every modern
// producer embeds (Type0, Identity-H) the codes mean nothing without the
// font's ToUnicode map. This reads the objects (including those packed into
// compressed object streams), inflates the content streams, resolves each
// page's fonts to their maps, and interprets the text operators, starting a
// new line where the text moves down the page.
//
// Deliberately a reader of text, not a renderer: no layout beyond lines, no
// images (OCR is separate work), no form XObjects yet. Objects are found by
// scanning rather than through the xref table, so a file with a damaged or
// missing table still reads. Every allocation is bounded by the caller's
// budget: an inflated stream stops at it.

var (
	pdfMagic   = []byte("%PDF-")
	objHeader  = regexp.MustCompile(`(\d+)\s+(\d+)\s+obj\b`)
	refPattern = regexp.MustCompile(`(\d+)\s+\d+\s+R\b`)
)

const (
	// maxPDFObjects bounds how many objects one file may make us index.
	maxPDFObjects = 200000
	// streamFactor bounds an inflated stream relative to the text budget:
	// content streams carry positioning operators around the text, so a
	// stream several times the budget can still hold a budget of text.
	streamFactor = 8
)

type pdfObject struct {
	dict   []byte
	stream []byte // raw, still encoded
}

type pdfDoc struct {
	objs   map[int]pdfObject
	budget int
	cmaps  map[int]*cmap // ToUnicode maps by object number
	w      *writer
}

// pdfText extracts a PDF's text. ok is false when data is not a PDF at all.
func pdfText(data []byte, limit int) (Result, bool) {
	if !bytes.HasPrefix(data, pdfMagic) {
		return Result{}, false
	}
	d := &pdfDoc{objs: map[int]pdfObject{}, budget: limit, cmaps: map[int]*cmap{}, w: &writer{limit: limit}}
	d.index(data)

	// The trailer's /Encrypt (or an encryption dictionary anywhere) means
	// every string and stream is ciphertext.
	if bytes.Contains(data, []byte("/Encrypt")) {
		return Result{Kind: "pdf", Encrypted: true}, true
	}

	pages := d.pages()
	for _, n := range pages {
		if d.w.full() {
			d.w.truncated = true
			break
		}
		d.page(n)
		d.w.sep("\n")
	}
	return Result{Text: strings.TrimSpace(d.w.b.String()), Kind: "pdf", Truncated: d.w.truncated}, true
}

// index finds every "N G obj ... endobj", and unpacks object streams.
func (d *pdfDoc) index(data []byte) {
	locs := objHeader.FindAllSubmatchIndex(data, maxPDFObjects)
	for i, loc := range locs {
		num, err := strconv.Atoi(string(data[loc[2]:loc[3]]))
		if err != nil {
			continue
		}
		start := loc[1]
		end := len(data)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		if e := bytes.Index(data[start:end], []byte("endobj")); e >= 0 {
			end = start + e
		}
		body := data[start:end]
		obj := pdfObject{dict: body}
		if s := bytes.Index(body, []byte("stream")); s >= 0 && !bytes.HasPrefix(body[s:], []byte("streams")) {
			obj.dict = body[:s]
			raw := body[s+len("stream"):]
			raw = bytes.TrimPrefix(raw, []byte("\r"))
			raw = bytes.TrimPrefix(raw, []byte("\n"))
			if e := bytes.LastIndex(raw, []byte("endstream")); e >= 0 {
				raw = raw[:e]
			}
			raw = bytes.TrimSuffix(raw, []byte("\n"))
			raw = bytes.TrimSuffix(raw, []byte("\r"))
			obj.stream = raw
		}
		d.objs[num] = obj
	}
	// Object streams after the plain objects: what they pack is usually the
	// fonts and page dictionaries of a modern file.
	for _, obj := range d.objs {
		if obj.stream != nil && nameIs(obj.dict, "/Type", "/ObjStm") {
			d.unpackObjStm(obj)
		}
	}
}

func (d *pdfDoc) unpackObjStm(obj pdfObject) {
	data := d.decode(obj)
	if data == nil {
		return
	}
	n, _ := strconv.Atoi(string(dictValue(obj.dict, "/N")))
	first, _ := strconv.Atoi(string(dictValue(obj.dict, "/First")))
	if n <= 0 || first <= 0 || first > len(data) {
		return
	}
	fields := strings.Fields(string(data[:first]))
	type entry struct{ num, off int }
	var entries []entry
	for i := 0; i+1 < len(fields) && len(entries) < n; i += 2 {
		num, err1 := strconv.Atoi(fields[i])
		off, err2 := strconv.Atoi(fields[i+1])
		if err1 == nil && err2 == nil {
			entries = append(entries, entry{num, off})
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].off < entries[j].off })
	for i, e := range entries {
		start := first + e.off
		end := len(data)
		if i+1 < len(entries) {
			end = first + entries[i+1].off
		}
		if start < 0 || start > end || end > len(data) {
			continue
		}
		if _, exists := d.objs[e.num]; !exists {
			d.objs[e.num] = pdfObject{dict: data[start:end]}
		}
	}
}

// decode inflates a stream. Only FlateDecode and unfiltered streams carry
// text worth reading; images and other filters are skipped.
func (d *pdfDoc) decode(obj pdfObject) []byte {
	if obj.stream == nil {
		return nil
	}
	max := int64(d.budget)*streamFactor + 1
	filter := dictValue(obj.dict, "/Filter")
	switch {
	case len(filter) == 0:
		if int64(len(obj.stream)) > max {
			return obj.stream[:max]
		}
		return obj.stream
	case bytes.Contains(filter, []byte("FlateDecode")) && !bytes.Contains(filter, []byte("DCT")):
	default:
		return nil
	}
	var out []byte
	if r, err := zlib.NewReader(bytes.NewReader(obj.stream)); err == nil {
		out, _ = io.ReadAll(io.LimitReader(r, max))
	}
	if len(out) == 0 {
		// Some producers write raw deflate without the zlib header.
		out, _ = io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(obj.stream)), max))
	}
	if int64(len(out)) >= max {
		d.w.truncated = true // inflated past the budget: a bomb, or simply huge
	}
	return out
}

// resolve follows an indirect reference ("12 0 R") to the object's
// dictionary, or returns a direct value unchanged.
func (d *pdfDoc) resolve(v []byte) []byte {
	if m := refPattern.FindSubmatch(v); m != nil && bytes.HasSuffix(bytes.TrimSpace(v), []byte("R")) {
		if n, err := strconv.Atoi(string(m[1])); err == nil {
			return d.objs[n].dict
		}
	}
	return v
}

func refNum(v []byte) (int, bool) {
	m := refPattern.FindSubmatch(v)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(string(m[1]))
	return n, err == nil
}

// pages lists page objects in object-number order, which is document order
// for every producer that matters here.
func (d *pdfDoc) pages() []int {
	var out []int
	for n, obj := range d.objs {
		if nameIs(obj.dict, "/Type", "/Page") {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

// page writes one page's text.
func (d *pdfDoc) page(n int) {
	dict := d.objs[n].dict
	fonts := d.pageFonts(dict)
	var content []byte
	contents := dictValue(dict, "/Contents")
	for _, m := range refPattern.FindAllSubmatch(contents, -1) {
		num, err := strconv.Atoi(string(m[1]))
		if err != nil {
			continue
		}
		obj := d.objs[num]
		// An indirect array of contents: the referenced object is itself a
		// list of references.
		if obj.stream == nil {
			for _, m2 := range refPattern.FindAllSubmatch(obj.dict, -1) {
				if num2, err := strconv.Atoi(string(m2[1])); err == nil {
					content = append(content, d.decode(d.objs[num2])...)
					content = append(content, '\n')
				}
			}
			continue
		}
		content = append(content, d.decode(obj)...)
		content = append(content, '\n')
	}
	d.interpret(content, fonts)
}

// pageFonts maps a page's font resource names to their ToUnicode maps (nil
// for a simple font with no map, read as single bytes). Resources are
// inherited from the page tree when the page has none of its own.
func (d *pdfDoc) pageFonts(page []byte) map[string]*cmap {
	res := d.resolve(dictValue(page, "/Resources"))
	for depth := 0; len(res) == 0 && depth < 16; depth++ {
		parent := d.resolve(dictValue(page, "/Parent"))
		if len(parent) == 0 {
			break
		}
		page = parent
		res = d.resolve(dictValue(page, "/Resources"))
	}
	fontDict := d.resolve(dictValue(res, "/Font"))
	out := map[string]*cmap{}
	for _, m := range regexp.MustCompile(`/([^\s/<>\[\]()]+)\s+(\d+)\s+\d+\s+R`).FindAllSubmatch(fontDict, -1) {
		num, err := strconv.Atoi(string(m[2]))
		if err != nil {
			continue
		}
		font := d.objs[num].dict
		var cm *cmap
		if ref, ok := refNum(dictValue(font, "/ToUnicode")); ok {
			cm = d.toUnicode(ref)
		}
		out[string(m[1])] = cm
	}
	return out
}

func (d *pdfDoc) toUnicode(ref int) *cmap {
	if cm, ok := d.cmaps[ref]; ok {
		return cm
	}
	cm := parseCMap(d.decode(d.objs[ref]))
	d.cmaps[ref] = cm
	return cm
}

// --- content stream ----------------------------------------------------------

// interpret runs the text operators of a content stream, writing each shown
// string through its font's map. A move down the page starts a new line; a
// move along it, or a wide gap inside a TJ array, is a space.
func (d *pdfDoc) interpret(content []byte, fonts map[string]*cmap) {
	var (
		font     *cmap
		size     = 10.0 // from Tf
		stack    [][]byte
		lastY    = 1e18
		started  bool
		runChars int // characters shown since the last positioning
	)
	breakLine := func(y float64) {
		if !started {
			lastY = y
			return
		}
		if y-lastY > 1 || lastY-y > 1 {
			d.w.sep("\n")
		} else {
			d.w.write(" ")
		}
		lastY = y
	}
	show := func(s []byte) {
		text := decodeShown(s, font)
		d.w.write(text)
		runChars += len([]rune(text))
		started = true
	}
	lx := lexer{data: content}
	for !d.w.full() {
		tok, kind := lx.next()
		if kind == tokEOF {
			// A stream cut at the budget can end inside a string, before the
			// operator that would show it: show what there is.
			if n := len(stack); n > 0 && (stack[n-1][0] == '(' || stack[n-1][0] == '<') {
				show(stack[n-1])
			}
			return
		}
		if kind != tokOp {
			stack = append(stack, tok)
			if len(stack) > 64 {
				stack = stack[len(stack)-64:]
			}
			continue
		}
		op := string(tok)
		switch op {
		case "Tf":
			if len(stack) >= 2 {
				name := strings.TrimPrefix(string(stack[len(stack)-2]), "/")
				font = fonts[name]
				if v := num(stack[len(stack)-1]); v > 0 {
					size = v
				}
			}
		case "Tm":
			if len(stack) >= 6 {
				breakLine(num(stack[len(stack)-1]))
			}
			runChars = 0
		case "Td", "TD":
			if len(stack) >= 2 {
				tx, ty := num(stack[len(stack)-2]), num(stack[len(stack)-1])
				if ty != 0 {
					breakLine(lastY + ty)
				} else if started && tx > float64(runChars)*size*0.6*1.5+size {
					// Moving along the line by much more than the text just
					// shown is a gap between words or cells. A move about
					// that wide is the producer placing the next run edge to
					// edge -- Chrome does it for kerning, inside words, with
					// real spaces written as characters.
					d.w.write(" ")
				}
				runChars = 0
			}
		case "T*":
			d.w.sep("\n")
		case "Tj":
			if len(stack) >= 1 {
				show(stack[len(stack)-1])
			}
		case "'", "\"":
			d.w.sep("\n")
			if len(stack) >= 1 {
				show(stack[len(stack)-1])
			}
		case "TJ":
			if len(stack) >= 1 {
				arr := stack[len(stack)-1]
				inner := lexer{data: bytes.TrimSuffix(bytes.TrimPrefix(arr, []byte("[")), []byte("]"))}
				for {
					t, k := inner.next()
					if k == tokEOF {
						break
					}
					if k == tokString {
						show(t)
					} else if k == tokNumber && num(t) < -250 {
						d.w.write(" ")
					}
				}
			}
		}
		stack = stack[:0]
	}
}

// decodeShown turns a shown string into text through the font's map, or as
// single-byte (WinAnsi-like) codes for a simple font without one.
func decodeShown(s []byte, cm *cmap) string {
	raw := stringBytes(s)
	if cm == nil {
		var b strings.Builder
		for _, c := range raw {
			if c >= 0x20 || c == '\t' {
				b.WriteRune(rune(c))
			}
		}
		return b.String()
	}
	var b strings.Builder
	for i := 0; i+cm.width <= len(raw); i += cm.width {
		code := 0
		for j := 0; j < cm.width; j++ {
			code = code<<8 | int(raw[i+j])
		}
		b.WriteString(cm.m[code])
	}
	return b.String()
}

// --- tokens ------------------------------------------------------------------

type tokKind int

const (
	tokEOF tokKind = iota
	tokOp
	tokNumber
	tokName
	tokString
	tokArray
	tokDict
)

type lexer struct {
	data []byte
	pos  int
}

func isPDFSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == 0
}

func isDelim(c byte) bool {
	return strings.IndexByte("()<>[]{}/%", c) >= 0
}

// next returns the next token: a whole string, array or dictionary is one
// token, so operands arrive complete.
func (l *lexer) next() ([]byte, tokKind) {
	for l.pos < len(l.data) {
		c := l.data[l.pos]
		switch {
		case isPDFSpace(c):
			l.pos++
		case c == '%':
			for l.pos < len(l.data) && l.data[l.pos] != '\n' && l.data[l.pos] != '\r' {
				l.pos++
			}
		default:
			return l.token()
		}
	}
	return nil, tokEOF
}

func (l *lexer) token() ([]byte, tokKind) {
	start := l.pos
	c := l.data[l.pos]
	switch {
	case c == '(':
		depth := 0
		for l.pos < len(l.data) {
			switch l.data[l.pos] {
			case '\\':
				l.pos++
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					l.pos++
					return l.data[start:l.pos], tokString
				}
			}
			l.pos++
		}
		return l.data[start:], tokString
	case c == '<' && l.pos+1 < len(l.data) && l.data[l.pos+1] == '<':
		depth := 0
		for l.pos+1 < len(l.data) {
			if l.data[l.pos] == '<' && l.data[l.pos+1] == '<' {
				depth++
				l.pos += 2
				continue
			}
			if l.data[l.pos] == '>' && l.data[l.pos+1] == '>' {
				depth--
				l.pos += 2
				if depth == 0 {
					return l.data[start:l.pos], tokDict
				}
				continue
			}
			l.pos++
		}
		l.pos = len(l.data)
		return l.data[start:], tokDict
	case c == '<':
		end := bytes.IndexByte(l.data[l.pos:], '>')
		if end < 0 {
			l.pos = len(l.data)
			return l.data[start:], tokString
		}
		l.pos += end + 1
		return l.data[start:l.pos], tokString
	case c == '[':
		depth := 0
		for l.pos < len(l.data) {
			switch l.data[l.pos] {
			case '(':
				// Skip a string inside the array whole: it may hold brackets.
				sub := lexer{data: l.data, pos: l.pos}
				sub.token()
				l.pos = sub.pos
				continue
			case '[':
				depth++
			case ']':
				depth--
				if depth == 0 {
					l.pos++
					return l.data[start:l.pos], tokArray
				}
			}
			l.pos++
		}
		return l.data[start:], tokArray
	case c == '/':
		l.pos++
		for l.pos < len(l.data) && !isPDFSpace(l.data[l.pos]) && !isDelim(l.data[l.pos]) {
			l.pos++
		}
		return l.data[start:l.pos], tokName
	case c == ']' || c == '>' || c == ')' || c == '{' || c == '}':
		l.pos++
		return l.data[start:l.pos], tokOp
	}
	for l.pos < len(l.data) && !isPDFSpace(l.data[l.pos]) && !isDelim(l.data[l.pos]) {
		l.pos++
	}
	tok := l.data[start:l.pos]
	if len(tok) > 0 && (tok[0] == '-' || tok[0] == '+' || tok[0] == '.' || (tok[0] >= '0' && tok[0] <= '9')) {
		return tok, tokNumber
	}
	return tok, tokOp
}

func num(b []byte) float64 {
	f, _ := strconv.ParseFloat(string(b), 64)
	return f
}

// stringBytes decodes a literal "(...)" or hex "<...>" string to its bytes.
func stringBytes(s []byte) []byte {
	if len(s) >= 2 && s[0] == '<' {
		h := bytes.Map(func(r rune) rune {
			if isPDFSpace(byte(r)) {
				return -1
			}
			return r
		}, s[1:len(s)-1])
		if len(h)%2 == 1 {
			h = append(h, '0')
		}
		out := make([]byte, hex.DecodedLen(len(h)))
		n, _ := hex.Decode(out, h)
		return out[:n]
	}
	if len(s) >= 2 && s[0] == '(' {
		s = s[1 : len(s)-1]
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			out = append(out, c)
			continue
		}
		i++
		switch e := s[i]; e {
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'b', 'f':
		case '\r', '\n':
		default:
			if e >= '0' && e <= '7' {
				v := 0
				j := 0
				for ; j < 3 && i+j < len(s) && s[i+j] >= '0' && s[i+j] <= '7'; j++ {
					v = v*8 + int(s[i+j]-'0')
				}
				out = append(out, byte(v))
				i += j - 1
			} else {
				out = append(out, e)
			}
		}
	}
	return out
}

// --- dictionaries ------------------------------------------------------------

// dictValue returns the value following key in a dictionary's text: a whole
// nested dictionary or array, a reference ("12 0 R"), or a single token.
func dictValue(dict []byte, key string) []byte {
	i := 0
	for {
		j := bytes.Index(dict[i:], []byte(key))
		if j < 0 {
			return nil
		}
		at := i + j + len(key)
		// "/Font" must not match "/FontDescriptor".
		if at < len(dict) && !isPDFSpace(dict[at]) && !isDelim(dict[at]) {
			i = at
			continue
		}
		l := lexer{data: dict, pos: at}
		tok, kind := l.next()
		if kind == tokNumber {
			// Maybe "N G R".
			save := l.pos
			t2, k2 := l.next()
			t3, _ := l.next()
			if k2 == tokNumber && string(t3) == "R" {
				return dict[at:l.pos]
			}
			l.pos = save
			_ = t2
		}
		return tok
	}
}

// nameIs reports whether key's value is exactly the name want.
func nameIs(dict []byte, key, want string) bool {
	return string(bytes.TrimSpace(dictValue(dict, key))) == want
}

// --- ToUnicode maps ----------------------------------------------------------

type cmap struct {
	width int
	m     map[int]string
}

var (
	codespace = regexp.MustCompile(`begincodespacerange\s*<([0-9A-Fa-f]+)>`)
	bfchar    = regexp.MustCompile(`(?s)beginbfchar(.*?)endbfchar`)
	bfrange   = regexp.MustCompile(`(?s)beginbfrange(.*?)endbfrange`)
	hexTok    = regexp.MustCompile(`<([0-9A-Fa-f]*)>|\[([^\]]*)\]`)
)

// maxCMapEntries bounds one ToUnicode CMap. Each bfrange may name up to
// 65,536 codes; without a total, a file with thousands of ranges builds a
// map of hundreds of millions of entries.
const maxCMapEntries = 1 << 17

// parseCMap reads the bfchar and bfrange sections of a ToUnicode CMap.
func parseCMap(data []byte) *cmap {
	cm := &cmap{width: 2, m: map[int]string{}}
	if m := codespace.FindSubmatch(data); m != nil {
		cm.width = (len(m[1]) + 1) / 2
		if cm.width < 1 || cm.width > 4 {
			cm.width = 2
		}
	}
	for _, sec := range bfchar.FindAllSubmatch(data, -1) {
		toks := hexTok.FindAllSubmatch(sec[1], -1)
		for i := 0; i+1 < len(toks); i += 2 {
			if len(cm.m) >= maxCMapEntries {
				return cm
			}
			cm.m[hexInt(toks[i][1])] = utf16Hex(toks[i+1][1])
		}
	}
	for _, sec := range bfrange.FindAllSubmatch(data, -1) {
		toks := hexTok.FindAllSubmatch(sec[1], -1)
		for i := 0; i+2 < len(toks); i += 3 {
			lo, hi := hexInt(toks[i][1]), hexInt(toks[i+1][1])
			if hi < lo || hi-lo > 0xFFFF {
				continue
			}
			if toks[i+2][2] != nil { // an array of destinations
				dests := hexTok.FindAllSubmatch(toks[i+2][2], -1)
				for k := 0; k < len(dests) && lo+k <= hi; k++ {
					if len(cm.m) >= maxCMapEntries {
						return cm
					}
					cm.m[lo+k] = utf16Hex(dests[k][1])
				}
				continue
			}
			base := []rune(utf16Hex(toks[i+2][1]))
			if len(base) == 0 {
				continue
			}
			for c := lo; c <= hi; c++ {
				if len(cm.m) >= maxCMapEntries {
					return cm
				}
				r := append([]rune{}, base...)
				r[len(r)-1] += rune(c - lo)
				cm.m[c] = string(r)
			}
		}
	}
	return cm
}

func hexInt(h []byte) int {
	v, _ := strconv.ParseInt(string(h), 16, 64)
	return int(v)
}

// utf16Hex decodes a CMap destination: big-endian UTF-16 in hex.
func utf16Hex(h []byte) string {
	b, err := hex.DecodeString(string(h))
	if err != nil || len(b) == 0 {
		return ""
	}
	if len(b)%2 == 1 {
		return string(b)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
	}
	return string(utf16.Decode(u))
}
