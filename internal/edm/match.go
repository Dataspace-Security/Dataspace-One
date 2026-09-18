package edm

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"strings"
)

// Defaults for record matching.
const (
	// DefaultMinFields is how many indexed values must appear together before a
	// line counts as one of the tenant's records.
	//
	// Two, not one. A single token match is what a Bloom filter gets wrong and
	// what a shared value looks like: "mumbai" is in the dataset's city column
	// and in every other document in the building. Two values from the same
	// record on the same line is a customer; the combination is what carries
	// the information, which is the whole reason exact matching beats pattern
	// matching on precision.
	DefaultMinFields = 2

	// MaxLineBytes bounds one line of scanning. A minified JavaScript bundle or
	// a base64 blob is one enormous line, and tokenising it whole would put an
	// unbounded allocation in the path of a file write.
	MaxLineBytes = 64 << 10

	// MaxTokensPerLine bounds the work per line for the same reason.
	MaxTokensPerLine = 512
)

// Result is what a scan found.
type Result struct {
	Dataset string
	// Records is how many lines matched at least MinFields values.
	Records int
	// Fields is the number of distinct indexed values found across the
	// document, for an analyst reading the incident.
	Fields int
	// Matched reports whether the document meets the threshold.
	Matched bool
}

// Options tune a scan.
type Options struct {
	// MinFields is how many indexed values must co-occur on one line.
	MinFields int
	// MaxBytes caps how much of the document is scanned.
	MaxBytes int
}

func DefaultMatchOptions() Options {
	return Options{MinFields: DefaultMinFields, MaxBytes: 8 << 20}
}

// Scan looks for the tenant's records in text.
//
// Line-oriented because that is the shape the data actually takes. A customer
// export, a database dump, a spreadsheet saved as CSV, a printed statement --
// in all of them one record is one line, and the fields of a record sit
// together. Scanning the whole document as a bag of tokens would count a name
// from page one and an account number from page forty as a match, which is how
// exact matching gets a reputation for firing on nothing.
func (ix *Index) Scan(text string, opt Options) Result {
	if opt.MinFields < 1 {
		opt.MinFields = DefaultMinFields
	}
	if opt.MaxBytes > 0 && len(text) > opt.MaxBytes {
		text = text[:opt.MaxBytes]
	}

	res := Result{Dataset: ix.Dataset}
	if len(ix.Bits) == 0 {
		return res
	}

	// Distinct across the document, so a CSV header repeated on every page does
	// not inflate the count an analyst reads.
	seen := make(map[string]struct{}, 64)
	probe := newProber(ix)
	words := make([]string, 0, MaxTokensPerLine)

	for line := range lines(text) {
		if len(line) > MaxLineBytes {
			line = line[:MaxLineBytes]
		}
		words = tokenise(line, words[:0])

		onThisLine := 0
		for i := range words {
			// Runs of consecutive words, because a field value is one value in
			// the dataset and several words on the page: "Priya Sharma" is
			// indexed once and written as two tokens, and Indian records carry
			// three- and four-part names routinely. Probing only single words
			// would never match any of them.
			if value, ok := probe.run(words, i, MaxRunWords); ok {
				onThisLine++
				if _, dup := seen[value]; !dup {
					seen[value] = struct{}{}
				}
			}
		}
		if onThisLine >= opt.MinFields {
			res.Records++
		}
	}

	res.Fields = len(seen)
	res.Matched = res.Records > 0
	return res
}

// lines iterates the document a line at a time without allocating a slice of
// all of them -- a 200 MB export is one scan, not one scan plus a copy.
func lines(text string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for len(text) > 0 {
			i := strings.IndexByte(text, '\n')
			if i < 0 {
				yield(text)
				return
			}
			if !yield(text[:i]) {
				return
			}
			text = text[i+1:]
		}
	}
}

// tokenise splits a line into candidate words, appending into out.
//
// Splitting on anything that is not alphanumeric handles every separator these
// files actually use -- commas, tabs, pipes, quotes, colons in a key-value
// dump -- without needing to know which one this file chose. Normalise then
// puts each piece into the same form the index was built with.
func tokenise(line string, out []string) []string {

	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		// Every word is kept, including short ones. A short word is not a
		// value on its own, but it is part of one: dropping the "0" from
		// "Priya Sharma 0" would make the run that reconstructs the indexed
		// value impossible to build. The length floor is applied to the
		// probed run instead.
		if token := Normalise(line[start:end]); token != "" {
			out = append(out, token)
		}
		start = -1
	}

	for i := 0; i < len(line) && len(out) < MaxTokensPerLine; i++ {
		c := line[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c >= 0x80 // keep multi-byte runes together; Normalise filters them
		switch {
		case alnum && start < 0:
			start = i
		case !alnum && start >= 0:
			flush(i)
		}
	}
	flush(len(line))
	return out
}

// MaxRunWords is the longest sequence of consecutive words probed as one value.
//
// Four covers the names these datasets actually hold -- "Priya Sharma",
// "Rajesh Kumar Nair", "Mohammed Abdul Kareem Siddiqui" -- without the cost
// growing with the length of the line. A value longer than four words is
// indexed and will not be found, which is a real limitation and a cheap one:
// the record threshold only needs two fields to agree, and an address that long
// is rarely the only indexed value on its line.
const MaxRunWords = 4

// prober tests runs of consecutive words against the index.
//
// The HMAC is built incrementally: one state per starting position, a Write per
// word, and a Sum after each. Re-hashing the whole prefix for every run length
// would cost four times as much in the path of a file being written, and this
// is the hot loop of the whole feature.
type prober struct {
	ix  *Index
	mac hash.Hash
	buf []byte
	sum []byte
}

func newProber(ix *Index) *prober {
	return &prober{
		ix:  ix,
		mac: hmac.New(sha256.New, ix.Salt),
		buf: make([]byte, 0, 128),
		sum: make([]byte, 0, sha256.Size),
	}
}

// run probes words[i:i+1], words[i:i+2], ... and returns the first that is in
// the index.
func (p *prober) run(words []string, i, max int) (string, bool) {
	if len(p.ix.Bits) == 0 {
		return "", false
	}
	mask := uint64(len(p.ix.Bits))*8 - 1

	p.mac.Reset()
	p.buf = p.buf[:0]

	for n := 0; n < max && i+n < len(words); n++ {
		// Append first, then hash only the bytes just added. Writing
		// []byte(word) would allocate on every probe -- four per word, in the
		// hot loop of a scan that runs while a file is being written.
		prev := len(p.buf)
		p.buf = append(p.buf, words[i+n]...)
		p.mac.Write(p.buf[prev:])

		// The floor applies to the run, not to its words: a value is only
		// distinctive once it is long enough to be one.
		if len(p.buf) < MinTokenLength {
			continue
		}

		p.sum = p.mac.Sum(p.sum[:0])
		h1 := binary.LittleEndian.Uint64(p.sum[0:8])
		h2 := binary.LittleEndian.Uint64(p.sum[8:16]) | 1

		if p.ix.contains(h1, h2, mask) {
			return string(p.buf), true
		}
	}
	return "", false
}
