// Package fingerprint recognises a specific document by its own content,
// robust to reformatting -- the gap docs/features/01-detection-classification.md
// named by name: "a leaked internal memo with no regulated identifier in it,
// recognised by its actual content rather than its shape", the case pattern
// matching and exact data matching (internal/edm) cannot reach. A pattern
// detector answers "is this shaped like an identifier" and EDM answers "is
// this one of our customers' own records"; this package answers "is this one
// of our own known-sensitive documents, or an excerpt of one".
//
// # Built on internal/edm's Bloom filter, not a second one
//
// A document is reduced to its overlapping word-shingles (Config.Words
// consecutive normalised words), and each shingle is indexed the same way
// internal/edm indexes a customer record's field: as one salted, hashed
// membership test in a Bloom filter. internal/edm.Builder and Index do all of
// the actual hashing and bit-setting here -- this package supplies the
// shingles, edm supplies the filter. See internal/edm's own package comment
// for the construction that buys and the limits it does not: a low-entropy
// value can be tested by an attacker holding the index, and the filter
// cannot be dumped to recover what is in it.
//
// # Containment, not similarity
//
// Comparing two documents' shingles symmetrically (Jaccard similarity) would
// score a short memo pasted into a long email thread as almost entirely
// dissimilar -- the email's own words dominate the union. What this package
// measures instead is containment: what fraction of the *reference*
// document's own distinct shingles were found somewhere in the content being
// scanned. A verbatim excerpt scores the same whether it is the whole
// document or one paragraph buried in something much longer, which is the
// property the feature exists for.
//
// # We never hold the document
//
// Same discipline as internal/server/dataset for a customer list, for the
// same reason: a reference document handed to this feature to detect its own
// leak is frequently as sensitive as the leak itself. Build reads a document
// a shingle at a time and discards the text; Index stores no words, only a
// Bloom filter of their salted hashes.
package fingerprint

import (
	"github.com/dataspace-security/dssone/internal/edm"
)

// Words is how many consecutive normalised words make up one shingle.
//
// Eight survives the small, local edits reformatting actually makes --
// re-flowed line breaks, a changed font turning one space into two, an
// inserted page header -- without needing to match them explicitly, because
// normalisation and shingling both operate on the word stream, not on bytes
// or lines. Short enough that a one-paragraph excerpt still produces several
// whole shingles rather than none.
const Words = 8

// DefaultMinSimilarity is the containment fraction a scan must clear to
// report a match. See Options.MinSimilarity.
const DefaultMinSimilarity = 0.5

// DefaultMaxBytes bounds how much of a document Scan or AddText will read,
// the same reasoning internal/edm.DefaultMatchOptions gives: an unbounded
// read is an unbounded allocation in the path of a file being written.
const DefaultMaxBytes = 8 << 20

// Index is one reference document, reduced to a Bloom filter over its own
// shingles. Small and bundle-serialisable -- the same shape internal/edm.Index
// already travels inside a signed policy bundle in, since this literally
// wraps one.
type Index struct {
	// Name is the tenant's name for this reference document.
	Name string `json:"name"`
	// Shingles is how many distinct shingles were indexed -- the denominator
	// a scan's containment fraction is measured against. A count, not the
	// shingles: see the package comment.
	Shingles int `json:"shingles"`
	// Bits, Hashes and Salt are internal/edm.Index's own fields, carried
	// flat rather than nested so the bundle's JSON stays the same shape
	// edm.Index already uses elsewhere in it.
	Bits   []byte `json:"bits"`
	Hashes int    `json:"hashes"`
	Salt   []byte `json:"salt"`
	// Passages are exact hashes of verbatim sections, spread across the
	// document and capped. Empty on an index built before that existed.
	// The words are not recoverable from them. See passages.go.
	Passages []byte `json:"passages,omitempty"`
}

// edmIndex reconstructs the internal/edm.Index this Index wraps, for the one
// primitive this package borrows: membership testing.
func (ix *Index) edmIndex() edm.Index {
	return edm.Index{Bits: ix.Bits, Hashes: ix.Hashes, Salt: ix.Salt}
}

// Builder accumulates a document's shingles and produces an Index.
type Builder struct {
	name     string
	inner    *edm.Builder
	shingles int
	salt     []byte
	// raw holds one hash per distinct passage, in order. Hashes only.
	raw  [][]byte
	seen map[string]struct{}
}

// NewBuilder sizes a filter for the expected number of shingles.
//
// expectedShingles need not be exact -- edm.NewBuilder's own sizing exists
// precisely so an estimate degrades the false-positive rate gracefully
// rather than failing. A rough word count divided by Words is close enough.
func NewBuilder(name string, expectedShingles int, salt []byte) (*Builder, error) {
	inner, err := edm.NewBuilder(name, []string{"shingle"}, expectedShingles, salt)
	if err != nil {
		return nil, err
	}
	return &Builder{name: name, inner: inner, salt: append([]byte(nil), salt...)}, nil
}

// AddText shingles the given text and indexes every distinct shingle.
//
// Safe to call more than once on the same Builder -- each call windows only
// within the text it is given, so splitting one document across several
// calls loses the shingles that would have spanned the split. Callers that
// can hold the whole document in memory should call it once; Build's own
// caller (internal/server/fingerprint.Service) does exactly that and
// discards the text immediately after.
func (b *Builder) AddText(text string) {
	ws := words(text)
	for i := 0; i+Words <= len(ws); i++ {
		shingle := joinWords(ws[i : i+Words])
		before := b.inner.Records()
		b.inner.AddRow([]string{shingle})
		if b.inner.Records() > before {
			b.shingles++
		}
	}
	b.addPassages(ws)
}

// Shingles is how many distinct shingles have been indexed so far. Used by
// the uploader to tell a tenant their document produced nothing usable --
// the difference between "812 shingles indexed" and "0 shingles indexed" is
// usually a document shorter than one shingle, and a silent success there is
// a fingerprint that will never match anything.
func (b *Builder) Shingles() int { return b.shingles }

// Build returns the finished Index.
func (b *Builder) Build() Index {
	idx := b.inner.Build()
	return Index{
		Name: b.name, Shingles: b.shingles,
		Bits: idx.Bits, Hashes: idx.Hashes, Salt: idx.Salt,
		Passages: samplePassages(b.raw),
	}
}

// words splits text into normalised words, in order, dropping anything that
// normalises to nothing (punctuation, whitespace, a script Normalise does
// not cover -- see internal/edm.Normalise).
//
// internal/edm.tokenise's own technique, unexported there: a run of
// alphanumeric bytes or anything past ASCII is one candidate word, boundaries
// are everything else. Whole-document rather than line-by-line, unlike EDM's
// own tokeniser -- a shingle is meant to survive a reflowed line break, so
// the word stream must not stop at one.
func words(text string) []string {
	out := make([]string, 0, len(text)/6+1)
	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		if w := edm.Normalise(text[start:end]); w != "" {
			out = append(out, w)
		}
		start = -1
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
		switch {
		case alnum && start < 0:
			start = i
		case !alnum && start >= 0:
			flush(i)
		}
	}
	flush(len(text))
	return out
}
