// Package edm is exact data matching: detecting a tenant's own records rather
// than anything shaped like a record.
//
// A pattern detector answers "is this a valid Aadhaar number", which is a
// probabilistic question with an irreducible error rate -- Verhoeff accepts one
// twelve-digit string in ten, so a file of transaction references will always
// yield a few. Exact data matching answers "is this one of the 4.2 million
// Aadhaar numbers in our CRM", which is a certainty, and it also catches the
// fields no pattern can describe: customer names, internal account numbers,
// policy numbers, the columns that are only sensitive because of whose they are.
//
// # We never hold the dataset
//
// Not on the server and not on the endpoint. A tenant's customer list is the
// single most valuable thing they could hand us, and the endpoint it would be
// distributed to is a laptop that gets left in taxis. The index below stores no
// values: it is a Bloom filter over salted hashes, so the tokens cannot be read
// back out of it. The uploaded CSV is tokenised in memory and discarded.
//
// # What that does and does not protect against
//
// Stated plainly, because the honest limit here is easy to paper over. An
// attacker holding an endpoint has the index and the salt, so they can test
// whether a value they already guessed is in the dataset. For a low-entropy
// field -- a twelve-digit Aadhaar number is about forty bits -- they can
// enumerate the whole space offline and learn which numbers are members. No
// hashing scheme fixes that; key stretching would, at the cost of making
// matching too slow to run in the path of user I/O.
//
// What the design does buy: the index cannot be *dumped*. An attacker learns
// nothing about which names, addresses, or account numbers exist without
// guessing each one, and the same attacker could have learned the same facts by
// running the agent itself. The dataset never exists in one readable place, on
// a server or on a device.
package edm

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Limits. An index travels inside a signed policy bundle, which is capped at
// 5 MB (docs/POLICY_MODEL.md §5), so these are what keeps a tenant's dataset
// from becoming a fleet-wide bandwidth incident.
const (
	// MaxIndexBytes caps one dataset's filter.
	MaxIndexBytes = 2 << 20
	// MaxFields is how many columns a dataset may have. More than this and the
	// record-matching threshold stops meaning anything.
	MaxFields = 32
	// MinTokenLength drops fragments too short to identify anything. "Mr",
	// "IN", and a two-digit house number are in every document ever written,
	// and putting them in the filter would match every file on the endpoint.
	MinTokenLength = 4
	// SaltBytes is the per-tenant secret mixed into every token.
	SaltBytes = 32
)

var (
	ErrNoFields    = errors.New("edm: a dataset needs at least one field")
	ErrTooManyRows = errors.New("edm: dataset exceeds the index size limit")
	ErrBadSalt     = errors.New("edm: salt must be 32 bytes")
)

// Index is a tenant's dataset, reduced to bits.
//
// Serialised into the policy bundle, so the field names are short and the
// filter is raw bytes rather than base64 -- the bundle is already compressed
// and signed as an opaque payload.
type Index struct {
	// Dataset is the tenant's name for it, used by policies.
	Dataset string `json:"dataset"`
	// Fields names the columns, in order. Carried so the console can say which
	// columns matched without holding any values.
	Fields []string `json:"fields"`
	// Records is how many rows were indexed. A count, not the rows.
	Records int `json:"records"`
	// Bits is the Bloom filter. Length is a power of two so membership can mask
	// rather than divide.
	Bits []byte `json:"bits"`
	// Hashes is how many positions each token sets.
	Hashes int `json:"hashes"`
	// Salt is the per-tenant secret. It has to travel with the index: matching
	// happens on the endpoint, so the endpoint must be able to compute the same
	// hashes. See the package comment for what that does and does not protect.
	Salt []byte `json:"salt"`
	// Linked reports that the filter also holds a token for every pair of
	// values from one row, so a match can require its values to come from the
	// same record rather than any two records. Omitted, and false, for an
	// index built before linking or too large to link: matching then falls
	// back to "any two indexed values on a line". An agent that predates the
	// field ignores it and matches exactly as it always did -- every value
	// token is still in the filter.
	Linked bool `json:"linked,omitempty"`
}

// Builder accumulates tokens and produces an Index.
type Builder struct {
	dataset string
	fields  []string
	salt    []byte

	bits    []byte
	mask    uint64
	hashes  int
	records int
	linked  bool
	row     []string // scratch for AddRow's pair tokens
}

// NewBuilder sizes a filter for the expected number of rows.
//
// Sized up front rather than grown, because a Bloom filter cannot be resized
// without the original tokens -- and we discard those by design. A tenant who
// under-declares gets a higher false-positive rate, which record-level matching
// then has to absorb; NewBuilder leaves headroom for that.
func NewBuilder(dataset string, fields []string, expectedRows int, salt []byte) (*Builder, error) {
	if len(fields) == 0 {
		return nil, ErrNoFields
	}
	if len(fields) > MaxFields {
		return nil, fmt.Errorf("edm: %d fields exceeds the limit of %d", len(fields), MaxFields)
	}
	if len(salt) != SaltBytes {
		return nil, ErrBadSalt
	}
	if expectedRows < 1 {
		expectedRows = 1
	}

	// Linked first: one token per field and one per pair of fields, per row.
	// A pair is only consulted once two values on a line have already hit,
	// so the filter can run at a looser rate than an unlinked one without
	// costing precision: a false record needs two value hits and a pair hit.
	linked := len(fields) >= 2
	var bytes, hashes int
	if linked {
		pairs := len(fields) * (len(fields) - 1) / 2
		bytes, hashes = sizeFilter(expectedRows*(len(fields)+pairs), linkedFalsePositive)
		linked = bytes <= MaxIndexBytes
	}
	if !linked {
		// One token per field per row, plus headroom so an under-declared row
		// count degrades gradually instead of falling off a cliff.
		tokens := expectedRows * len(fields)
		bytes, hashes = sizeFilter(tokens, 0.001)
		if bytes > MaxIndexBytes {
			return nil, fmt.Errorf("%w: %d rows x %d fields needs %d bytes, limit is %d",
				ErrTooManyRows, expectedRows, len(fields), bytes, MaxIndexBytes)
		}
	}

	return &Builder{
		dataset: dataset,
		fields:  append([]string(nil), fields...),
		salt:    append([]byte(nil), salt...),
		bits:    make([]byte, bytes),
		mask:    uint64(bytes)*8 - 1,
		hashes:  hashes,
		linked:  linked,
	}, nil
}

// linkedFalsePositive is the filter rate for a linked index. Looser than the
// 0.001 an unlinked one uses, because a linked match needs two value hits and
// a pair hit on the same line, and the looser rate is what lets the pair
// tokens fit inside MaxIndexBytes for the datasets tenants actually upload.
const linkedFalsePositive = 0.01

// pairToken is the filter token for two values from one row. Order-free, so
// the matcher need not know which column each value came from, and separated
// by a byte Normalise never emits, so no pair can collide with a value.
func pairToken(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return a + "\x00" + b
}

// sizeFilter returns a power-of-two byte count and hash count for n tokens at a
// target false-positive rate.
//
// Power of two so membership testing masks instead of dividing: this runs once
// per candidate token in the path of user I/O, and a modulo there is measurable.
func sizeFilter(n int, p float64) (bytes int, hashes int) {
	if n < 1 {
		n = 1
	}
	bits := float64(n) * math.Log(1/p) / (math.Ln2 * math.Ln2)
	need := int(math.Ceil(bits / 8))

	bytes = 1024
	for bytes < need {
		bytes *= 2
	}

	hashes = int(math.Round((float64(bytes) * 8 / float64(n)) * math.Ln2))
	if hashes < 1 {
		hashes = 1
	}
	if hashes > 16 {
		// Past this the cost per lookup outweighs the accuracy, and every one
		// of these runs in the path of a file being written.
		hashes = 16
	}
	return bytes, hashes
}

// AddRow indexes one record. Values are consumed and not retained.
func (b *Builder) AddRow(values []string) {
	b.row = b.row[:0]
	for i, v := range values {
		if i >= len(b.fields) {
			break
		}
		token := Normalise(v)
		if len(token) < MinTokenLength {
			continue
		}
		b.set(token)
		b.row = append(b.row, token)
	}
	if b.linked {
		for i := range b.row {
			for j := i + 1; j < len(b.row); j++ {
				b.set(pairToken(b.row[i], b.row[j]))
			}
		}
	}
	if len(b.row) > 0 {
		b.records++
	}
}

func (b *Builder) set(token string) {
	h1, h2 := hashToken(b.salt, token)
	for i := 0; i < b.hashes; i++ {
		pos := (h1 + uint64(i)*h2) & b.mask
		b.bits[pos>>3] |= 1 << (pos & 7)
	}
}

func (b *Builder) Build() Index {
	return Index{
		Dataset: b.dataset,
		Fields:  b.fields,
		Records: b.records,
		Bits:    b.bits,
		Hashes:  b.hashes,
		Salt:    b.salt,
		Linked:  b.linked,
	}
}

// linkedPair reports whether two values were indexed together in one row.
func (ix *Index) linkedPair(a, b string) bool {
	h1, h2 := hashToken(ix.Salt, pairToken(a, b))
	return ix.contains(h1, h2, uint64(len(ix.Bits))*8-1)
}

// Contains reports whether a token was indexed.
//
// False positives are possible and are the whole reason matching is done at
// record level rather than token level: one lucky bit collision is noise, three
// on the same line is a record.
func (ix *Index) Contains(value string) bool {
	if len(ix.Bits) == 0 || ix.Hashes == 0 || len(value) < MinTokenLength {
		return false
	}
	h1, h2 := hashToken(ix.Salt, value)
	return ix.contains(h1, h2, uint64(len(ix.Bits))*8-1)
}

// contains is the hot path, taking hashes the caller already computed.
func (ix *Index) contains(h1, h2, mask uint64) bool {
	for i := 0; i < ix.Hashes; i++ {
		pos := (h1 + uint64(i)*h2) & mask
		if ix.Bits[pos>>3]&(1<<(pos&7)) == 0 {
			return false
		}
	}
	return true
}

// hashToken derives two independent positions from one HMAC.
//
// HMAC rather than a plain hash of salt||token: the salt is a secret, and
// length-extension on a raw SHA-256 prefix is exactly the mistake this
// construction exists to avoid. Two 64-bit halves of one digest give enough
// independence for the double-hashing scheme, at one hash per lookup rather
// than k of them.
func hashToken(salt []byte, token string) (uint64, uint64) {
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(token))
	sum := mac.Sum(nil)
	return binary.LittleEndian.Uint64(sum[0:8]),
		binary.LittleEndian.Uint64(sum[8:16]) | 1 // odd, so the probe sequence covers the filter
}

// Normalise puts a value into the one form both sides agree on.
//
// The same identifier is written a dozen ways between a CRM export and a
// spreadsheet a branch manager built: "9876 543210", "+91-9876543210",
// "Priya  Sharma", "PRIYA SHARMA". Matching them requires deciding on one form,
// and deciding it in one place -- an index built with different rules from the
// matcher is an index that silently matches nothing.
func Normalise(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 0x0900 && r <= 0x097F:
			// Devanagari. Indian customer records carry names in both scripts
			// and dropping them would make half a dataset unmatchable.
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Records is how many rows have been indexed so far. Used by the uploader to
// tell a tenant that their export produced no usable rows -- the difference
// between "50000 rows indexed" and "50000 rows, 0 indexed" is usually a wrong
// delimiter, and a silent success there is a policy that matches nothing.
func (b *Builder) Records() int { return b.records }
