package fingerprint

// Result is what a scan against one Index found.
type Result struct {
	Name string
	// Matched is how many of the reference document's distinct shingles were
	// found in the scanned content.
	Matched int
	// Total is Index.Shingles -- the denominator. Carried on the result so a
	// caller does not need the Index in hand to report "matched 40 of 812
	// shingles" to an analyst.
	Total int
	// Similarity is Matched / Total: the fraction of the reference document
	// that was found, not how much of the scanned content matches it. See
	// the package comment.
	Similarity float64
	// IsMatch reports whether Similarity cleared Options.MinSimilarity.
	IsMatch bool
}

// Options tune a scan.
type Options struct {
	// MinSimilarity is the containment fraction required to report a match.
	// Zero means DefaultMinSimilarity.
	MinSimilarity float64
	// MaxBytes caps how much of the scanned content is read. Zero means
	// DefaultMaxBytes; negative means unbounded, for a caller that has
	// already applied its own budget.
	MaxBytes int
}

// DefaultOptions is what internal/agent/decision uses when no policy states
// otherwise.
func DefaultOptions() Options {
	return Options{MinSimilarity: DefaultMinSimilarity, MaxBytes: DefaultMaxBytes}
}

// Scan reports how much of the reference document ix was built from is
// present in text.
//
// Bounded, not exhaustive: once every one of the reference's shingles has
// been found, scanning stops -- Similarity cannot exceed 1.0, and a document
// many times longer than the reference does not cost proportionally more
// once the match is already complete.
func (ix *Index) Scan(text string, opt Options) Result {
	res := Result{Name: ix.Name, Total: ix.Shingles}
	if ix.Shingles == 0 || len(ix.Bits) == 0 {
		return res
	}

	minSim := opt.MinSimilarity
	if minSim <= 0 {
		minSim = DefaultMinSimilarity
	}
	maxBytes := opt.MaxBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxBytes
	}
	if maxBytes > 0 && len(text) > maxBytes {
		text = text[:maxBytes]
	}

	eix := ix.edmIndex()
	ws := words(text)
	seenCap := ix.Shingles
	if seenCap > 4096 {
		seenCap = 4096
	}
	seen := make(map[string]struct{}, seenCap)

	for i := 0; i+Words <= len(ws) && len(seen) < ix.Shingles; i++ {
		shingle := joinWords(ws[i : i+Words])
		if _, dup := seen[shingle]; dup {
			continue
		}
		if eix.Contains(shingle) {
			seen[shingle] = struct{}{}
		}
	}

	res.Matched = len(seen)
	res.Similarity = float64(res.Matched) / float64(res.Total)
	// A copied passage is a match even when it is a small fraction of a
	// long reference. The similarity fraction is unchanged, so a policy
	// that demands most of the document still demands that.
	res.IsMatch = res.Similarity >= minSim || ix.passagesMatch(text)
	return res
}

// joinWords concatenates without a separator -- the same construction
// AddText uses to build a shingle, and Contains hashes whatever string it is
// given with no normalisation of its own, so the two must match exactly.
func joinWords(ws []string) string {
	n := 0
	for _, w := range ws {
		n += len(w)
	}
	b := make([]byte, 0, n)
	for _, w := range ws {
		b = append(b, w...)
	}
	return string(b)
}
