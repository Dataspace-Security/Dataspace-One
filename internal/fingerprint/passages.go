package fingerprint

import "crypto/sha256"

// PassageWords is the length of one verbatim passage. Long enough that a
// shared sentence is not a match, short enough that two copied paragraphs
// are.
const PassageWords = 48

// MaxPassages caps how many passage hashes one index keeps. Past this the
// passages are a uniform sample across the document, including the first
// and the last, so the cap does not keep only the opening pages. The
// document text is still not stored.
const MaxPassages = 2048

// minPassageHits is how many distinct passages must be found. One passage
// is not enough: a single shared clause should not raise a file.
const minPassageHits = 2

// addPassages records exact hashes of non-overlapping passages. Repeated
// passages (a header on every page) are stored once.
func (b *Builder) addPassages(ws []string) {
	if len(b.salt) == 0 {
		return
	}
	for i := 0; i+PassageWords <= len(ws); i += PassageWords {
		sum := hashPassage(b.salt, ws[i:i+PassageWords])
		key := string(sum)
		if b.seen == nil {
			b.seen = make(map[string]struct{})
		}
		if _, ok := b.seen[key]; ok {
			continue
		}
		b.seen[key] = struct{}{}
		b.raw = append(b.raw, sum)
	}
}

// samplePassages keeps every passage up to the cap, or a uniform sample
// that includes both ends when the document is longer.
func samplePassages(raw [][]byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) > MaxPassages {
		sampled := make([][]byte, MaxPassages)
		last := len(raw) - 1
		for i := 0; i < MaxPassages; i++ {
			sampled[i] = raw[i*last/(MaxPassages-1)]
		}
		raw = sampled
	}
	out := make([]byte, 0, len(raw)*sha256.Size)
	for _, sum := range raw {
		out = append(out, sum...)
	}
	return out
}

func hashPassage(salt []byte, ws []string) []byte {
	h := sha256.New()
	_, _ = h.Write(salt)
	_, _ = h.Write([]byte(joinWords(ws)))
	return h.Sum(nil)
}

// passagesMatch reports whether at least two indexed passages occur in text.
// text is already cut to the scan's byte cap.
func (ix *Index) passagesMatch(text string) bool {
	if len(ix.Passages) < minPassageHits*sha256.Size || len(ix.Passages)%sha256.Size != 0 {
		return false
	}
	set := make(map[string]struct{}, len(ix.Passages)/sha256.Size)
	for i := 0; i < len(ix.Passages); i += sha256.Size {
		set[string(ix.Passages[i:i+sha256.Size])] = struct{}{}
	}
	ws := words(text)
	hits := 0
	seen := make(map[string]struct{})
	for i := 0; i+PassageWords <= len(ws); i++ {
		sum := hashPassage(ix.Salt, ws[i:i+PassageWords])
		key := string(sum)
		if _, dup := seen[key]; dup {
			continue
		}
		if _, ok := set[key]; !ok {
			continue
		}
		seen[key] = struct{}{}
		hits++
		if hits >= minPassageHits {
			return true
		}
	}
	return false
}
