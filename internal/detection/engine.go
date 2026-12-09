package detection

import (
	"sort"
	"strings"
	"sync"
)

// Options bounds a scan. The caps exist because content inspection sits in the
// path of user I/O; see the latency budget in docs/ARCHITECTURE.md §4.
type Options struct {
	// MaxBytes caps how much extracted text is inspected. Beyond this the
	// result is marked Truncated and the event is flagged for async review.
	MaxBytes int
	// MinConfidence drops matches below the threshold before returning.
	MinConfidence float64
	// ContextWindow is how many bytes either side of a match are searched for
	// context terms.
	ContextWindow int
	// IgnoreNegativeContext switches off the test-data rule (negativeContext)
	// for text the user authored themselves -- an AI prompt, a paste, a web
	// upload. In a file, "sample" or "test" beside a card number usually marks
	// a fixture; typed into an assistant, "can you test whether this card
	// works" or "for example, my card is" is how people talk, and the rule
	// turned it into a way to send a real number past an enforcing policy.
	IgnoreNegativeContext bool
	// Container is the original file when text is the text extracted from
	// it (internal/extract): a Word document's words, an archive's members.
	// Detectors that read a file's structure rather than its words -- the
	// macro check -- are given this instead of text. Empty when text is the
	// file itself.
	Container string
}

func DefaultOptions() Options {
	return Options{MaxBytes: 8 << 20, MinConfidence: 0.4, ContextWindow: 50}
}

// negativeContext marks content that looks like sample or test data. Weighted
// heavily: a fixtures file full of valid-looking card numbers is the single most
// common source of false positives in every DLP deployment.
//
// Matched on whole words. "test" as a substring appears in "contest", "latest",
// "greatest", and — on virtually every Indian KYC document — "self-attested",
// any of which would otherwise silently suppress a real detection within fifty
// characters. A false negative caused by an unrelated English word is the worst
// kind of bug this engine can have, because nothing reports it.
var negativeContext = []string{
	"sample", "example", "test", "dummy", "fake", "placeholder",
	"specimen", "lorem ipsum", "do not use", "fixture", "mock",
}

// contextual is implemented by detectors that want proximity scoring.
type contextual interface {
	contextTerms() []string
	// needsEvidence reports whether the detector's shape is too common to
	// report on its own.
	needsEvidence() bool
	// corroborators names the detectors whose presence nearby counts as
	// evidence for this one.
	corroborators() []string
	// selfEvident reports whether this particular match carries enough in its
	// own text to stand without any.
	selfEvident(raw string) bool
	// volumeEligible reports whether a pile of these is evidence of a data set.
	volumeEligible() bool
	// strength ranks the validator, for breaking overlap ties.
	strength() float64
	// cluster is how many matches a document needs before an unevidenced match
	// counts. Zero means none.
	cluster() int
}

func (p *pattern) contextTerms() []string  { return p.context }
func (p *pattern) needsEvidence() bool     { return p.requireEvidence }
func (p *pattern) corroborators() []string { return p.corroboratedBy }
func (p *pattern) strength() float64       { return p.base }
func (p *pattern) cluster() int            { return p.minCluster }

func (p *pattern) selfEvident(raw string) bool {
	return p.evident != nil && p.evident(raw)
}

// volumeEligible is true only for checksum-validated detectors.
//
// The count bump exists to say "this is a list of them, not a mention". That
// reasoning holds for a column of Verhoeff-valid Aadhaar numbers and collapses
// for a column of unvalidated ones: a hundred 13-digit numbers is a log file, a
// metrics dump, or an invoice, and lifting those over the reporting floor was
// by a wide margin the largest single source of false positives in the corpus.
func (p *pattern) volumeEligible() bool { return p.base >= ConfChecksum }

// config is one detector's scoring rules, read once per scan.
type config struct {
	terms         []string
	requires      bool
	corroborators []string
	volume        bool
	base          float64
	cluster       int
	evident       func(string) bool
	// window overrides Options.ContextWindow for this detector, 0 for none.
	window int
}

func configOf(d Detector) config {
	c, ok := d.(contextual)
	if !ok {
		return config{}
	}
	window := 0
	if w, ok := d.(widened); ok {
		window = w.contextWindow()
	}
	return config{
		window:        window,
		terms:         c.contextTerms(),
		requires:      c.needsEvidence(),
		corroborators: c.corroborators(),
		volume:        c.volumeEligible(),
		base:          c.strength(),
		cluster:       c.cluster(),
		evident:       c.selfEvident,
	}
}

// Scan runs the registry over text and returns matches, per-detector counts, and
// a resolved classification label.
// parallelFindBytes: at or above this size the detectors search on two
// goroutines (the agent's two-core budget, Rule 21). Each detector's Find is
// independent and pure, so the matches are the same either way.
const parallelFindBytes = 64 << 10

// findAll runs every detector's Find, in registry order.
func (r *Registry) findAll(text string, opt Options) [][]Match {
	found := make([][]Match, len(r.all))
	find := func(i int) {
		input := text
		if _, structural := r.all[i].(containerReader); structural && opt.Container != "" {
			input = opt.Container
		}
		found[i] = r.all[i].Find(input)
	}
	if len(text) < parallelFindBytes || len(r.all) < 2 {
		for i := range r.all {
			find(i)
		}
		return found
	}
	var wg sync.WaitGroup
	next := make(chan int)
	for w := 0; w < 2; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				find(i)
			}
		}()
	}
	for i := range r.all {
		next <- i
	}
	close(next)
	wg.Wait()
	return found
}

func (r *Registry) Scan(text string, opt Options) Result {
	res := Result{
		Counts:     map[string]int{},
		Confidence: map[string]float64{},
	}
	if opt.MaxBytes > 0 && len(text) > opt.MaxBytes {
		text = text[:opt.MaxBytes]
		res.Truncated = true
	}

	lower := strings.ToLower(text)
	headers := tableHeaders(lower)

	// Round one: every detector scored on its own evidence — the words around a
	// match, its own text, and how many of its kind the document holds.
	//
	// Matches that clear that bar are `established`. Matches whose only problem
	// is that nothing corroborates them yet go to `pending`, because round two
	// may still rescue them, and a match dropped for any other reason is gone.
	var established, pending []Match
	cfgs := make(map[string]config, len(r.all))

	found := r.findAll(text, opt)
	for di, d := range r.all {
		matches := found[di]
		if len(matches) == 0 {
			continue
		}

		cfg := configOf(d)
		cfgs[d.ID()] = cfg

		for i := range matches {
			window := opt.ContextWindow
			if cfg.window > window {
				window = cfg.window
			}
			matches[i].Confidence, matches[i].hasContext =
				scoreContext(lower, matches[i], cfg.terms, window, opt.IgnoreNegativeContext, headers)
			matches[i].strength = cfg.base
		}

		// A document containing many instances of one type is a data set, not
		// a passing mention. Nudge the whole group up -- but only where the
		// matches carry their own proof; see volumeEligible.
		if cfg.volume && len(matches) >= 10 {
			for i := range matches {
				matches[i].Confidence = clamp(matches[i].Confidence + 0.10)
			}
		}

		// Weak checksums need either a label or company of their own kind. One
		// isolated hit that nothing in the document calls an Aadhaar is more
		// likely to be a reference number that got lucky.
		clustered := cfg.cluster == 0 || len(matches) >= cfg.cluster

		for _, m := range matches {
			if !clustered && !m.hasContext {
				continue
			}
			if !cfg.requires || m.hasContext || cfg.evident(text[m.Offset:m.Offset+m.Length]) {
				established = append(established, m)
				continue
			}
			pending = append(pending, m)
		}
	}

	// Round two: corroboration. A match whose own shape is too common to stand
	// alone is reinstated when something independently established sits beside
	// it -- an address next to a phone number, an IFSC next to an account.
	//
	// Only round-one survivors corroborate. A match we have already decided is
	// not real cannot be evidence that something else is, and resolving it this
	// way rather than in detector order means the outcome does not depend on
	// which order builtins() happens to list them in.
	if len(pending) > 0 {
		index := indexByDetector(established)
		for _, m := range pending {
			cfg := cfgs[m.Detector]
			if !nearAny(m, index, cfg.corroborators, opt.ContextWindow) {
				continue
			}
			m.hasCorroboration = true
			m.Confidence = clamp(m.Confidence + 0.20)
			established = append(established, m)
		}
	}

	all := established
	kept := all[:0]
	for _, m := range all {
		if m.Confidence >= opt.MinConfidence {
			kept = append(kept, m)
		}
	}

	res.Matches = resolveOverlaps(kept)
	for _, m := range res.Matches {
		res.Counts[m.Detector]++
		if m.Confidence > res.Confidence[m.Detector] {
			res.Confidence[m.Detector] = m.Confidence
		}
	}

	res.Label = r.labelFor(res)
	return res
}

// labelFor is the detection-derived label of a result: classify, raised by
// any detector that carries its own label.
func (r *Registry) labelFor(res Result) Label {
	label := classify(res)
	for id, n := range res.Counts {
		if n == 0 {
			continue
		}
		if p, ok := r.byID[id].(*pattern); ok && p.label != nil && p.label.Rank > label.Rank {
			label = *p.label
		}
	}
	return label
}

// resolveOverlaps keeps one match per span of text. Detectors are deliberately
// over-eager and their candidate patterns overlap — the first twelve digits of a
// sixteen-digit card number are Aadhaar-shaped, for instance. Reporting both
// would double-count and would occasionally attach the wrong label.
//
// Highest confidence wins, then the stronger validator, then the longer match,
// then the earlier one. Validator strength is in there because confidence ties
// are common — two detectors reaching 0.60 on the same span — and without it the
// winner was decided by the order the detectors happen to be registered in,
// which is arbitrary and silently reclassified whole columns when it changed.
func resolveOverlaps(in []Match) []Match {
	if len(in) < 2 {
		out := make([]Match, len(in))
		copy(out, in)
		return out
	}

	ranked := make([]Match, len(in))
	copy(ranked, in)
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].Confidence != ranked[j].Confidence {
			return ranked[i].Confidence > ranked[j].Confidence
		}
		if ranked[i].strength != ranked[j].strength {
			return ranked[i].strength > ranked[j].strength
		}
		if ranked[i].Length != ranked[j].Length {
			return ranked[i].Length > ranked[j].Length
		}
		return ranked[i].Offset < ranked[j].Offset
	})

	// out is kept sorted by offset. The spans in it never overlap one
	// another, so a candidate can only overlap the kept span that starts just
	// before it or the one that starts at or just after it: two binary-search
	// neighbours instead of a walk over everything kept. The walk made this
	// quadratic in the number of matches, and a spreadsheet column of
	// identifiers has tens of thousands of them -- it was a fifth of the
	// inline decision time on a 256 KB customer file (Part L latency gate,
	// internal/agent/decision/budget_test.go).
	//
	// An empty span overlaps nothing, so it was always kept; it is set aside
	// here so it cannot sit between two real spans and hide an overlap.
	out := make([]Match, 0, len(ranked))
	var empty []Match
	for _, m := range ranked {
		if m.Length <= 0 {
			empty = append(empty, m)
			continue
		}
		i := sort.Search(len(out), func(i int) bool { return out[i].Offset >= m.Offset })
		if i > 0 {
			if k := out[i-1]; m.Offset < k.Offset+k.Length && k.Offset < m.Offset+m.Length {
				continue
			}
		}
		if i < len(out) {
			if k := out[i]; m.Offset < k.Offset+k.Length && k.Offset < m.Offset+m.Length {
				continue
			}
		}
		out = append(out, Match{})
		copy(out[i+1:], out[i:])
		out[i] = m
	}
	if len(empty) > 0 {
		out = append(out, empty...)
		sort.SliceStable(out, func(i, j int) bool { return out[i].Offset < out[j].Offset })
	}
	return out
}

// scoreContext adjusts a match's base confidence using the terms around it, and
// reports whether any positive term was found.
//
// The two windows are deliberately different sizes. A positive term may sit on a
// preceding line — a column heading, a field label above a value — so it is
// searched across the full window. A negative term is a marker on the thing it
// is attached to, so it is searched only within the match's own line. Letting it
// reach across lines meant a documented placeholder suppressed a real credential
// two lines below it, which is a false negative produced by an unrelated line.
func scoreContext(lowerText string, m Match, positive []string, window int, ignoreNegative bool, headers []header) (float64, bool) {
	if window <= 0 {
		window = 50
	}
	start := max(0, m.Offset-window)
	end := min(len(lowerText), m.Offset+m.Length+window)
	around := lowerText[start:end]

	conf := m.Confidence
	found := false
	for _, t := range positive {
		if containsWord(around, t) {
			conf += 0.20
			found = true
			break
		}
	}
	// In a table the label sits once at the top of the column, however far
	// above: a header cell is context for every value beneath it.
	if !found {
		if cell := columnHeader(lowerText, m.Offset, headers); cell != "" {
			for _, t := range positive {
				if containsWord(cell, t) {
					conf += 0.20
					found = true
					break
				}
			}
		}
	}

	if ignoreNegative {
		return clamp(conf), found
	}
	line := lineAround(lowerText, m.Offset, m.Offset+m.Length, window)
	for _, t := range negativeContext {
		if containsWord(line, t) {
			// Negative wins outright rather than netting off against the
			// positive term. A key labelled both "aws access key" and "example"
			// is an example: the marker is the more specific statement.
			return clamp(m.Confidence - 0.40), found
		}
	}
	return clamp(conf), found
}

// indexByDetector groups matches by detector, keeping each group sorted by
// offset so nearAny can binary-search it.
func indexByDetector(matches []Match) map[string][]Match {
	index := map[string][]Match{}
	for _, m := range matches {
		index[m.Detector] = append(index[m.Detector], m)
	}
	for _, group := range index {
		sort.Slice(group, func(i, j int) bool { return group[i].Offset < group[j].Offset })
	}
	return index
}

// nearAny reports whether a match of any named detector lies within window
// characters of m.
//
// The same window as positive context terms, and for the same reason: a
// corroborating match is positive context supplied by another detector instead
// of by a word. Fifty characters reaches along a CSV row and onto the adjacent
// line of a form, which is where the label or the companion identifier actually
// sits.
func nearAny(m Match, index map[string][]Match, names []string, window int) bool {
	if window <= 0 {
		window = 50
	}
	from, to := m.Offset-window, m.Offset+m.Length+window

	for _, name := range names {
		group := index[name]
		// First candidate whose span ends at or after the start of the window.
		i := sort.Search(len(group), func(i int) bool {
			return group[i].Offset+group[i].Length >= from
		})
		if i < len(group) && group[i].Offset <= to {
			return true
		}
	}
	return false
}

// lineAround returns the line the match sits on, capped to window bytes
// either side.
//
// Prose has short lines, so the cap is invisible there: LastIndexByte and
// IndexByte find the real newline long before it. It matters for content
// that is not prose at all — a minified script, a base64 blob, a binary
// file — where a line can run for the length of the document or, as in a
// zip container, contain no newline byte anywhere. Uncapped, "the match's
// own line" for an offset-0 match in such a file was the entire file: a
// negative-context word anywhere in a multi-hundred-KB document, however
// far from the match, silently zeroed its confidence. This is what a
// structural, whole-document match (offset 0, length 0 -- see the Detector
// doc comment) relies on to keep the "context window is a prefix of the
// input" guarantee true rather than aspirational.
func lineAround(text string, from, to, window int) string {
	if window <= 0 {
		window = 50
	}
	lo := max(0, from-window)
	hi := min(len(text), to+window)

	start := lo
	if i := strings.LastIndexByte(text[lo:from], '\n'); i >= 0 {
		start = lo + i + 1
	}
	end := hi
	if i := strings.IndexByte(text[to:hi], '\n'); i >= 0 {
		end = to + i
	}
	return text[start:end]
}

// containsWord reports whether term appears in text delimited by non-word
// characters, so "test" does not match inside "contest" or "self-attested".
//
// Terms may themselves contain spaces ("account no", "do not use"); only the
// outer edges are checked, which is what makes multi-word terms work.
func containsWord(text, term string) bool {
	if term == "" {
		return false
	}
	for i := 0; ; {
		j := strings.Index(text[i:], term)
		if j < 0 {
			return false
		}
		at := i + j
		beforeOK := at == 0 || !isWordByte(text[at-1])
		afterAt := at + len(term)
		afterOK := afterAt == len(text) || !isWordByte(text[afterAt])
		if beforeOK && afterOK {
			return true
		}
		i = at + 1
		if i >= len(text) {
			return false
		}
	}
}

func isWordByte(b byte) bool {
	return b == '_' ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9')
}

// classify resolves detection results to a single label. Deterministic, and it
// takes the highest applicable level; see docs/DETECTION.md §4.
//
// This implements only step 3 (detection-derived) of the four-step resolution.
// Explicit file labels and tenant path rules are applied by the caller, which
// has the file metadata this package deliberately does not see.
func classify(r Result) Label {
	restrictedTypes := []string{"aadhaar", "pan", "payment_card", "gstin", "private_key", "aws_access_key",
		// Government identity numbers.
		"in_passport", "in_voter_id", "in_driving_licence", "us_ssn",
		"nhs_number", "es_nif", "nl_bsn",
		// A health account number identifies a patient's records.
		"abha_number",
		// Live credentials.
		"github_token", "google_api_key", "slack_token", "stripe_live_key", "azure_storage_key", "db_connection_string",
	}
	for _, t := range restrictedTypes {
		if r.Counts[t] >= 1 {
			return Restricted
		}
	}
	// A patient's record number together with a diagnosis is health data
	// about a person: protected health information, not two codes.
	if r.Counts["medical_record_number"] >= 1 && r.Counts["icd10_code"] >= 1 {
		return Restricted
	}
	confidentialTypes := []string{"ifsc", "upi_vpa", "in_bank_account", "jwt",
		"iban", "swift_bic", "micr", "medical_record_number", "icd10_code", "us_npi", "us_dea"}
	for _, t := range confidentialTypes {
		if r.Counts[t] >= 1 {
			return Confidential
		}
	}
	// Volume of ordinary contact data is itself sensitive: one email address is
	// nothing, five hundred is a customer list.
	//
	// At least one address is required, not only the count. A ten-digit number
	// beginning 6-9 is an Indian mobile and is also an air waybill, an order
	// reference, and a metrics counter — nothing in the shape separates them,
	// and a warehouse report full of them is not a customer list. An address has
	// a domain and a local part, so a column of them is contact data whatever
	// the heading says.
	//
	// The cost is a mobile-only list — an SMS campaign export, say — which
	// lands on INTERNAL. That is a real gap, and the remedy is a tenant policy
	// keyed on in_mobile with a min_count, rather than a default that relabels
	// every numeric column in the fleet.
	if r.Counts["email"] >= 1 && r.Counts["email"]+r.Counts["in_mobile"] >= 5 {
		return Confidential
	}
	return Internal
}

func clamp(f float64) float64 {
	if f < 0 {
		return 0
	}
	if f > 1 {
		return 1
	}
	return f
}

// --- table headers ---------------------------------------------------------

// header is a line that looks like the heading row of a table: cells split by
// delim, mostly words rather than figures.
type header struct {
	start, end int
	delim      byte
}

// tableDelims are the separators an export or an extracted spreadsheet uses.
var tableDelims = []byte{'\t', ',', ';', '|'}

// tableHeaders finds the heading rows in text, once per scan. A heading row
// starts a table -- the line above it is not a row of the same shape (same
// separator, same number of cells) -- and reads as words rather than
// figures. A CSV has one at the top; an extracted workbook has one per sheet.
// Data rows are excluded by the first rule however wordy they are.
func tableHeaders(lower string) []header {
	var out []header
	prevDelim, prevCells := byte(0), -1
	for start := 0; start < len(lower); {
		end := strings.IndexByte(lower[start:], '\n')
		if end < 0 {
			end = len(lower)
		} else {
			end += start
		}
		line := lower[start:end]
		d, n := lineDelim(line)
		if n > 0 && (d != prevDelim || n != prevCells) && wordy(line) {
			out = append(out, header{start: start, end: end, delim: d})
		}
		prevDelim, prevCells = d, n
		start = end + 1
	}
	return out
}

// lineDelim is the table separator a line uses most, and how often.
func lineDelim(line string) (byte, int) {
	best, bestN := byte(0), 0
	for _, d := range tableDelims {
		if n := strings.Count(line, string(d)); n > bestN {
			best, bestN = d, n
		}
	}
	return best, bestN
}

// wordy reports whether a line is mostly letters: a heading, not figures.
func wordy(line string) bool {
	letters, digits := 0, 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c >= 'a' && c <= 'z':
			letters++
		case c >= '0' && c <= '9':
			digits++
		}
	}
	return letters > 0 && digits*10 <= letters+digits
}

// columnHeader returns the heading cell above the column offset sits in, or
// "" when offset is not in a table under a heading row with that column.
func columnHeader(lower string, offset int, headers []header) string {
	// The nearest heading row that starts before this line.
	lineStart := strings.LastIndexByte(lower[:offset], '\n') + 1
	i := sort.Search(len(headers), func(i int) bool { return headers[i].start >= lineStart }) - 1
	if i < 0 {
		return ""
	}
	h := headers[i]
	col := strings.Count(lower[lineStart:offset], string(h.delim))
	cells := strings.Split(lower[h.start:h.end], string(h.delim))
	if col >= len(cells) {
		return ""
	}
	return strings.TrimSpace(cells[col])
}

// ConfidenceCeiling is the highest confidence a detector can report: its
// base, plus a context word (+0.20), plus a corroborating match (+0.20) when
// it has corroborators, plus a volume of checksum-valid matches (+0.10) when
// eligible -- the same arithmetic Scan applies, clamped to 1. A policy that
// requires more than this can never fire. ok is false for an unknown id.
func (r *Registry) ConfidenceCeiling(id string) (float64, bool) {
	d, ok := r.byID[id]
	if !ok {
		return 0, false
	}
	cfg := configOf(d)
	if _, contextual := d.(contextual); !contextual {
		return ConfStructural, true // a structural whole-file match, e.g. macros
	}
	c := cfg.base
	if len(cfg.terms) > 0 {
		c += 0.20
	}
	if len(cfg.corroborators) > 0 {
		c += 0.20
	}
	if cfg.volume {
		c += 0.10
	}
	return clamp(c), true
}

// ConfidenceCeilings is ConfidenceCeiling for every detector, for the console.
func (r *Registry) ConfidenceCeilings() map[string]float64 {
	out := make(map[string]float64, len(r.all))
	for _, d := range r.all {
		out[d.ID()], _ = r.ConfidenceCeiling(d.ID())
	}
	return out
}
