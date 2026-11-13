package corpus

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
)

// Kind says what a document is in the corpus to prove.
type Kind string

const (
	// Positive documents contain real-shaped sensitive data and must be found.
	// A miss here is a data breach the product did not notice.
	Positive Kind = "positive"

	// Negative documents are ordinary working files that look sensitive to a
	// naive matcher. Raising one above INTERNAL is an alert an admin has to
	// dismiss, and enough of those is why DLP deployments end up in monitor
	// mode forever.
	//
	// A negative document may still legitimately contain a detectable thing —
	// a working note naming three colleagues really does contain three email
	// addresses, and finding them is correct. What makes it a negative is that
	// the document is not sensitive, and it must not be labelled as though it
	// were. Its WantCounts record the truth, like every other document's.
	Negative Kind = "negative"

	// Boundary documents sit on a threshold the engine defines — the volume
	// rule, overlap resolution, the negative-context penalty. They exist so a
	// change to a constant cannot pass unnoticed.
	Boundary Kind = "boundary"
)

// Document is one labelled item.
type Document struct {
	Name string
	Kind Kind
	// Note explains what this document is here to catch. It is printed beside
	// failures, because "kyc-record-1 expected 1 aadhaar, got 0" is not enough
	// to act on six months from now.
	Note string
	Text string

	// WantLabel is the classification the engine must resolve to.
	WantLabel detection.Label
	// WantCounts is the expected number of surviving matches per detector.
	// Detectors absent from the map are expected to find nothing.
	WantCounts map[string]int
}

// Corpus is the full labelled set.
type Corpus struct {
	Documents []Document
}

// Build assembles the corpus. Deterministic: same seed, same documents.
func Build() *Corpus {
	g := newGen()
	c := &Corpus{}
	c.Documents = append(c.Documents, positives(g)...)
	c.Documents = append(c.Documents, negatives(g)...)
	c.Documents = append(c.Documents, boundaries(g)...)
	return c
}

/* --- Scoring -------------------------------------------------------------- */

// DetectorMetrics is one detector's confusion counts across the corpus.
//
// Counted per document rather than per span: the expectation format records how
// many matches a document should yield, not where they sit. That is a deliberate
// trade. Span-level expectations would catch "right count, wrong offset", which
// is a failure mode we have never seen, at the cost of a fixture format nobody
// will keep up to date — and a corpus that rots is worse than a coarse one.
type DetectorMetrics struct {
	Detector string
	TP       int
	FP       int
	FN       int
}

func (m DetectorMetrics) Precision() float64 {
	if m.TP+m.FP == 0 {
		return 1
	}
	return float64(m.TP) / float64(m.TP+m.FP)
}

func (m DetectorMetrics) Recall() float64 {
	if m.TP+m.FN == 0 {
		return 1
	}
	return float64(m.TP) / float64(m.TP+m.FN)
}

func (m DetectorMetrics) F1() float64 {
	p, r := m.Precision(), m.Recall()
	if p+r == 0 {
		return 0
	}
	return 2 * p * r / (p + r)
}

// DocumentResult is one document's outcome.
type DocumentResult struct {
	Document  Document
	GotLabel  detection.Label
	GotCounts map[string]int
	// Alerted is true when the document was classified above INTERNAL.
	//
	// Classification, not match count, because that is what an admin actually
	// experiences: policies key on labels, so a document that stays INTERNAL
	// costs nobody anything however many addresses the engine noticed in it.
	// This is the unit the release gate in DETECTION.md §3 is written in.
	Alerted bool
}

// LabelCorrect reports whether classification matched.
func (r DocumentResult) LabelCorrect() bool { return r.GotLabel.Name == r.Document.WantLabel.Name }

// Report is the whole measurement.
type Report struct {
	Options    detection.Options
	Results    []DocumentResult
	ByDetector map[string]DetectorMetrics

	Documents      int
	LabelsCorrect  int
	FalseAlarmDocs int // negative documents classified above INTERNAL
	NegativeDocs   int
	MissedDocs     int // positive documents that stayed at INTERNAL
	PositiveDocs   int
}

// Overall aggregates every detector into a single confusion.
func (r *Report) Overall() DetectorMetrics {
	total := DetectorMetrics{Detector: "all"}
	for _, m := range r.ByDetector {
		total.TP += m.TP
		total.FP += m.FP
		total.FN += m.FN
	}
	return total
}

// LabelAccuracy is the share of documents classified correctly.
func (r *Report) LabelAccuracy() float64 {
	if r.Documents == 0 {
		return 1
	}
	return float64(r.LabelsCorrect) / float64(r.Documents)
}

// FalseAlarmRate is the share of ordinary documents that would raise an alert.
//
// This is the number that decides whether a deployment survives contact with
// real users. Precision is the engineering metric; this is the product one.
func (r *Report) FalseAlarmRate() float64 {
	if r.NegativeDocs == 0 {
		return 0
	}
	return float64(r.FalseAlarmDocs) / float64(r.NegativeDocs)
}

// Score runs the registry over every document and measures it.
func (c *Corpus) Score(reg *detection.Registry, opt detection.Options) *Report {
	rep := &Report{
		Options:    opt,
		ByDetector: map[string]DetectorMetrics{},
		Documents:  len(c.Documents),
	}

	for _, doc := range c.Documents {
		got := reg.Scan(doc.Text, opt)

		result := DocumentResult{
			Document:  doc,
			GotLabel:  got.Label,
			GotCounts: got.Counts,
			Alerted:   got.Label.Rank > detection.Internal.Rank,
		}
		rep.Results = append(rep.Results, result)

		if result.LabelCorrect() {
			rep.LabelsCorrect++
		}

		switch doc.Kind {
		case Negative:
			rep.NegativeDocs++
			if result.Alerted {
				rep.FalseAlarmDocs++
			}
		case Positive:
			rep.PositiveDocs++
			if !result.Alerted {
				rep.MissedDocs++
			}
		}

		// Every detector mentioned by either side, so a detector that fires
		// where nothing was expected is counted rather than silently ignored.
		for _, id := range union(doc.WantCounts, got.Counts) {
			want, have := doc.WantCounts[id], got.Counts[id]
			m := rep.ByDetector[id]
			m.Detector = id
			m.TP += min(want, have)
			m.FP += max(0, have-want)
			m.FN += max(0, want-have)
			rep.ByDetector[id] = m
		}
	}

	return rep
}

func union(a, b map[string]int) []string {
	seen := make(map[string]bool, len(a)+len(b))
	for k := range a {
		seen[k] = true
	}
	for k := range b {
		seen[k] = true
	}
	ids := make([]string, 0, len(seen))
	for k := range seen {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	return ids
}

/* --- Rendering ------------------------------------------------------------ */

// String renders the report as a fixed-width table, for `dssonectl accuracy` and for
// a failing test's output.
func (r *Report) String() string {
	var b strings.Builder

	fmt.Fprintf(&b, "Detection accuracy — %d documents (%d positive, %d negative), min confidence %.2f\n\n",
		r.Documents, r.PositiveDocs, r.NegativeDocs, r.Options.MinConfidence)

	fmt.Fprintf(&b, "%-18s %7s %6s %6s %11s %8s %7s\n",
		"DETECTOR", "TP", "FP", "FN", "PRECISION", "RECALL", "F1")
	fmt.Fprintf(&b, "%s\n", strings.Repeat("-", 68))

	ids := make([]string, 0, len(r.ByDetector))
	for id := range r.ByDetector {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	for _, id := range ids {
		m := r.ByDetector[id]
		fmt.Fprintf(&b, "%-18s %7d %6d %6d %10.1f%% %7.1f%% %7.3f\n",
			m.Detector, m.TP, m.FP, m.FN, m.Precision()*100, m.Recall()*100, m.F1())
	}

	o := r.Overall()
	fmt.Fprintf(&b, "%s\n", strings.Repeat("-", 68))
	fmt.Fprintf(&b, "%-18s %7d %6d %6d %10.1f%% %7.1f%% %7.3f\n\n",
		"ALL", o.TP, o.FP, o.FN, o.Precision()*100, o.Recall()*100, o.F1())

	fmt.Fprintf(&b, "Classification accuracy   %.1f%% (%d/%d documents)\n",
		r.LabelAccuracy()*100, r.LabelsCorrect, r.Documents)
	fmt.Fprintf(&b, "Ordinary files that alert %.1f%% (%d/%d negative documents)\n",
		r.FalseAlarmRate()*100, r.FalseAlarmDocs, r.NegativeDocs)
	fmt.Fprintf(&b, "Sensitive files missed    %d of %d positive documents\n",
		r.MissedDocs, r.PositiveDocs)

	return b.String()
}

// Failures lists every document whose result did not match its label, with the
// note explaining what it was there to catch.
func (r *Report) Failures() []string {
	var out []string
	for _, res := range r.Results {
		var problems []string

		if !res.LabelCorrect() {
			problems = append(problems, fmt.Sprintf("label %s, want %s",
				res.GotLabel.Name, res.Document.WantLabel.Name))
		}
		for _, id := range union(res.Document.WantCounts, res.GotCounts) {
			want, have := res.Document.WantCounts[id], res.GotCounts[id]
			if want != have {
				problems = append(problems, fmt.Sprintf("%s ×%d, want ×%d", id, have, want))
			}
		}

		if len(problems) > 0 {
			out = append(out, fmt.Sprintf("%s (%s): %s\n    %s",
				res.Document.Name, res.Document.Kind,
				strings.Join(problems, "; "), res.Document.Note))
		}
	}
	return out
}
