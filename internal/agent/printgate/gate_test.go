package printgate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

type fakeSpooler struct {
	jobs     []Job
	held     map[string]bool
	released []string
	canceled []string
	closed   bool
}

func (f *fakeSpooler) Pending(context.Context) ([]Job, error) {
	var out []Job
	for _, j := range f.jobs {
		if contains(f.released, j.ID) || contains(f.canceled, j.ID) {
			continue
		}
		j.Held = j.Held || f.held[j.ID]
		out = append(out, j)
	}
	return out, nil
}
func (f *fakeSpooler) Hold(_ context.Context, j Job) error {
	if f.held == nil {
		f.held = map[string]bool{}
	}
	f.held[j.ID] = true
	return nil
}
func (f *fakeSpooler) Release(_ context.Context, j Job) error {
	f.released = append(f.released, j.ID)
	return nil
}
func (f *fakeSpooler) Cancel(_ context.Context, j Job) error {
	f.canceled = append(f.canceled, j.ID)
	return nil
}
func (f *fakeSpooler) Wait(context.Context, time.Duration) {}
func (f *fakeSpooler) Close() error                        { f.closed = true; return nil }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func pdfOf(pages int) []byte {
	s := "%PDF-1.4\n"
	for i := 0; i < pages; i++ {
		s += "1 0 obj << /Type /Page /Parent 2 0 R >> endobj\n"
	}
	return []byte(s + "2 0 obj << /Type /Pages /Count 3 >> endobj\n%%EOF\n")
}

// A job is held, read, decided, and released or cancelled; released pages
// count towards the person's day, and the next job sees them.
func TestTheGateHoldsDecidesAndCounts(t *testing.T) {
	sp := &fakeSpooler{jobs: []Job{
		{ID: "1", Queue: "HP-1", User: "priya", Document: "plan.pdf", SpoolPath: "s1"},
		{ID: "2", Queue: "HP-1", User: "priya", Document: "payroll.pdf", SpoolPath: "s2"},
	}}
	var seenToday []int
	var seenContent []string
	g := &Gate{Spooler: sp, Ledger: OpenLedger(""),
		ReadSpool: func(p string, _ int64) ([]byte, error) { return pdfOf(map[string]int{"s1": 3, "s2": 5}[p]), nil },
		Hooks: Hooks{Decide: func(_ context.Context, j Job, content []byte, today int) (Verdict, error) {
			if !j.Held {
				t.Errorf("job %s decided before it was held", j.ID)
			}
			seenToday = append(seenToday, today)
			seenContent = append(seenContent, string(content[:8]))
			if strings.Contains(j.Document, "payroll") {
				return Verdict{Decision: Stop}, nil
			}
			return Verdict{Decision: Print}, nil
		}},
	}
	if err := g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sp.released) != 1 || sp.released[0] != "1" || len(sp.canceled) != 1 || sp.canceled[0] != "2" {
		t.Fatalf("released %v canceled %v", sp.released, sp.canceled)
	}
	if seenToday[0] != 3 || seenToday[1] != 8 {
		t.Fatalf("pages today as decided: %v", seenToday)
	}
	if seenContent[0] != "%PDF-1.4" {
		t.Fatalf("content: %q", seenContent[0])
	}
	if got := g.Ledger.Today("PRIYA", time.Now()); got != 3 {
		t.Fatalf("ledger counted %d; a cancelled job does not count", got)
	}
	// Nothing is decided twice.
	if err := g.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(seenToday) != 2 {
		t.Fatal("a settled job was decided again")
	}
}

// Approval keeps the job held; approved releases it, denied cancels it,
// and nobody answering in time cancels it too.
func TestApprovalHoldsTheJobUntilAnswered(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	answers := map[string]Approval{}
	var settled []string
	sp := &fakeSpooler{jobs: []Job{{ID: "a", Queue: "Q"}, {ID: "b", Queue: "Q"}, {ID: "c", Queue: "Q"}}}
	g := &Gate{Spooler: sp, Now: func() time.Time { return now }, ApprovalTimeout: time.Hour,
		Hooks: Hooks{
			Decide: func(context.Context, Job, []byte, int) (Verdict, error) { return Verdict{Decision: Ask}, nil },
			Ask:    func(j Job) Approval { return answers[j.ID] },
			Settled: func(j Job, a Approval, timedOut bool) {
				settled = append(settled, j.ID+map[bool]string{true: ":timeout", false: ""}[timedOut])
			},
		}}
	ctx := context.Background()
	_ = g.Once(ctx)
	if len(sp.released)+len(sp.canceled) != 0 {
		t.Fatal("an unanswered job left the queue")
	}
	answers["a"], answers["b"] = Approved, Denied
	_ = g.Once(ctx)
	if !contains(sp.released, "a") || !contains(sp.canceled, "b") || contains(sp.canceled, "c") {
		t.Fatalf("released %v canceled %v", sp.released, sp.canceled)
	}
	now = now.Add(2 * time.Hour)
	_ = g.Once(ctx)
	if !contains(sp.canceled, "c") || !contains(settled, "c:timeout") {
		t.Fatalf("a job nobody answered was not cancelled: %v %v", sp.canceled, settled)
	}
}

// A job that cannot be decided prints: DLP fails open.
func TestAnUndecidableJobPrints(t *testing.T) {
	sp := &fakeSpooler{jobs: []Job{{ID: "1", Queue: "Q"}}}
	g := &Gate{Spooler: sp, Hooks: Hooks{Decide: func(context.Context, Job, []byte, int) (Verdict, error) {
		return Verdict{}, context.DeadlineExceeded
	}}}
	_ = g.Once(context.Background())
	if !contains(sp.released, "1") {
		t.Fatal("an undecided job was not released")
	}
}

// A watermark is drawn on a held PostScript spool file before it is
// released, and reported; a PDF is reported unstamped.
func TestTheWatermarkIsDrawnWhereItCanBe(t *testing.T) {
	dir := t.TempDir()
	ps := filepath.Join(dir, "d00001-001")
	pdf := filepath.Join(dir, "d00002-001")
	if err := os.WriteFile(ps, []byte("%!PS-Adobe-3.0\n%%Pages: 2\n(hello) show showpage\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pdf, pdfOf(1), 0o640); err != nil {
		t.Fatal(err)
	}
	stamped := map[string]bool{}
	sp := &fakeSpooler{jobs: []Job{
		{ID: "1", Queue: "Q", SpoolPath: ps, Format: "application/postscript"},
		{ID: "2", Queue: "Q", SpoolPath: pdf, Format: "application/pdf"},
	}}
	g := &Gate{Spooler: sp, Hooks: Hooks{
		Decide: func(_ context.Context, j Job, _ []byte, _ int) (Verdict, error) {
			return Verdict{Decision: Print, Watermark: true, Line: "priya (bank) · LAPTOP-7",
				Record: func(ok bool) { stamped[j.ID] = ok }}, nil
		},
	}}
	_ = g.Once(context.Background())
	if !stamped["1"] || stamped["2"] {
		t.Fatalf("stamped %v", stamped)
	}
	b, _ := os.ReadFile(ps)
	if !strings.Contains(string(b), `(priya \(bank\) - LAPTOP-7) show`) || !strings.HasPrefix(string(b), "%!PS-Adobe-3.0\n") {
		t.Fatalf("stamped file:\n%s", b)
	}
	if fi, _ := os.Stat(ps); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode changed to %v", fi.Mode())
	}
}

func TestCountPages(t *testing.T) {
	for name, c := range map[string]struct {
		data string
		want int
	}{
		"pdf":          {string(pdfOf(4)), 4},
		"ps comment":   {"%!PS-Adobe-3.0\n%%Pages: 7\n", 7},
		"ps markers":   {"%!PS\n%%Page: 1 1\nx\n%%Page: 2 2\n", 2},
		"emf, unknown": {"\x00\x00\x01\x00xxxx", 0},
		"text":         {"hello", 0},
	} {
		if got := CountPages([]byte(c.data)); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}

// An EMF spool file's drawn text is read out of its UTF-16 records.
func TestEMFSpoolTextIsRead(t *testing.T) {
	var b []byte
	b = append(b, 0x00, 0x00, 0x01, 0x00, 0x10, 0, 0, 0)
	for _, r := range utf16.Encode([]rune("PAN ABCPE1234F")) {
		b = append(b, byte(r), byte(r>>8))
	}
	b = append(b, 0x01, 0x00, 0x02, 0x00)
	if got := string(SpoolText(b)); !strings.Contains(got, "PAN ABCPE1234F") {
		t.Fatalf("%q", got)
	}
	pdf := pdfOf(1)
	if string(SpoolText(pdf)) != string(pdf) {
		t.Fatal("a PDF spool file was changed")
	}
}

func TestVirtualQueues(t *testing.T) {
	for _, c := range []struct {
		port, driver string
		want         bool
	}{
		{"PORTPROMPT:", "Microsoft Print To PDF", true},
		{"XPSPort:", "Microsoft XPS Document Writer v4", true},
		{"nul:", "Send to Microsoft OneNote 16 Driver", true},
		{"IP_10.0.0.5", "HP Universal Printing PCL 6", false},
	} {
		if VirtualWindows(c.port, c.driver) != c.want {
			t.Errorf("windows %+v", c)
		}
	}
	if !VirtualCUPS("cups-pdf:/", "Generic CUPS-PDF Printer") || !VirtualCUPS("file:///tmp/out", "") ||
		VirtualCUPS("ipp://printer.local/ipp/print", "HP LaserJet") {
		t.Error("cups")
	}
}

func TestTheProducedFileIsFound(t *testing.T) {
	dir := t.TempDir()
	since := time.Now().Add(-time.Second)
	old := filepath.Join(dir, "old.pdf")
	_ = os.WriteFile(old, []byte("x"), 0o600)
	_ = os.Chtimes(old, since.Add(-time.Hour), since.Add(-time.Hour))
	if err := os.MkdirAll(filepath.Join(dir, "PDF"), 0o700); err != nil {
		t.Fatal(err)
	}
	made := filepath.Join(dir, "PDF", "payroll.pdf")
	_ = os.WriteFile(made, []byte("%PDF-1.4"), 0o600)
	if got := FindOutput([]string{dir}, since, []string{".pdf", ".xps"}); got != made {
		t.Fatalf("found %q", got)
	}
	if got := FindOutput([]string{dir}, time.Now().Add(time.Hour), []string{".pdf"}); got != "" {
		t.Fatalf("found %q for a job not yet printed", got)
	}
}

func TestMarkLine(t *testing.T) {
	at := time.Date(2026, 12, 10, 9, 30, 0, 0, time.UTC)
	if got := MarkLine("priya", "LAPTOP-7", at); got != "priya · LAPTOP-7 · 2026-12-10 09:30 UTC" {
		t.Fatal(got)
	}
	if got := MarkLine("", "", at); got != "2026-12-10 09:30 UTC" {
		t.Fatal(got)
	}
}

func TestTheLedgerKeepsTheDayAcrossARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.json")
	now := time.Now()
	l := OpenLedger(path)
	l.Add("Priya", 12, now)
	if got := OpenLedger(path).Today("priya", now); got != 12 {
		t.Fatalf("after reopening: %d", got)
	}
	if got := OpenLedger(path).Today("priya", now.Add(48*time.Hour)); got != 0 {
		t.Fatalf("a new day: %d", got)
	}
}
