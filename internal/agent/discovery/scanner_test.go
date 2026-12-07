package discovery_test

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/discovery"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// recorder captures what a scan published.
type recorder struct {
	mu      sync.Mutex
	batches []protocol.FindingBatch
	fail    error
	// after runs once a batch has been recorded, with the batch count. Lets a
	// test stop a scan at a known point instead of racing a timer.
	after func(n int)
}

func (r *recorder) PublishFindings(_ context.Context, batch protocol.FindingBatch) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail != nil {
		return r.fail
	}
	r.batches = append(r.batches, batch)
	if r.after != nil {
		r.after(len(r.batches))
	}
	return nil
}

func (r *recorder) findings() []protocol.Finding {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []protocol.Finding
	for _, b := range r.batches {
		out = append(out, b.Findings...)
	}
	return out
}

func (r *recorder) paths() []string {
	var out []string
	for _, f := range r.findings() {
		out = append(out, filepath.Base(f.Path))
	}
	return out
}

// synthAadhaar builds a checksum-valid number so the detector actually fires.
func synthAadhaar(t *testing.T) string {
	t.Helper()
	const payload = "23456789012"
	cd, ok := detection.VerhoeffCheckDigit(payload)
	if !ok {
		t.Fatal("could not build a synthetic Aadhaar")
	}
	return payload + string(cd)
}

type tree struct {
	root    string
	dataDir string
	rec     *recorder
}

func newTree(t *testing.T) *tree {
	t.Helper()
	return &tree{root: t.TempDir(), dataDir: t.TempDir(), rec: &recorder{}}
}

func (tr *tree) write(t *testing.T, rel, body string) string {
	t.Helper()
	path := filepath.Join(tr.root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (tr *tree) scanner(t *testing.T, opts ...func(*discovery.Options)) *discovery.Scanner {
	t.Helper()
	opt := discovery.Options{
		Roots:     []string{tr.root},
		DataDir:   tr.dataDir,
		DeviceID:  "dev-1",
		Publisher: tr.rec,
		Log:       slog.New(slog.DiscardHandler),
		// Effectively unlimited, so a test measures the scanner rather than the
		// clock. The limiter has its own tests.
		BytesPerSecond: 1 << 40,
	}
	for _, o := range opts {
		o(&opt)
	}
	return discovery.New(opt)
}

// --- What it finds ---------------------------------------------------------

func TestASensitiveFileAtRestIsFound(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "Documents/customers.csv", "name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n")
	tr.write(t, "Documents/notes.txt", "Remember to book the meeting room.\n")

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	found := tr.rec.findings()
	if len(found) != 1 {
		t.Fatalf("got %d findings (%v), want only the sensitive file", len(found), tr.rec.paths())
	}
	if filepath.Base(found[0].Path) != "customers.csv" {
		t.Errorf("found %q", found[0].Path)
	}
	if found[0].Label != "RESTRICTED" {
		t.Errorf("label = %q, want RESTRICTED", found[0].Label)
	}
	if found[0].Size == 0 || found[0].ModifiedAt.IsZero() {
		t.Errorf("finding carries no size or timestamp: %+v", found[0])
	}
	if len(found[0].Matches) == 0 {
		t.Error("finding carries no detector summary, so the console cannot say what is in it")
	}
}

func TestAnExcludedDirectoryIsNotScanned(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "exports/customers.csv", "name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n")
	tr.write(t, "Documents/customers.csv", "name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n")
	if err := tr.scanner(t, func(o *discovery.Options) { o.Exclude = []string{"exports"} }).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, p := range tr.rec.paths() {
		if strings.Contains(p, "exports") {
			t.Fatalf("excluded path was scanned: %s", p)
		}
	}
	if len(tr.rec.findings()) != 1 {
		t.Fatalf("findings = %v", tr.rec.paths())
	}
}

// TestOrdinaryFilesAreNotInventoried. An inventory of every file on the disk is
// not an inventory, it is a second filesystem -- and it is the thing that makes
// a data map unreadable on the first real deployment.
func TestOrdinaryFilesAreNotInventoried(t *testing.T) {
	tr := newTree(t)
	for i := 0; i < 40; i++ {
		tr.write(t, fmt.Sprintf("Documents/note-%02d.txt", i),
			"Quarterly planning notes. Nothing sensitive here.\n")
	}

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := tr.rec.findings(); len(got) != 0 {
		t.Errorf("got %d findings for forty ordinary files: %v", len(got), tr.rec.paths())
	}
}

// TestMachineGeneratedTreesAreSkipped. A node_modules tree finds nothing and
// costs hours; the agent's own directory would classify its copies of detector
// results as sensitive data and feed itself.
func TestMachineGeneratedTreesAreSkipped(t *testing.T) {
	tr := newTree(t)
	body := "aadhaar: " + synthAadhaar(t) + "\n"

	tr.write(t, "node_modules/pkg/fixture.json", body)
	tr.write(t, ".git/objects/blob", body)
	tr.write(t, "dssone-agent/spool/000001.evt", body)
	tr.write(t, "Documents/real.csv", body)

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	got := tr.rec.paths()
	if len(got) != 1 || got[0] != "real.csv" {
		t.Errorf("scanned %v, want only real.csv", got)
	}
}

func TestUnreadableFormatsAreNotOpened(t *testing.T) {
	tr := newTree(t)
	body := "aadhaar: " + synthAadhaar(t) + "\n"

	// The detector would match the bytes; the extension and the file's own
	// header (real binary formats) say not to look.
	heads := map[string]string{
		"image.png":     "\x89PNG\r\n\x1a\n",
		"installer.msi": "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
		"archive.7z":    "7z\xbc\xaf\x27\x1c",
		"lib.dll":       "MZ" + strings.Repeat("\x00", 64),
	}
	for name, head := range heads {
		tr.write(t, "Downloads/"+name, head+body)
	}
	tr.write(t, "Downloads/export.csv", body)

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := tr.rec.paths()
	if len(got) != 1 || got[0] != "export.csv" {
		t.Errorf("scanned %v, want only export.csv", got)
	}
}

// --- Not thrashing the endpoint -------------------------------------------

// TestTheReadRateIsCapped is the property that decides whether this feature
// gets the product uninstalled. A full-disk scan is the most user-visible thing
// the agent does.
func TestTheReadRateIsCapped(t *testing.T) {
	tr := newTree(t)
	body := strings.Repeat("x", 64<<10) // 64 KB each
	for i := 0; i < 16; i++ {           // 1 MB total
		tr.write(t, fmt.Sprintf("Documents/file-%02d.txt", i), body)
	}

	// 512 KB/s over 1 MB of files: about two seconds, and certainly not
	// instant. The assertion is deliberately loose at the top end -- this is a
	// floor on elapsed time, not a benchmark.
	s := tr.scanner(t, func(o *discovery.Options) { o.BytesPerSecond = 512 << 10 })

	start := time.Now()
	if err := s.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)

	if elapsed < time.Second {
		t.Errorf("scanned 1 MB in %s at a 512 KB/s ceiling; the limiter is not being applied", elapsed)
	}
	if stats := s.Stats(); stats.BytesRead < 1<<20 {
		t.Errorf("read %d bytes, want the whole megabyte", stats.BytesRead)
	}
}

// TestScanningPausesWhileTheMachineIsBusy. The scan is a background job; the
// person using the laptop is not.
func TestScanningPausesWhileTheMachineIsBusy(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "Documents/a.csv", "aadhaar: "+synthAadhaar(t)+"\n")

	var busy atomic.Bool
	busy.Store(true)
	s := tr.scanner(t, func(o *discovery.Options) {
		o.Busy = busy.Load
		o.IdlePoll = 20 * time.Millisecond
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- s.ScanOnce(ctx) }()

	// While busy, nothing should be published.
	time.Sleep(300 * time.Millisecond)
	if got := tr.rec.findings(); len(got) != 0 {
		t.Errorf("scanned %d files while the machine was busy", len(got))
	}

	busy.Store(false)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("the scan did not resume once the machine went idle")
	}
	if got := tr.rec.findings(); len(got) != 1 {
		t.Errorf("got %d findings after resuming, want 1", len(got))
	}
}

// TestALargeFileIsBoundedNotSkipped. Reading a 4 GB disk image to classify it
// costs more than the answer is worth, but pretending it does not exist is
// worse -- an export that happens to be large is exactly what a customer wants
// found.
func TestALargeFileIsBoundedNotSkipped(t *testing.T) {
	tr := newTree(t)
	body := "aadhaar: " + synthAadhaar(t) + "\n" + strings.Repeat("filler line\n", 40_000)
	tr.write(t, "Documents/big.csv", body)

	s := tr.scanner(t, func(o *discovery.Options) { o.MaxFileBytes, o.MaxDeepFileBytes = 8<<10, -1 })
	if err := s.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	found := tr.rec.findings()
	if len(found) != 1 {
		t.Fatalf("got %d findings, want the large file to be reported", len(found))
	}
	if !found[0].Truncated {
		t.Error("the finding does not say it was truncated, so the counts read as a total")
	}
	if got := s.Stats().BytesRead; got > 16<<10 {
		t.Errorf("read %d bytes of a file capped at 8 KB", got)
	}
}

// DLP-7: with the deep read on (the default), data after the first window is
// found and the finding covers the whole file.
func TestDataPastTheFirstWindowIsFound(t *testing.T) {
	tr := newTree(t)
	body := strings.Repeat("filler line\n", 40_000) + "aadhaar: " + synthAadhaar(t) + "\n"
	tr.write(t, "Documents/big.csv", body)

	s := tr.scanner(t, func(o *discovery.Options) { o.MaxFileBytes = 8 << 10 })
	if err := s.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	found := tr.rec.findings()
	if len(found) != 1 || found[0].Label != "RESTRICTED" || found[0].Truncated {
		t.Fatalf("findings = %+v, want one RESTRICTED, not truncated", found)
	}
}

// DLP-7: a CSV renamed to .jpg is scanned.
func TestATextFileWithAnImageNameIsScanned(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "Downloads/holiday.jpg", "aadhaar: "+synthAadhaar(t)+"\n")
	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := tr.rec.paths(); len(got) != 1 || got[0] != "holiday.jpg" {
		t.Fatalf("scanned %v, want holiday.jpg", got)
	}
}

// --- Resuming --------------------------------------------------------------

// TestAnInterruptedScanResumes. A laptop that is closed every evening would
// otherwise never get past the first few directories.
func TestAnInterruptedScanResumes(t *testing.T) {
	tr := newTree(t)
	body := "aadhaar: " + synthAadhaar(t) + "\n"
	for i := 0; i < 10; i++ {
		tr.write(t, fmt.Sprintf("Documents/file-%02d.csv", i), body)
	}

	// Cancel from inside the publisher, so the first pass stops at a known
	// point rather than racing a timer against a scan of ten small files.
	ctx, cancel := context.WithCancel(context.Background())
	tr.rec.after = func(n int) {
		if n == 1 {
			cancel()
		}
	}
	first := tr.scanner(t, func(o *discovery.Options) { o.BatchSize = 3 })
	_ = first.ScanOnce(ctx)
	tr.rec.after = nil

	partial := len(tr.rec.findings())
	if partial == 0 || partial >= 10 {
		t.Fatalf("the first pass reported %d of 10; the test needs a partial scan", partial)
	}

	// A fresh scanner over the same data directory picks up where it left off.
	second := tr.scanner(t, func(o *discovery.Options) { o.BatchSize = 3 })
	if err := second.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	seen := map[string]int{}
	for _, f := range tr.rec.findings() {
		seen[filepath.Base(f.Path)]++
	}
	if len(seen) != 10 {
		t.Errorf("saw %d distinct files across both passes, want 10", len(seen))
	}
}

// TestACorruptCheckpointStartsOver rather than wedging the scanner forever. The
// cost is one rescan; the alternative is an agent that never scans again
// because a file got truncated by a power cut.
func TestACorruptCheckpointStartsOver(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "Documents/a.csv", "aadhaar: "+synthAadhaar(t)+"\n")

	if err := os.WriteFile(filepath.Join(tr.dataDir, "discovery.json"),
		[]byte("{not json at all"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := tr.rec.findings(); len(got) != 1 {
		t.Errorf("got %d findings after a corrupt checkpoint, want 1", len(got))
	}
}

// --- Generations -----------------------------------------------------------

// TestTheFinalBatchIsSentEvenWhenNothingIsFound.
//
// The final batch is what tells the server the generation is complete, and
// therefore what retires findings for files that have since been deleted.
// Without it, a scan that finds nothing leaves the previous inventory standing
// forever -- so the console would keep showing files that are gone.
func TestTheFinalBatchIsSentEvenWhenNothingIsFound(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "Documents/ordinary.txt", "nothing to see\n")

	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	tr.rec.mu.Lock()
	defer tr.rec.mu.Unlock()
	if len(tr.rec.batches) == 0 {
		t.Fatal("a scan that found nothing sent no batch, so the server never learns it finished")
	}
	last := tr.rec.batches[len(tr.rec.batches)-1]
	if !last.Final {
		t.Error("the last batch is not marked final")
	}
	if last.Generation == "" {
		t.Error("the batch carries no generation, so the server cannot retire anything")
	}
}

// TestEveryBatchInAScanSharesAGeneration. Two generations in one scan would
// make the server retire the first half of its own results.
func TestEveryBatchInAScanSharesAGeneration(t *testing.T) {
	tr := newTree(t)
	body := "aadhaar: " + synthAadhaar(t) + "\n"
	for i := 0; i < 7; i++ {
		tr.write(t, fmt.Sprintf("Documents/file-%02d.csv", i), body)
	}

	if err := tr.scanner(t, func(o *discovery.Options) { o.BatchSize = 2 }).
		ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	tr.rec.mu.Lock()
	defer tr.rec.mu.Unlock()
	if len(tr.rec.batches) < 3 {
		t.Fatalf("got %d batches; the test needs several", len(tr.rec.batches))
	}
	first := tr.rec.batches[0].Generation
	for i, b := range tr.rec.batches {
		if b.Generation != first {
			t.Fatalf("batch %d carries generation %q, want %q", i, b.Generation, first)
		}
		if b.Final != (i == len(tr.rec.batches)-1) {
			t.Errorf("batch %d final = %v", i, b.Final)
		}
	}
}

// TestADocumentAtRestIsReadForItsText: a customer list kept as a spreadsheet
// is the commonest form sensitive data takes on a laptop, and as raw bytes
// it is deflated XML no detector can read.
func TestADocumentAtRestIsReadForItsText(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, part := range [][2]string{
		{"[Content_Types].xml", "<Types/>"},
		{"xl/sharedStrings.xml", "<sst><si><t>aadhaar</t></si><si><t>" + synthAadhaar(t) + "</t></si></sst>"},
		{"xl/worksheets/sheet1.xml", `<worksheet><sheetData><row><c t="s"><v>0</v></c></row><row><c t="s"><v>1</v></c></row></sheetData></worksheet>`},
	} {
		f, _ := w.Create(part[0])
		f.Write([]byte(part[1]))
	}
	w.Close()

	tr := newTree(t)
	tr.write(t, "Documents/customers.xlsx", buf.String())
	if err := tr.scanner(t).ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	found := tr.rec.findings()
	if len(found) != 1 || found[0].Label != "RESTRICTED" {
		t.Fatalf("findings %v, want customers.xlsx as RESTRICTED", tr.rec.paths())
	}
}

// The inventory uses the same detector set the live channels do: the
// organisation's own detectors from the bundle find "Project Falcon" files
// at rest as well as in flight.
func TestTheInventoryUsesTheBundlesDetectors(t *testing.T) {
	reg, err := detection.Extend(detection.Extension{Patterns: []detection.PatternSpec{{
		ID: "custom_project_falcon", Keywords: []string{"Project Falcon"},
		Redact: detection.RedactAll, Label: "RESTRICTED",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	tr := newTree(t)
	tr.write(t, "Documents/termsheet.txt", "Draft term sheet for Project Falcon.\n")
	s := tr.scanner(t, func(o *discovery.Options) {
		o.Detectors = func() *detection.Registry { return reg }
	})
	if err := s.ScanOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	found := tr.rec.findings()
	if len(found) != 1 || found[0].Label != "RESTRICTED" {
		t.Fatalf("findings %v, want termsheet.txt as RESTRICTED from the custom detector", tr.rec.paths())
	}
}
