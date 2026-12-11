// Package discovery finds sensitive data at rest.
//
// The collectors see data in motion -- a file written, a copy to a USB stick.
// That is half the question a customer asks. The other half is "where is it
// already", and the answer is usually forty gigabytes of customer exports in
// somebody's Downloads folder that nobody has touched in two years and nobody
// knows about.
//
// # A finding is not an event
//
// An event is a fact about a moment and must survive: if the agent loses one,
// the copy to the USB stick happened and nothing recorded it. A finding is a
// statement about the present -- "this file contains 412 Aadhaar numbers" -- and
// it stays true until the file changes. That difference decides the design:
//
//   - Findings are not spooled. A lost batch is re-derived by the next scan,
//     so paying the encrypted-disk-queue cost for them would buy nothing.
//   - Findings are upserted on (device, path), not appended. The events table
//     would otherwise grow with the size of the filesystem rather than with
//     activity, and incident correlation would fire on every file at rest.
//   - Each scan carries a generation. The server marks anything it did not see
//     this time as gone, so the agent needs no memory of what it found before
//     and a deleted file disappears from the inventory without a delete event.
//
// # Not thrashing the endpoint
//
// A full-disk scan is the single most user-visible thing this product does, and
// the one most likely to get it uninstalled. Everything here is built around
// that: a hard byte-rate ceiling, a pause when the machine is busy, a
// checkpoint so a reboot does not restart the walk, and the same cheap filters
// the decision loop uses so the expensive path is entered as rarely as possible.
package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/fileowner"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/extract"
	"github.com/dataspace-security/dssone/internal/fingerprint"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Budgets.
const (
	// DefaultBytesPerSecond is the read ceiling.
	//
	// Eight megabytes a second gets through a 200 GB laptop in about seven
	// hours, which is an overnight job rather than a week, and is slow enough
	// that a user working on the machine does not notice the disk. The number
	// that matters is not how fast a scan finishes; it is whether anyone files
	// a ticket while it runs.
	DefaultBytesPerSecond = 8 << 20

	// DefaultInterval is how often a full scan starts. Weekly, because data at
	// rest moves slowly and the collectors already catch anything that moves.
	DefaultInterval = 7 * 24 * time.Hour

	// DefaultBatchSize is how many findings are sent at once.
	DefaultBatchSize = 200

	// MaxFileBytes caps one file. Past this, the file is recorded by metadata
	// alone: reading a 4 GB disk image to classify it costs more than the
	// answer is worth, and the rate limiter would spend a whole minute on it.
	MaxFileBytes = 8 << 20

	// MaxDeepFileBytes is how much of a plain file is read in all (DLP-7):
	// past MaxFileBytes the rest is scanned in windows, charged to the same
	// rate limit, so data after the first 8 MB is found.
	MaxDeepFileBytes = 256 << 20

	// checkpointFile holds the resume position.
	checkpointFile = "discovery.json"
)

// skipDirs are never descended into.
//
// Machine-generated trees with no user data in them, plus the agent's own
// state. Scanning a node_modules tree finds nothing and costs hours; scanning
// our own spool classifies our copies of detector results as sensitive data and
// feeds the agent its own output.
var skipDirs = map[string]bool{
	"node_modules": true, ".git": true, ".svn": true, ".hg": true,
	"$recycle.bin": true, "system volume information": true,
	"windows": true, "winsxs": true, "program files": true,
	"program files (x86)": true, "programdata": true,
	"appdata": true, "library": true, "dssone-agent": true, "dataspace": true,
	"__pycache__": true, "vendor": true, ".cache": true,
}

// Publisher sends findings to the control plane.
type Publisher interface {
	PublishFindings(ctx context.Context, batch protocol.FindingBatch) error
}

// BundleSource supplies the current policy, for the exact-match indexes it
// carries. Discovery evaluates no policy -- a file at rest has no destination
// and no verdict -- but "is this one of our customer records" is exactly the
// question an inventory should answer.
type BundleSource interface {
	Bundle() *policy.Bundle
}

// Options configure a scanner.
type Options struct {
	Roots    []string
	DataDir  string
	DeviceID string
	Bundles  BundleSource
	// Detectors returns the detector set to scan with -- the decision
	// loop's, which follows the bundle: built-ins, any vendor content pack,
	// and the organisation's own detectors. Nil uses the built-ins.
	Detectors func() *detection.Registry
	Publisher Publisher
	Log       *slog.Logger

	BytesPerSecond int64
	Interval       time.Duration
	BatchSize      int
	MaxFileBytes   int64
	// MaxDeepFileBytes: see the constant. Negative turns the deep read off.
	MaxDeepFileBytes int64

	// Busy reports whether the machine is in use. The scanner pauses while it
	// returns true. Nil means never busy, which is right for a server and wrong
	// for a laptop.
	Busy func() bool
	// IdlePoll is how often Busy is re-checked while paused. Five seconds in a
	// deployment: a scan resuming a few seconds late costs nothing, and polling
	// a load average in a tight loop would itself be load.
	IdlePoll time.Duration

	// Pace, when set, is called after every file the scanner reads: the
	// agent's CPU duty cycle (internal/agent/throttle.Limiter), which sleeps
	// whenever the agent has used more than its share of a core. The byte
	// rate above bounds the disk; this bounds the processor, which a byte
	// rate does not -- a megabyte of dense identifiers costs far more to
	// classify than a megabyte of prose (PRD Part L: under 15% of one core
	// while scanning).
	Pace func(ctx context.Context)
	// Background, when set, runs each scan pass: the agent passes
	// throttle.RunInBackground, which puts the walk on a thread at the OS's
	// background CPU and I/O priority. Nil runs it on the calling goroutine.
	Background func(fn func())

	// Exclude are directory names or path prefixes this scanner never
	// enters, in addition to the names the agent always skips. A bundle's
	// discovery exclusions are read as well.
	Exclude []string

	// ContentVersion is the agent's version: its built-in detectors are part
	// of what a file's classification depended on, so a new agent version

	// OCR, when paired with EnableDAROCR, enables opt-in offline OCR for
	// images and scanned PDFs during Data-at-Rest discovery scans.
	OCR          *extract.OCR
	EnableDAROCR bool
	// Journal, when set, supplies incremental OS filesystem change events
	// and health status for reconciliation.
	Journal ChangeJournal
	// invalidates the incremental index (index.go).
	ContentVersion string
	// FullRescanEvery is how often a scan ignores the index and reads every
	// file: 0 is DefaultFullRescanEvery, negative turns incremental scanning
	// off (every scan reads everything).
	FullRescanEvery int

	Now func() time.Time
}

// NeedsJournalReconciliation reports whether the configured ChangeJournal
// requires a full reconciliation walk.
func (s *Scanner) NeedsJournalReconciliation() bool {
	if s == nil || s.opt.Journal == nil {
		return false
	}
	return NeedsReconciliation(s.opt.Journal.Health())
}

// Stats are what the heartbeat reports.
type Stats struct {
	ScansCompleted int64
	FilesScanned   int64
	BytesRead      int64
	FindingsSent   int64
	// FilesSkipped counts files an incremental scan did not read because
	// their size and modification time had not changed (index.go).
	FilesSkipped int64
	Errors       int64
	// Running is true while a scan is in progress, so the console can show a
	// device mid-scan rather than one with stale findings.
	Running bool
}

// Scanner walks the endpoint on a schedule.
type Scanner struct {
	opt    Options
	detect *detection.Registry
	limit  *rateLimiter

	scans    atomic.Int64
	files    atomic.Int64
	bytes    atomic.Int64
	findings atomic.Int64
	errors   atomic.Int64
	skipped  atomic.Int64
	running  atomic.Bool
	rules    []string

	// The incremental index (index.go): the previous scan's, to skip by,
	// and the one this scan is building. Touched only by the scan pass.
	prevIdx       *scanIndex
	nextIdx       *scanIndex
	lastIndexSave time.Time
}

func New(opt Options) *Scanner {
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.BytesPerSecond <= 0 {
		opt.BytesPerSecond = DefaultBytesPerSecond
	}
	if opt.Interval <= 0 {
		opt.Interval = DefaultInterval
	}
	if opt.BatchSize <= 0 {
		opt.BatchSize = DefaultBatchSize
	}
	if opt.MaxDeepFileBytes == 0 {
		opt.MaxDeepFileBytes = MaxDeepFileBytes
	}
	if opt.MaxFileBytes <= 0 {
		opt.MaxFileBytes = MaxFileBytes
	}
	if opt.IdlePoll <= 0 {
		opt.IdlePoll = 5 * time.Second
	}
	if opt.FullRescanEvery == 0 {
		opt.FullRescanEvery = DefaultFullRescanEvery
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Scanner{
		opt:    opt,
		detect: detection.Default(),
		limit:  newRateLimiter(opt.BytesPerSecond),
	}
}

func (s *Scanner) Stats() Stats {
	return Stats{
		ScansCompleted: s.scans.Load(),
		FilesScanned:   s.files.Load(),
		BytesRead:      s.bytes.Load(),
		FindingsSent:   s.findings.Load(),
		FilesSkipped:   s.skipped.Load(),
		Errors:         s.errors.Load(),
		Running:        s.running.Load(),
	}
}

// checkpoint is the resume position, persisted between runs.
type checkpoint struct {
	// Generation identifies the scan. The server marks findings from older
	// generations as gone, which is how a deleted file leaves the inventory
	// without the agent remembering it was ever there.
	Generation string `json:"generation"`
	// Root and After are where to resume. A walk is deterministic in name
	// order, so "the root I was in, and the last path I finished" is enough to
	// pick up without rescanning what came before.
	Root    string    `json:"root"`
	After   string    `json:"after"`
	Started time.Time `json:"started"`
	Done    bool      `json:"done"`
}

// Run scans on a schedule until ctx ends.
func (s *Scanner) Run(ctx context.Context) {
	// An unfinished scan resumes immediately; a finished one waits out the
	// interval. A laptop that is rebooted every evening would otherwise never
	// get past the first few directories.
	cp := s.loadCheckpoint()
	if cp.Done {
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.until(cp)):
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}

		cp = s.loadCheckpoint()
		if cp.Done || cp.Generation == "" {
			cp = checkpoint{Generation: newGeneration(), Started: s.opt.Now()}
		}

		if err := s.scan(ctx, &cp); err != nil {
			if ctx.Err() != nil {
				return
			}
			s.errors.Add(1)
			s.opt.Log.Warn("discovery scan stopped", "err", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(s.opt.Interval):
		}
	}
}

func (s *Scanner) until(cp checkpoint) time.Duration {
	elapsed := s.opt.Now().Sub(cp.Started)
	if elapsed >= s.opt.Interval {
		return 0
	}
	return s.opt.Interval - elapsed
}

// ScanOnce runs a single pass, resuming an unfinished one if there is one.
//
// Resuming rather than always starting over, because that is what both callers
// want: a test exercising the checkpoint, and an operator clicking "scan now"
// on a laptop that has been closed every evening for a week.
func (s *Scanner) ScanOnce(ctx context.Context) error {
	cp := s.loadCheckpoint()
	if cp.Done || cp.Generation == "" {
		cp = checkpoint{Generation: newGeneration(), Started: s.opt.Now()}
	}
	return s.scan(ctx, &cp)
}

// scan runs one pass at background priority when the agent asked for it.
func (s *Scanner) scan(ctx context.Context, cp *checkpoint) error {
	if s.opt.Background == nil {
		return s.scanPass(ctx, cp)
	}
	var err error
	s.opt.Background(func() { err = s.scanPass(ctx, cp) })
	return err
}

func (s *Scanner) scanPass(ctx context.Context, cp *checkpoint) error {
	// Once before the first file, so the duty cycle's window opens here and
	// the first file's work is counted against it.
	if s.opt.Pace != nil {
		s.opt.Pace(ctx)
	}
	s.running.Store(true)
	defer s.running.Store(false)
	s.rules = s.exclusionRules()
	s.beginIndex(cp)

	roots := s.opt.Roots
	if len(roots) == 0 {
		roots = defaultRoots()
	}

	batch := make([]protocol.Finding, 0, s.opt.BatchSize)
	resuming := cp.Root != ""

	for _, root := range roots {
		if resuming && root != cp.Root {
			continue // already finished in a previous run
		}
		resuming = false
		cp.Root = root

		err := s.walk(ctx, root, cp, &batch)
		if err != nil {
			// Save where we got to before giving up, so the next run does not
			// start over.
			s.saveIndexProgress(true)
			s.saveCheckpoint(*cp)
			return err
		}
		cp.After = ""
	}

	if len(batch) > 0 {
		if err := s.send(ctx, cp.Generation, batch, true); err != nil {
			s.saveCheckpoint(*cp)
			return err
		}
	} else {
		// An empty final batch still has to be sent: it is what tells the
		// server the generation is complete, and therefore what retires
		// findings for files that have been deleted. Without it a scan that
		// finds nothing leaves the previous inventory standing forever.
		if err := s.send(ctx, cp.Generation, nil, true); err != nil {
			s.saveCheckpoint(*cp)
			return err
		}
	}

	cp.Done = true
	cp.Root, cp.After = "", ""
	s.finishIndex()
	s.saveCheckpoint(*cp)
	s.scans.Add(1)
	return nil
}

func (s *Scanner) walk(ctx context.Context, root string, cp *checkpoint, batch *[]protocol.Finding) error {
	skipped := cp.After

	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			// Permission denied on a system directory is the normal case on a
			// real machine, not an error worth stopping for.
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			if skipDirs[strings.ToLower(d.Name())] || protocol.DiscoveryExcluded(path, d.Name(), s.rules) {
				return fs.SkipDir
			}
			return nil
		}
		if protocol.DiscoveryExcluded(path, d.Name(), s.rules) {
			return nil
		}

		// Resume: skip everything up to and including the last path finished.
		if skipped != "" {
			if path <= skipped {
				return nil
			}
			skipped = ""
		}

		finding, ok, skippedRead := s.inspectIndexed(ctx, path, d)
		cp.After = path
		if skippedRead {
			// Nothing was read, so there is no pacing to do either.
			if ok {
				*batch = append(*batch, finding)
				if len(*batch) >= s.opt.BatchSize {
					if err := s.send(ctx, cp.Generation, *batch, false); err != nil {
						return err
					}
					*batch = make([]protocol.Finding, 0, s.opt.BatchSize)
					s.saveCheckpoint(*cp)
				}
			}
			return nil
		}
		if s.opt.Pace != nil {
			s.opt.Pace(ctx)
		}
		if !ok {
			return nil
		}

		*batch = append(*batch, finding)
		if len(*batch) >= s.opt.BatchSize {
			if err := s.send(ctx, cp.Generation, *batch, false); err != nil {
				return err
			}
			// A fresh slice, not batch[:0]. Reusing the backing array hands
			// the publisher a window onto memory the next batch overwrites --
			// harmless against an HTTP client that serialises immediately, and
			// silent corruption against anything that does not.
			*batch = make([]protocol.Finding, 0, s.opt.BatchSize)
			s.saveCheckpoint(*cp)
		}
		return nil
	})
}

func (s *Scanner) exclusionRules() []string {
	rules := append([]string{}, s.opt.Exclude...)
	if s.opt.Bundles != nil {
		if b := s.opt.Bundles.Bundle(); b != nil {
			rules = append(rules, b.DiscoveryExclusions...)
			// Folders the workspace does not monitor at all (PRD 38) are
			// not scanned at rest either.
			if b.MonitoringExclusions != nil {
				rules = append(rules, b.MonitoringExclusions.Paths...)
			}
		}
	}
	return rules
}

// pauseWhileBusy blocks while the machine is in use.
func (s *Scanner) pauseWhileBusy(ctx context.Context) {
	if s.opt.Busy == nil {
		return
	}
	for s.opt.Busy() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.opt.IdlePoll):
		}
	}
}

// inspectIndexed is inspect behind the incremental index: a file whose size
// and modification time match the previous scan's entry is not read, and its
// earlier finding (if any) is reported again with this scan's time. skipped
// says the read was skipped.
func (s *Scanner) inspectIndexed(ctx context.Context, path string, d fs.DirEntry) (f protocol.Finding, ok, skipped bool) {
	info, err := d.Info()
	if err != nil {
		return protocol.Finding{}, false, false
	}
	if prev, hit := s.unchanged(path, info.Size(), info.ModTime()); hit {
		s.skipped.Add(1)
		s.remember(path, info.Size(), info.ModTime(), prev)
		if prev == nil {
			return protocol.Finding{}, false, true
		}
		again := *prev
		again.ScannedAt = s.opt.Now()
		return again, true, true
	}
	s.pauseWhileBusy(ctx)
	f, ok, settled := s.inspect(ctx, path, info)
	// Only a settled answer is remembered: a file that could not be read
	// this time is tried again next time, not skipped as "nothing there".
	if settled {
		if ok {
			s.remember(path, info.Size(), info.ModTime(), &f)
		} else {
			s.remember(path, info.Size(), info.ModTime(), nil)
		}
	}
	return f, ok, false
}

// inspect classifies one file. settled is false when the file could not be
// read, so its answer is not one to remember.
func (s *Scanner) inspect(ctx context.Context, path string, info fs.FileInfo) (protocol.Finding, bool, bool) {
	if info.Size() == 0 {
		return protocol.Finding{}, false, true
	}
	if skipExtension(path) && !extract.Disguised(path) {
		return protocol.Finding{}, false, true
	}

	s.files.Add(1)

	read := info.Size()
	if read > s.opt.MaxFileBytes {
		read = s.opt.MaxFileBytes
	}
	// The ceiling is charged before the read, not after: waiting for the budget
	// once the bytes are already off the disk would cap the reporting rate and
	// not the I/O rate, which is the thing the user feels.
	s.limit.take(ctx, read)

	content, truncated, err := readBounded(path, s.opt.MaxFileBytes)
	if err != nil {
		return protocol.Finding{}, false, false
	}
	s.bytes.Add(int64(len(content)))
	// A digest of the whole file, for duplicate detection on the server,
	// when the whole file was read; a partial read's digest would call two
	// different large files with the same first 8 MB the same.
	digest := ""
	if !truncated {
		sum := sha256.Sum256([]byte(content))
		digest = hex.EncodeToString(sum[:])
	}

	// A document or an archive is read for its text, as the decision loop
	// does; the macro check still reads the file itself. Images are not:
	// this walk is a disk of files, and OCR stays on the one file an
	// observation already named.
	container := ""
	if x, ok := extract.Text([]byte(content), int(s.opt.MaxFileBytes)); ok {
		if s.opt.EnableDAROCR && s.opt.OCR != nil {
			x, _ = s.opt.OCR.Augment([]byte(content), x, true, int(s.opt.MaxFileBytes), 20*time.Second)
		}
		container, content = content, x.Text
		truncated = truncated || x.Truncated
	} else if imgKind, isImg := extract.ImageKind([]byte(content)); s.opt.EnableDAROCR && s.opt.OCR != nil && isImg {
		if x, ok := s.opt.OCR.Augment([]byte(content), extract.Result{Kind: imgKind}, false, int(s.opt.MaxFileBytes), 20*time.Second); ok {
			container, content = content, x.Text
			truncated = truncated || x.Truncated
		}
	}

	opts := detection.DefaultOptions()
	opts.MaxBytes = int(s.opt.MaxFileBytes)
	opts.Container = container
	detect := s.detect
	if s.opt.Detectors != nil {
		if reg := s.opt.Detectors(); reg != nil {
			detect = reg
		}
	}
	found := detect.Scan(content, opts)
	// DLP-7: read a plain file on past the first window.
	// Only text: a disk image, a video or a database is not read on.
	if truncated && container == "" && s.opt.MaxDeepFileBytes > s.opt.MaxFileBytes &&
		extract.LooksLikeText([]byte(content[:min(len(content), 4096)])) {
		found = s.scanRest(ctx, detect, path, content, opts, found)
		truncated = found.Truncated
	}

	datasets := s.matchDatasets(content)
	if len(datasets) > 0 && found.Label.Rank < detection.Restricted.Rank {
		found.Label = detection.Restricted
	}

	fingerprints := s.matchFingerprints(content)
	if len(fingerprints) > 0 && found.Label.Rank < detection.Restricted.Rank {
		found.Label = detection.Restricted
	}

	// User-applied classification floor, the one case neither detection nor
	// EDM can reach on its own: a file sensitive purely by context, with no
	// regulated identifier and no indexed record in it. Checked before the
	// "nothing interesting" cutoff below, or a floor on an otherwise-ordinary
	// file would be silently dropped from the inventory rather than raising it
	// -- the exact failure this mechanism exists to prevent.
	var customLabels []detection.Label
	var vendorLabels []detection.VendorLabel
	if s.opt.Bundles != nil {
		if b := s.opt.Bundles.Bundle(); b != nil {
			customLabels, vendorLabels = b.Labels, b.VendorLabels
		}
	}
	var userFloored bool
	if floor, ok := detection.LabelFloorIn(customLabels, path); ok && found.Label.Rank < floor.Rank {
		found.Label = floor
		userFloored = true
	}
	// A Purview sensitivity label the tenant has mapped (R8).
	if floor, ok := detection.VendorLabelFloor(vendorLabels, path); ok && found.Label.Rank < floor.Rank {
		found.Label = floor
		userFloored = true
	}

	// Nothing interesting. An inventory of every file on the disk is not an
	// inventory, it is a second filesystem.
	if found.Label.Rank <= detection.Internal.Rank && len(datasets) == 0 && len(fingerprints) == 0 {
		return protocol.Finding{}, false, true
	}

	matches := make([]protocol.MatchSummary, 0, len(found.Counts))
	for detector, count := range found.Counts {
		matches = append(matches, protocol.MatchSummary{
			Detector:   detector,
			Count:      count,
			Confidence: found.Confidence[detector],
		})
	}

	return protocol.Finding{
		Path:         path,
		Size:         info.Size(),
		ModifiedAt:   info.ModTime().UTC(),
		ScannedAt:    s.opt.Now(),
		Label:        found.Label.Name,
		Matches:      matches,
		Datasets:     datasets,
		Fingerprints: fingerprints,
		Truncated:    truncated,
		UserApplied:  userFloored,
		// The owner only for a finding: a name lookup per file of the
		// whole disk would cost more than the scan.
		Owner:  fileowner.Lookup(path),
		SHA256: digest,
	}, true, true
}

// matchDatasets runs the bundle's exact-match indexes, if it has any.
func (s *Scanner) matchDatasets(content string) []protocol.DatasetHit {
	if s.opt.Bundles == nil {
		return nil
	}
	bundle := s.opt.Bundles.Bundle()
	if bundle == nil || len(bundle.Datasets) == 0 {
		return nil
	}

	opt := edm.DefaultMatchOptions()
	opt.MaxBytes = int(s.opt.MaxFileBytes)

	var hits []protocol.DatasetHit
	for i := range bundle.Datasets {
		got := bundle.Datasets[i].Scan(content, opt)
		if !got.Matched {
			continue
		}
		hits = append(hits, protocol.DatasetHit{
			Dataset: got.Dataset, Records: got.Records, Fields: got.Fields,
		})
	}
	return hits
}

// matchFingerprints runs the bundle's document fingerprints over the
// content, the at-rest counterpart of
// internal/agent/decision.Loop.matchFingerprints. Same discipline as
// matchDatasets: nil when the bundle carries none, and the document itself
// never leaves the endpoint -- only counts and a similarity fraction.
func (s *Scanner) matchFingerprints(content string) []protocol.FingerprintHit {
	if s.opt.Bundles == nil {
		return nil
	}
	bundle := s.opt.Bundles.Bundle()
	if bundle == nil || len(bundle.Fingerprints) == 0 {
		return nil
	}

	opt := fingerprint.DefaultOptions()
	opt.MaxBytes = int(s.opt.MaxFileBytes)

	var hits []protocol.FingerprintHit
	for i := range bundle.Fingerprints {
		res := bundle.Fingerprints[i].Scan(content, opt)
		if !res.IsMatch {
			continue
		}
		hits = append(hits, protocol.FingerprintHit{
			Name: res.Name, Matched: res.Matched, Total: res.Total, Similarity: res.Similarity,
		})
	}
	return hits
}

func (s *Scanner) send(ctx context.Context, generation string, batch []protocol.Finding, final bool) error {
	if s.opt.Publisher == nil {
		return nil
	}
	if err := s.opt.Publisher.PublishFindings(ctx, protocol.FindingBatch{
		DeviceID:   s.opt.DeviceID,
		Generation: generation,
		Final:      final,
		SentAt:     s.opt.Now(),
		Findings:   batch,
	}); err != nil {
		return err
	}
	s.findings.Add(int64(len(batch)))
	return nil
}

// --- Checkpoint -----------------------------------------------------------

func (s *Scanner) checkpointPath() string {
	return filepath.Join(s.opt.DataDir, checkpointFile)
}

func (s *Scanner) loadCheckpoint() checkpoint {
	var cp checkpoint
	body, err := os.ReadFile(s.checkpointPath())
	if err != nil {
		return cp
	}
	// A corrupt checkpoint starts a fresh scan rather than failing. The cost is
	// one rescan; the alternative is an agent that never scans again because a
	// file got truncated by a power cut.
	_ = json.Unmarshal(body, &cp)
	return cp
}

func (s *Scanner) saveCheckpoint(cp checkpoint) {
	// The index being built goes with the checkpoint, so a resumed scan
	// keeps what the files before the resume point told it. Throttled: the
	// checkpoint is cheap, a large index is not.
	if !cp.Done {
		s.saveIndexProgress(false)
	}
	body, err := json.Marshal(cp)
	if err != nil {
		return
	}
	tmp := s.checkpointPath() + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		s.opt.Log.Warn("could not write the discovery checkpoint", "err", err)
		return
	}
	// Rename, so a crash mid-write leaves the previous checkpoint rather than a
	// truncated one.
	if err := os.Rename(tmp, s.checkpointPath()); err != nil {
		s.opt.Log.Warn("could not replace the discovery checkpoint", "err", err)
	}
}

// --- Helpers --------------------------------------------------------------

func readBounded(path string, max int64) (content string, truncated bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", false, err
	}
	defer f.Close()

	body, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return "", false, err
	}
	if int64(len(body)) > max {
		return string(body[:max]), true, nil
	}
	return string(body), false, nil
}

// skipExtension mirrors the decision loop's cheap filter: formats with no
// extractable text are not worth opening. ZIP is read (internal/extract);
// gzip, 7z and disk images are not, yet.
var skipExtensions = map[string]bool{
	".exe": true, ".dll": true, ".sys": true, ".msi": true, ".cab": true,
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true, ".ico": true,
	".mp3": true, ".mp4": true, ".avi": true, ".mov": true, ".wav": true,
	".ttf": true, ".otf": true, ".woff": true, ".woff2": true,
	".pyc": true, ".class": true, ".o": true, ".obj": true, ".pdb": true,
	".gz": true, ".7z": true, ".iso": true, ".vmdk": true,
}

func skipExtension(path string) bool {
	return skipExtensions[strings.ToLower(filepath.Ext(path))]
}

func newGeneration() string {
	return time.Now().UTC().Format("20060102T150405.000000000")
}

// scanRest scans a plain file past its first window, charging each window to
// the rate limit (DLP-7). Truncated stays set when the cap or a cancel stopped
// it before the end.
func (s *Scanner) scanRest(ctx context.Context, reg *detection.Registry, path, content string, opts detection.Options, found detection.Result) detection.Result {
	f, err := os.Open(path)
	if err != nil {
		return found
	}
	defer f.Close()
	if _, err := f.Seek(int64(len(content)), io.SeekStart); err != nil {
		return found
	}
	prefix := content[max(0, len(content)-detection.StreamOverlap):]
	cr := &ctxReader{ctx: ctx, r: f}
	res, complete := reg.ScanRest(found, cr, []byte(prefix), opts, detection.StreamOptions{
		Window:   int(s.opt.MaxFileBytes),
		MaxBytes: s.opt.MaxDeepFileBytes - s.opt.MaxFileBytes,
		Charge:   func(n int64) { s.limit.take(ctx, n) },
	}, nil)
	s.bytes.Add(cr.n)
	res.Truncated = !complete
	return res
}

// ctxReader stops a long read when the scan is cancelled, and counts bytes.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
	n   int64
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
