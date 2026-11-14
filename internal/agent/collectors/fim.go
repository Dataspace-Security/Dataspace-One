package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// DefaultFIMInterval. Long enough that a thousand-file fleet costs one hash
// per watched path per device per hour, not per minute; short enough that a
// tampered system file is caught the same business day. The paths this
// watches are chosen to change rarely by design, so noticing within an hour
// rather than within a second is the right trade -- unlike FileCollector,
// which needs a live event stream because ordinary work happens continuously
// on the trees it watches.
const DefaultFIMInterval = time.Hour

// fimEntry is what the baseline remembers about one watched path.
type fimEntry struct {
	Hash string `json:"hash"`
	Size int64  `json:"size"`
	// Deleted is set when the path stopped existing. Kept rather than removed
	// so that if the path reappears, the new content is compared against the
	// last known-good hash -- a file deleted and replaced with a tampered
	// version must still be caught, not silently treated as a fresh baseline.
	Deleted bool `json:"deleted,omitempty"`
}

// FIMCollector watches a small, explicitly configured set of security-critical
// files for change -- a system binary, a hosts file, a driver -- where any
// unexpected change is itself the signal, independent of what the file now
// contains. A tripwire, not a content feed: distinct from FileCollector,
// which reports every write on a much broader tree so the decision loop can
// inspect what moved.
//
// Portable rather than platform-specific. Hashing a file needs nothing an
// operating system does not already give every Go program, unlike watching a
// live stream of filesystem events, which does -- and which is the wrong tool
// here regardless: an interval poll is what a tripwire over paths that change
// rarely by design actually needs.
type FIMCollector struct {
	paths        []string
	baselinePath string
	interval     time.Duration
	actor        func() collector.Actor
}

// NewFIMCollector watches paths, persisting its baseline under dataDir.
// Empty paths is a valid, inert configuration -- the same shape
// NewFileCollector's empty-roots case already has -- for a tenant that has
// not configured anything to watch yet.
func NewFIMCollector(paths []string, dataDir string, interval time.Duration, actor func() collector.Actor) *FIMCollector {
	if actor == nil {
		actor = func() collector.Actor { return collector.Actor{} }
	}
	if interval <= 0 {
		interval = DefaultFIMInterval
	}
	return &FIMCollector{
		paths:        paths,
		baselinePath: filepath.Join(dataDir, "fim-baseline.json"),
		interval:     interval,
		actor:        actor,
	}
}

func (c *FIMCollector) Name() string { return "fim" }

// Run checks every watched path on Options.Interval until ctx ends.
//
// The first check happens immediately, the same reasoning
// software.Reporter's first tick does: a path added to the configuration
// today should have a baseline today, not up to an interval later.
func (c *FIMCollector) Run(ctx context.Context, out chan<- collector.Observation) error {
	if len(c.paths) == 0 {
		<-ctx.Done()
		return nil
	}

	baseline := c.loadBaseline()

	for {
		baseline = c.check(ctx, out, baseline)
		c.saveBaseline(baseline)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(c.interval):
		}
	}
}

// check compares every watched path against baseline and returns the updated
// baseline. Reported at most once per actual change: a file that stays
// changed, or stays deleted, does not alarm again on every subsequent
// interval.
func (c *FIMCollector) check(ctx context.Context, out chan<- collector.Observation, baseline map[string]fimEntry) map[string]fimEntry {
	// Carried forward rather than rebuilt from c.paths alone: a path removed
	// from the configuration keeps its last known state rather than losing
	// the record of it, and a rebuild would make that indistinguishable from
	// a path this collector has never seen.
	next := make(map[string]fimEntry, len(baseline)+len(c.paths))
	for k, v := range baseline {
		next[k] = v
	}

	for _, path := range c.paths {
		if ctx.Err() != nil {
			return next
		}
		c.checkOne(ctx, out, next, path)
	}
	return next
}

func (c *FIMCollector) checkOne(ctx context.Context, out chan<- collector.Observation, next map[string]fimEntry, path string) {
	info, err := os.Stat(path)
	if err != nil {
		prev, seen := next[path]
		if seen && !prev.Deleted {
			collector.Emit(ctx, out, collector.Observation{
				Channel:   collector.ChannelFIM,
				Operation: collector.OpIntegrityDeleted,
				Actor:     c.actor(),
				Object:    collector.Object{Path: path},
			})
			prev.Deleted = true
			next[path] = prev
		}
		// Never seen and still missing: nothing to establish a baseline
		// from and nothing to report. A path that has never existed on this
		// machine is a configuration mistake, not a finding.
		return
	}
	if info.IsDir() {
		return // a directory has no content to hash; watch the file, not the folder
	}

	sum, err := hashFile(path)
	if err != nil {
		return // unreadable this round; try again next interval
	}
	fresh := fimEntry{Hash: sum, Size: info.Size()}

	prev, seen := next[path]
	switch {
	case !seen:
		// First sight establishes the baseline silently. A tripwire that
		// alarms on everything the moment it is installed teaches nobody to
		// look at it.
	case prev.Hash != fresh.Hash:
		// Covers both an ordinary change and a deleted-then-replaced file:
		// prev.Hash is the last known-good hash either way, kept exactly for
		// this comparison.
		collector.Emit(ctx, out, collector.Observation{
			Channel:   collector.ChannelFIM,
			Operation: collector.OpIntegrityChanged,
			Actor:     c.actor(),
			Object:    collector.Object{Path: path, Size: fresh.Size},
		})
	}
	next[path] = fresh
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (c *FIMCollector) loadBaseline() map[string]fimEntry {
	data, err := os.ReadFile(c.baselinePath)
	if err != nil {
		return map[string]fimEntry{}
	}
	var m map[string]fimEntry
	if err := json.Unmarshal(data, &m); err != nil {
		return map[string]fimEntry{}
	}
	return m
}

// saveBaseline persists best-effort. A write failure costs a re-baseline on
// the next restart, which for these paths -- kept intentionally small -- is
// one more silent first-check, not a security gap: what protects the fleet is
// the interval loop running at all, not this file surviving every crash.
func (c *FIMCollector) saveBaseline(m map[string]fimEntry) {
	data, err := json.Marshal(m)
	if err != nil {
		return
	}
	_ = os.WriteFile(c.baselinePath, data, 0o600)
}
