// Package decision turns an observation into a verdict and an event.
//
// This is the pipeline from docs/ARCHITECTURE.md §4, and it runs identically in
// monitor and enforce mode. The verdict is produced either way; what changes is
// whether anything applies it. That is what makes enforcement a matter of
// wiring a shim to an existing decision rather than retrofitting decisions
// later -- see docs/adr/0002-monitor-before-block.md.
package decision

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dlp/internal/agent/collector"
	"github.com/dataspace-security/dlp/internal/detection"
	"github.com/dataspace-security/dlp/internal/policy"
	"github.com/dataspace-security/dlp/internal/protocol"
	"github.com/google/uuid"
)

// Budgets from the latency table in docs/ARCHITECTURE.md §4.
const (
	// DefaultMaxInspectBytes bounds content inspection.
	DefaultMaxInspectBytes = 8 << 20
	// cacheEntries bounds the verdict cache. Small on purpose: the agent's
	// memory ceiling is 250 MB and the cache is the easiest thing to let grow.
	cacheEntries = 4096
)

// skipExtensions are formats with no extractable text worth the read. Checked
// before opening the file, because the cheapest inspection is the one that does
// not happen.
var skipExtensions = map[string]bool{
	".exe": true, ".dll": true, ".sys": true, ".msi": true, ".cab": true,
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true, ".ico": true,
	".mp3": true, ".mp4": true, ".avi": true, ".mov": true, ".wav": true,
	".ttf": true, ".otf": true, ".woff": true, ".woff2": true,
	".pyc": true, ".class": true, ".o": true, ".obj": true, ".pdb": true,
}

// Options configure the loop.
type Options struct {
	MaxInspectBytes int64
	// Enforce reports whether verdicts are applied. In monitor mode the verdict
	// is still computed and recorded.
	Enforce bool
	// AgentVersion is stamped on every event.
	AgentVersion string
	// Hostname and User identify the endpoint when the collector cannot.
	DefaultUser string
	// DeviceID is stamped on events so the server can cross-check it against
	// the certificate. It is not what the server trusts.
	DeviceID string
	Now      func() time.Time
}

// BundleSource supplies the current policy without the loop holding a lock.
type BundleSource interface {
	Bundle() *policy.Bundle
}

// Loop evaluates observations.
type Loop struct {
	opt      Options
	detect   *detection.Registry
	bundles  BundleSource
	cache    *verdictCache
	skipDirs []string
}

func New(bundles BundleSource, opt Options) *Loop {
	if opt.MaxInspectBytes <= 0 {
		opt.MaxInspectBytes = DefaultMaxInspectBytes
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Loop{
		opt:     opt,
		detect:  detection.Default(),
		bundles: bundles,
		cache:   newVerdictCache(cacheEntries),
		// The agent's own directories. Inspecting the spool would classify our
		// own copies of detector results as sensitive data and feed itself.
		skipDirs: []string{"dlp-agent", "Dataspace"},
	}
}

// Version is the agent version stamped on events, exposed so the heartbeat
// reports the same string the events carry.
func (l *Loop) Version() string { return l.opt.AgentVersion }

// Result is what the loop produced.
type Result struct {
	Event protocol.Event
	// Verdict is what policy decided. In monitor mode it is recorded, not
	// applied.
	Verdict policy.Verdict
	// Applied reports whether enforcement acted on the verdict.
	Applied bool
	// Inspected is false when cheap filters skipped content inspection.
	Inspected bool
}

// Evaluate runs the full pipeline for one observation.
func (l *Loop) Evaluate(obs collector.Observation) (Result, error) {
	bundle := l.bundles.Bundle()

	// 1. Cheap filters, before anything is read from disk.
	if l.shouldSkip(obs) {
		return l.result(obs, detection.Result{Label: detection.Internal},
			policy.Decision{Verdict: policy.Allow}, "", false), nil
	}

	// 2. Content, either inline or from the file.
	content, hash, truncated, err := l.read(obs)
	if err != nil {
		// A file that vanished or is locked is ordinary on a live endpoint.
		// Record the metadata rather than dropping the observation: knowing a
		// restricted-looking path went to a USB stick is worth something even
		// when the bytes could not be read.
		return l.result(obs, detection.Result{Label: detection.Internal},
			l.evaluate(bundle, obs, detection.Result{Label: detection.Internal}), "", false), nil
	}

	// 3. Detection and classification.
	opts := detection.DefaultOptions()
	opts.MaxBytes = int(l.opt.MaxInspectBytes)
	found := l.detect.Scan(content, opts)
	found.Truncated = found.Truncated || truncated

	// 4. Policy, with a cache keyed on what actually determines the verdict.
	key := cacheKey{hash: hash, channel: obs.Channel, destination: obs.Destination.Kind}
	if hash != "" && bundle != nil {
		key.bundleVersion = bundle.Version
		if cached, ok := l.cache.get(key); ok {
			return l.result(obs, found, cached, hash, true), nil
		}
	}

	verdict := l.evaluate(bundle, obs, found)
	if hash != "" && bundle != nil {
		l.cache.put(key, verdict)
	}

	return l.result(obs, found, verdict, hash, true), nil
}

// shouldSkip applies the filters that cost nothing.
func (l *Loop) shouldSkip(obs collector.Observation) bool {
	if obs.Object.Path == "" {
		return len(obs.Inline) == 0
	}
	if obs.Operation == collector.OpDelete {
		return true
	}
	if obs.Object.Size == 0 && len(obs.Inline) == 0 {
		return true
	}
	if skipExtensions[strings.ToLower(filepath.Ext(obs.Object.Path))] {
		return true
	}

	// Never inspect our own state.
	path := filepath.ToSlash(obs.Object.Path)
	for _, dir := range l.skipDirs {
		if strings.Contains(path, "/"+dir+"/") {
			return true
		}
	}
	return false
}

// read returns the content to inspect and a hash of it.
func (l *Loop) read(obs collector.Observation) (content, hash string, truncated bool, err error) {
	if len(obs.Inline) > 0 {
		sum := sha256.Sum256(obs.Inline)
		return string(obs.Inline), hex.EncodeToString(sum[:]), false, nil
	}
	if obs.Object.Path == "" {
		return "", "", false, errors.New("decision: nothing to inspect")
	}

	f, err := os.Open(obs.Object.Path)
	if err != nil {
		return "", "", false, err
	}
	defer f.Close()

	// Read at most the budget plus one byte, so truncation is detectable
	// without reading a file that may be gigabytes.
	limited := io.LimitReader(f, l.opt.MaxInspectBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return "", "", false, err
	}

	if int64(len(body)) > l.opt.MaxInspectBytes {
		body = body[:l.opt.MaxInspectBytes]
		truncated = true
	}

	sum := sha256.Sum256(body)
	return string(body), hex.EncodeToString(sum[:]), truncated, nil
}

// evaluate applies the cached bundle.
//
// With no bundle the agent allows and logs. A device that has never received
// policy must not invent one, and it must not block: an agent that fails closed
// on first boot bricks the machine it was installed to protect.
func (l *Loop) evaluate(bundle *policy.Bundle, obs collector.Observation, found detection.Result) policy.Decision {
	if bundle == nil {
		return policy.Decision{Verdict: policy.Log}
	}

	user := obs.Actor.User
	if user == "" {
		user = l.opt.DefaultUser
	}

	return policy.Evaluate(bundle, policy.Input{
		At:         l.opt.Now(),
		Channel:    policy.Channel(obs.Channel),
		Label:      found.Label.Name,
		LabelRank:  found.Label.Rank,
		Counts:     found.Counts,
		Confidence: found.Confidence,
		User:       user,
		DeviceID:   l.opt.DeviceID,
		Process:    obs.Actor.Process,
		Destination: policy.Destination{
			Kind:   obs.Destination.Kind,
			Domain: obs.Destination.Domain,
			Serial: obs.Destination.Serial,
		},
	})
}

// result assembles the event that goes to the spool.
//
// Note what does not go in: no file content, no unredacted match values. Match
// offsets stay on this machine. See docs/ARCHITECTURE.md §5.
func (l *Loop) result(obs collector.Observation, found detection.Result,
	verdict policy.Decision, hash string, inspected bool) Result {

	matches := make([]protocol.MatchSummary, 0, len(found.Counts))
	for detector, count := range found.Counts {
		matches = append(matches, protocol.MatchSummary{
			Detector:   detector,
			Count:      count,
			Confidence: found.Confidence[detector],
		})
	}

	applied := l.opt.Enforce && verdict.Verdict != policy.Allow && verdict.Verdict != policy.Log

	confidence := 0.0
	for _, c := range found.Confidence {
		if c > confidence {
			confidence = c
		}
	}

	return Result{
		Verdict:   verdict.Verdict,
		Applied:   applied,
		Inspected: inspected,
		Event: protocol.Event{
			Schema:     protocol.Schema,
			EventID:    newEventID(),
			DeviceID:   l.opt.DeviceID,
			OccurredAt: obs.OccurredAt.UTC(),
			Channel:    obs.Channel,
			Operation:  obs.Operation,
			Actor: protocol.Actor{
				User:    firstNonEmpty(obs.Actor.User, l.opt.DefaultUser),
				SID:     obs.Actor.SID,
				Process: obs.Actor.Process,
			},
			Object: protocol.Object{
				Path:   obs.Object.Path,
				Size:   obs.Object.Size,
				SHA256: hash,
			},
			Destination: protocol.Destination{
				Kind:   obs.Destination.Kind,
				Serial: obs.Destination.Serial,
				Volume: obs.Destination.Volume,
				Domain: obs.Destination.Domain,
				Path:   obs.Destination.Path,
			},
			Classification: protocol.Classification{
				Label:      found.Label.Name,
				Confidence: confidence,
			},
			Matches: matches,
			Verdict: protocol.VerdictSummary{
				Action:        string(verdict.Verdict),
				PolicyID:      verdict.PolicyID,
				PolicyVersion: verdict.PolicyVersion,
				Enforced:      applied,
			},
			Agent: protocol.AgentInfo{
				Version: l.opt.AgentVersion,
				Mode:    modeOf(l.opt.Enforce),
			},
		},
	}
}

func newEventID() string {
	id, err := uuid.NewV7()
	if err != nil {
		return uuid.NewString()
	}
	return id.String()
}

func modeOf(enforce bool) string {
	if enforce {
		return "enforce"
	}
	return "monitor"
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
