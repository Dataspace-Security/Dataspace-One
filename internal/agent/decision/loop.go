// Package decision turns an observation into a verdict and an event.
//
// This is the pipeline from docs/ARCHITECTURE.md §4, and it runs identically in
// monitor and enforce mode. The verdict is produced either way; what changes is
// whether anything applies it. That is what makes enforcement a matter of
// wiring a shim to an existing decision rather than retrofitting decisions
// later -- see docs/adr/0002-monitor-before-block.md.
package decision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/cdr"
	"github.com/dataspace-security/dssone/internal/coaching"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/extract"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// Budgets from the latency table in docs/ARCHITECTURE.md §4.
const (
	// DefaultMaxInspectBytes bounds content inspection.
	DefaultMaxInspectBytes = 8 << 20
	// DefaultDeepInspectBytes and DefaultDeepInspectBudget bound the scan of
	// a plain file past the first window (DLP-7). The budget sits inside the
	// verdict budget (verdict.Budget, 2s); what does not fit stays Truncated.
	DefaultDeepInspectBytes  = 256 << 20
	DefaultDeepInspectBudget = time.Second
	// cacheEntries bounds the verdict cache. Small on purpose: the agent's
	// memory budget is 200 MB (Part L) and the cache is the easiest thing to let grow.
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
	// DeepInspectBytes caps how much of a plain file is read in all,
	// DeepInspectBudget how long the read past the first window may take.
	// Zero takes the defaults; a negative DeepInspectBytes turns it off.
	DeepInspectBytes  int64
	DeepInspectBudget time.Duration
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
	// Log receives the content-pack decisions. Optional; slog.Default otherwise.
	Log *slog.Logger
	// OCR reads text out of images and image-only PDFs when tesseract is on
	// the machine (extract.FindTesseract). Nil leaves them unread, as they
	// always were: images are skipped before they are opened.
	OCR *extract.OCR
	// Grants, when set, is where the loop claims the single-use approved
	// exceptions a decision was waived by (see SingleUseGrants and Settle).
	Grants SingleUseGrants
	// OS is stamped on every event as protocol.Event.OS: AgentOS() on an
	// endpoint. Empty for a loop that is not running on the endpoint the
	// event is about -- the server's mail add-in check -- so the server fills
	// it in from the device record instead of reporting its own OS.
	OS string
	// Zone is the device's time zone for time conditions; nil is time.Local.
	Zone *time.Location
	// Scheduler, when set, isolates Fast Path, DIU/DIM, and DAR OCR lanes.
	Scheduler *PriorityScheduler
}

// SingleUseGrants is the agent's store of approved exceptions, seen from the
// loop: "approve once" must waive exactly one operation, and only one that
// went ahead. internal/agent/exceptions.Store implements it.
//
// A decision claims each grant it was waived by (policy.Decision.GrantsUsed)
// at the moment it is decided, so decisions on other workers no longer see
// it; the caller then settles the Result -- the operation went ahead, and the
// grant is spent, or it did not, and the grant is given back.
type SingleUseGrants interface {
	// Claim takes grantID for one decision. available is false when it is a
	// single-use grant already spent or held by another decision; held is
	// true when this call took a single-use grant.
	Claim(grantID string) (held, available bool)
	// ConsumeOnce spends a claimed single-use grant.
	ConsumeOnce(grantID string) bool
	// Release gives a claimed single-use grant back.
	Release(grantID string)
}

// OCR budgets: a browser upload is waiting on a person's click, a file on
// disk is not.
const (
	ocrInlineBudget = 2 * time.Second
	ocrFileBudget   = 20 * time.Second
)

// BundleSource supplies the current policy without the loop holding a lock.
type BundleSource interface {
	Bundle() *policy.Bundle
}

// FeatureGate reports whether a paid add-on capability is effective for this
// device. policycache.Cache implements it; its FeatureOn fails closed (false)
// when there is no verified bundle, and because the cache only stores verified
// bundles a true already means effective-and-verified.
type FeatureGate interface {
	FeatureOn(product, feature string) bool
}

// featureOn gates a paid add-on inside the decision loop. When the bundle
// source can report feature effectiveness (the real policycache), it is
// authoritative. When it cannot -- a bare BundleSource wired in a test or an
// embedding that predates feature gating -- the add-on defaults ON, so gating
// never silently removes behaviour a caller did not opt into; a tenant that
// should not have the add-on gets a bundle carrying the feature false, which
// the real cache reports here. This keeps the gate an add-on switch, never a
// kill switch for the core path.
func (l *Loop) featureOn(product, feature string) bool {
	if g, ok := l.bundles.(FeatureGate); ok {
		return g.FeatureOn(product, feature)
	}
	return true
}

// Loop evaluates observations.
type Loop struct {
	opt      Options
	detect   *detection.Registry
	bundles  BundleSource
	cache    *verdictCache
	skipDirs []string
	// suppressed is the kill switch. Read on every decision, so it takes
	// effect on the next file rather than the next restart.
	suppressed atomic.Bool
	// content caches the detector set built from the bundle's content pack, so
	// that a regex is compiled when content changes rather than per file.
	content contentHolder
	// disabled caches the detector set with the tenant's switched-off
	// built-ins left out (content.go, detectorsFor).
	disabled disabledHolder
	// serverTime is the latest time the control plane reported, in unix
	// nanoseconds, 0 for none: decisions are never taken earlier (clock.go).
	serverTime atomic.Int64
	// deadlines makes a passed expiry a verdict-cache miss (clock.go).
	deadlines deadlineIndex
	// corr gives the events of one user action one correlation id.
	corr *Correlator
	// ctx is the policy context source and the label tracker (context.go).
	ctx contextState
	// contentPackTokenVal is a stable, compact identifier for the current
	// bundle's content pack. Updated once per detector-set rebuild in
	// content.go; read on every decision via contentPackToken().
	contentPackTokenVal atomic.Pointer[string]
}

// contentPackToken returns a stable, compact identifier for the current
// bundle's content pack. When the detector set has not yet been built for
// this bundle it is computed once from the raw content and cached; after
// that it is a single atomic load, cheap enough to call on every decision.
func (l *Loop) contentPackToken() string {
	if p := l.contentPackTokenVal.Load(); p != nil {
		return *p
	}
	return ""
}

// setContentPackToken updates the cached content-pack token. Called from
// content.go when the detector set is (re)built.
func (l *Loop) setContentPackToken(token string) {
	t := token
	l.contentPackTokenVal.Store(&t)
}

func New(bundles BundleSource, opt Options) *Loop {
	if opt.MaxInspectBytes <= 0 {
		opt.MaxInspectBytes = DefaultMaxInspectBytes
	}
	if opt.DeepInspectBytes == 0 {
		opt.DeepInspectBytes = DefaultDeepInspectBytes
	}
	if opt.DeepInspectBudget <= 0 {
		opt.DeepInspectBudget = DefaultDeepInspectBudget
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Loop{
		opt:     opt,
		detect:  detection.Default(),
		bundles: bundles,
		cache:   newVerdictCache(cacheEntries),
		corr:    NewCorrelator(opt.Now, nil),
		// The agent's own directories. Inspecting the spool would classify our
		// own copies of detector results as sensitive data and feed itself.
		skipDirs: []string{"dssone-agent", "Dataspace"},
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
	// Watermark: a matching policy asked for the operation to be marked
	// (policy.Action.Watermark); the print gate stamps the job where it can.
	Watermark bool
	// Inspected is false when cheap filters skipped content inspection.
	Inspected bool
	// Excluded is true when the operation is outside what the workspace
	// lets the agent watch (policy.MonitoringScope): nothing was read or
	// decided, the verdict is Allow, and Event is empty. Nothing about it
	// may be recorded or sent.
	Excluded bool

	// Message is what the policy author wrote for the user, and NotifyUser is
	// whether they asked for it to be shown.
	//
	// These were authored in the console, validated by the API, compiled into
	// the bundle, signed, distributed, and read by the evaluator -- and then
	// stopped here, because this struct had nowhere to put them. A warn policy
	// therefore behaved exactly like a log policy: the operation proceeded and
	// the user was told nothing, which is the whole of what "warn" is supposed
	// to be.
	Message    string
	NotifyUser bool
	// Reasons are the choices the policy author listed for a Justify prompt
	// (policy.Action.Reasons). Carried for the same reason Message is: the
	// browser host is what asks, and it can only offer what reaches it.
	Reasons []string

	// RedactedContent is obs.Inline with every matched span masked, present
	// only when the matched policy asked for it (Action.RedactContent), the
	// observation carried inline content, and something actually matched.
	// Empty otherwise -- including on a channel that cannot use it, which is
	// every channel but the browser's today. Never built from file content:
	// content already on disk has nowhere synchronous to send a rewritten
	// copy back to.
	RedactedContent string

	// SanitizedContent is obs.Inline with its embedded macros stripped
	// (cdr.Sanitize), present only when the matched policy asked for it
	// (Action.SanitizeAttachment), the observation carried inline content,
	// and cdr.Sanitize actually found and removed something. Nil otherwise
	// -- including when Sanitize errors (a malformed zip fails closed rather
	// than forwarding a partial rewrite) or finds nothing to strip, and
	// including on any channel but browser_upload, the same restriction
	// RedactedContent is already under and for the same reason.
	SanitizedContent []byte

	// Explain is what the person at the keyboard is told about the policy
	// that decided, when one did: see Explanation. Zero when no policy
	// matched.
	Explain Explanation

	// claims are the single-use grants this decision holds (Loop.Settle).
	claims []string
	// enforcing is whether enforcement was live for this decision (not
	// monitor mode, not suppressed): only then did a grant waive anything.
	enforcing bool
}

// HoldsGrants reports whether the result holds single-use grants that the
// caller must settle with Loop.Settle.
func (r Result) HoldsGrants() bool { return len(r.claims) > 0 }

// Settle spends the single-use grants r holds when taken is true -- the
// operation they allowed went ahead -- and gives them back otherwise: it was
// refused, is still waiting on the person, or nobody waited for the answer.
// A grant is never spent by a decision taken in monitor mode or while
// enforcement was suppressed (final review 2, L-3): the operation would
// have gone ahead without it, so it waived nothing, and "approve once" is
// still owed to the operation the person asked about.
// Settle each Result once; a second call finds nothing held. Safe on a
// Result that holds nothing.
func (l *Loop) Settle(r Result, taken bool) {
	if l.opt.Grants == nil {
		return
	}
	taken = taken && r.enforcing
	for _, id := range r.claims {
		if taken {
			l.opt.Grants.ConsumeOnce(id)
			l.log().Info("single-use exception spent", "grant_id", id)
		} else {
			l.opt.Grants.Release(id)
		}
	}
}

// Settler is Settle for r bound once: the first call settles, any later call
// does nothing. Nil when r holds nothing.
func (l *Loop) Settler(r Result) func(taken bool) {
	if !r.HoldsGrants() {
		return nil
	}
	var once sync.Once
	return func(taken bool) { once.Do(func() { l.Settle(r, taken) }) }
}

// Explanation is "why was I stopped, and what now" for the deciding policy
// -- the policy's name, the kinds of data it was about in plain words, the
// administrator's "do this instead" line, and the sanctioned AI tool if the
// rule names one. Only the browser channel has anywhere to show it today;
// USB and file operations on Linux have no prompt on the device at all.
type Explanation struct {
	PolicyID       string
	PolicyName     string
	DataTypes      []string
	Instead        string
	ApprovedAITool string
	// Translations and PolicyLink: the deciding policy's message in other
	// languages and its data-handling policy link.
	Translations map[string]string
	PolicyLink   string
	// Coaching is the short "why this matters" notes the message links to,
	// in English and Hindi, already in the tenant's wording; nil when the
	// tenant switched coaching off or no note fits. See internal/coaching.
	Coaching []coaching.Note
	// NoticeURL is the tenant's published "What DSS ONE records on this
	// device" page, from the bundle; empty when none is published, when the
	// bundle's value is not a safe link (see noticeURL), or when there is
	// no deciding policy to explain.
	NoticeURL string
	// ProductName and BrandColor are the workspace's own branding from the
	// bundle (PRD 15), for the prompt's title line and accent; empty when
	// the workspace set none, and the prompt says "DSS ONE" as before.
	ProductName string
	BrandColor  string

	// detectors are the detector ids DataTypes was named from, in the same
	// order; topics are the coaching notes chosen for this decision before
	// the bundle's settings fill them in.
	detectors []string
	topics    []string
}

// Evaluate runs the full pipeline for one observation.
//
// The bundle is read once, here, and the event says which version decided
// it: the server compares block and warn rates between bundle versions to
// decide whether a rollout is safe to promote, and the device's heartbeat
// version is only the version it holds now, not the one that judged an
// event spooled an hour ago.
func (l *Loop) Evaluate(obs collector.Observation) (Result, error) {
	bundle := l.bundles.Bundle()
	r, err := l.evaluateWith(bundle, obs)
	r.Explain.Coaching = coachingNotes(bundle, r.Explain.topics)
	if r.Explain.PolicyID != "" {
		r.Explain.NoticeURL = noticeURL(bundle)
	}
	r.Explain.ProductName, r.Explain.BrandColor = branding(bundle)
	if bundle != nil {
		r.Event.Agent.BundleVersion = bundle.Version
	}
	return r, err
}

func (l *Loop) evaluateWith(bundle *policy.Bundle, obs collector.Observation) (Result, error) {
	// 0. Outside the monitoring scope (PRD 38): a person's own folder, their
	// bank, their lunch break. Checked before anything else, so the file is
	// not opened, nothing is classified, and the result carries no event --
	// not observed, rather than observed and then not uploaded.
	if bundle != nil && !bundle.MonitoringExclusions.Empty() {
		at := obs.OccurredAt
		if at.IsZero() {
			at = l.opt.Now()
		}
		paths := []string{obs.Object.Path, obs.Destination.Path}
		if excluded, _ := bundle.MonitoringExclusions.Excludes(paths, obs.Destination.Domain, at.Local()); excluded {
			return Result{Verdict: policy.Allow, Excluded: true}, nil
		}
	}

	// 1. Cheap filters, before anything is read from disk.
	if l.shouldSkip(obs) {
		// A file skipped for having nothing worth reading (an .exe, a
		// video) is exactly what a true-type rule is about: "no programs to
		// USB" must see the program. When a policy asks, the first bytes are
		// read -- the type, never the content -- and policy decides on that.
		// Only a skip for the extension: an empty file has no type, and the
		// agent's own state is never read, whatever a policy says.
		if bundle.NamesFile() && obs.Object.Path != "" && obs.Object.Size > 0 &&
			obs.Operation != collector.OpDelete && obs.Operation != collector.OpWrite &&
			len(obs.Inline) == 0 && !l.ownState(obs.Object.Path) {
			if head, ok := readHead(obs.Object.Path); ok {
				obs = withFileType(obs, head)
				obs = enrich(bundle, obs)
				found := detection.Result{Label: detection.Internal}
				d, claims, in := l.evaluate(bundle, obs, found, nil, nil)
				return l.result(obs, found, d, "", false, nil, nil, false).holding(claims).withContext(in), nil
			}
		}
		return l.result(obs, detection.Result{Label: detection.Internal},
			policy.Decision{Verdict: policy.Allow}, "", false, nil, nil, false), nil
	}

	obs = enrich(bundle, obs)

	// FIM reports that a watched file changed, never what it now contains --
	// the signal is the change itself, on a small set of security-critical
	// files where content inspection answers a question nobody asked. Unlike
	// the cheap filters above, this still reaches policy.Evaluate: a tenant
	// configures a real verdict (typically warn, create_incident) on this
	// channel, and the hard-coded Allow above would make that unreachable.
	if obs.Channel == collector.ChannelFIM {
		found := detection.Result{Label: detection.Internal}
		d, claims, in := l.evaluate(bundle, obs, found, nil, nil)
		return l.result(obs, found, d, "", false, nil, nil, false).holding(claims).withContext(in), nil
	}

	// 2. Content, either inline or from the file.
	content, hash, truncated, err := l.read(obs)
	readCut := truncated
	if err != nil {
		// A file that vanished or is locked is ordinary on a live endpoint.
		// Record the metadata rather than dropping the observation: knowing a
		// restricted-looking path went to a USB stick is worth something even
		// when the bytes could not be read.
		d, claims, in := l.evaluate(bundle, obs, detection.Result{Label: detection.Internal}, nil, nil)
		return l.result(obs, detection.Result{Label: detection.Internal},
			d, "", false, nil, nil, false).holding(claims).withContext(in), nil
	}

	// 2-. What the bytes are, before extraction turns a document into its
	// text: the true type and whether the name disguises it (PRD 37).
	obs = withFileType(obs, []byte(content))

	// 2a. A document or an archive is read for its text: a spreadsheet is
	// deflated XML, and scanned as bytes it hides every number in it.
	// Detection, EDM and fingerprints all see the extracted text; the macro
	// check still reads the file itself (Options.Container).
	container := ""
	x, ok := extract.Text([]byte(content), int(l.opt.MaxInspectBytes))
	if imageNotRead(content, obs, truncated) {
		// A cut or oversized image is not a page. OCR of the bytes we have
		// would claim the file was read.
		x, ok = extract.Result{Kind: "image-unread", NotRead: true}, true
	} else if l.opt.OCR.Available() {
		budget := ocrFileBudget
		if len(obs.Inline) > 0 {
			budget = ocrInlineBudget
		}
		if l.opt.Scheduler != nil {
			lane := LaneDIUDIM
			if obs.Channel == "clipboard" || obs.Channel == "screenshot" {
				lane = LaneFastPath
			}
			sctx, scancel := context.WithTimeout(context.Background(), budget)
			if release, err := l.opt.Scheduler.Acquire(sctx, lane); err == nil {
				defer release()
			}
			scancel()
		}
		x, ok = l.opt.OCR.Augment([]byte(content), x, ok, int(l.opt.MaxInspectBytes), budget)
	}

	// 2b. Timeout-to-Hold flag: when OCR exceeded the inline budget the
	// operation is not silently allowed. Detection still runs on whatever
	// extracted text we have, but the verdict is overridden to Pending
	// unless detection found a stricter verdict.
	var ocrTimeoutHold bool
	if ok && (x.Kind == "image-ocr-timeout" || x.Kind == "pdf-ocr-timeout" || x.Kind == "office-ocr-timeout") && len(obs.Inline) > 0 {
		ocrTimeoutHold = true
	}
	// File-budget OCR timeouts are NOT held: the file is not blocking a
	// person waiting on a click, and detection on partial text is valid.

	if ok && x.NotRead {
		content = ""
		truncated = false
	} else if ok {
		container, content = content, x.Text
		truncated = truncated || x.Truncated
	}

	// 3. Detection and classification.
	opts := detection.DefaultOptions()
	opts.MaxBytes = int(l.opt.MaxInspectBytes)
	opts.IgnoreNegativeContext = authoredByUser(obs.Channel)
	opts.Container = container
	// The detector set comes from the bundle, not from the process: a content
	// pack reaches an endpoint the same way a policy does, so a fleet picks up
	// new detection on the next bundle rather than on the next upgrade.
	reg := l.detectorsFor(bundleOr(bundle))
	found := reg.Scan(content, opts)
	found.Truncated = found.Truncated || truncated
	// DLP-7: a plain file longer than the window is read on, so data placed
	// after the first 8 MB is not a way past inspection. A document or an
	// archive (container set) cannot be extracted from a part and stays cut.
	// Only text is read on: a large binary (an image that could not be
	// OCR'd, a disk image, a video) would cost the verdict budget and find
	// nothing.
	if readCut && container == "" && len(obs.Inline) == 0 && l.opt.DeepInspectBytes > l.opt.MaxInspectBytes &&
		extract.LooksLikeText([]byte(content[:min(len(content), 4096)])) {
		found, hash = l.scanRest(reg, obs.Object.Path, content, hash, opts, found)
	}

	// 4. Exact data matching, if the bundle carries any indexes.
	//
	// After detection and before policy, because it answers a different
	// question about the same bytes: not "is this shaped like an identifier"
	// but "is this one of ours". Skipped entirely when no dataset is indexed,
	// so a tenant that does not use the feature pays nothing for it.
	datasets := l.matchDatasets(bundle, content)
	if len(datasets) > 0 {
		// A file containing the tenant's own customer records is restricted by
		// definition, whatever the pattern detectors made of it -- and the
		// fields that make it restricted are frequently ones no detector
		// describes. Raising the label here rather than in the detection engine
		// keeps that package free of any knowledge of tenant data.
		if found.Label.Rank < detection.Restricted.Rank {
			found.Label = detection.Restricted
		}
	}

	// 4a. Document fingerprints, if the bundle carries any. Same placement
	// and the same reasoning as exact data matching just above: a different
	// question about the same bytes, skipped entirely when the tenant has
	// configured no fingerprint.
	fingerprints := l.matchFingerprints(bundle, content)
	if len(fingerprints) > 0 {
		// A file that is one of our own known-sensitive documents, or a
		// verbatim excerpt of one, is restricted by definition -- the same
		// unconditional raise exact data matching gets above, for the same
		// reason: internal/fingerprint has no policy condition to gate this
		// on in v1, so a match here is itself the whole signal.
		if found.Label.Rank < detection.Restricted.Rank {
			found.Label = detection.Restricted
		}
	}

	// 4b. User-applied classification floor, if this file carries one.
	//
	// The one case detection and EDM together cannot reach: a document
	// sensitive purely by context, with no regulated identifier and no
	// indexed record in it for either to find. Raising the label here,
	// after both, keeps this package as ignorant of per-file user metadata
	// as EDM's own raise above keeps it of tenant data -- LabelFloor only
	// reads a sidecar file, it does not decide anything about a file it was
	// not told to.
	var userFloored bool
	if obs.Object.Path != "" {
		var customLabels []detection.Label
		if bundle != nil {
			customLabels = bundle.Labels
		}
		if floor, ok := detection.LabelFloorIn(customLabels, obs.Object.Path); ok && found.Label.Rank < floor.Rank {
			found.Label = floor
			userFloored = true
		}
		// A Purview sensitivity label the tenant has mapped (R8).
		if bundle != nil {
			if floor, ok := detection.VendorLabelFloor(bundle.VendorLabels, obs.Object.Path); ok && found.Label.Rank < floor.Rank {
				found.Label = floor
				userFloored = true
			}
		}
	}

	// 4c. Classification by who or what wrote the file, and the label of the
	// file it is a copy of (PRD 1.4; context.go).
	origin := l.classifyLifecycle(bundle, obs, hash, &found, userFloored)

	// 5. Policy, with a cache keyed on what actually determines the verdict:
	// the content hash, the bundle, and a fingerprint of everything else the
	// evaluator is about to look at. The fingerprint is taken from the very
	// Input that is evaluated, so the key cannot drift out of step with the
	// matchers the way a hand-picked field list did.
	//
	// Layer 2 (OCR) and Layer 3 (classifier) inputs are assembled here so that
	// a change in engine, model, language or ruleset produces a cache miss.
	//
	// contentPackToken is a compact, cached identifier for the current
	// bundle's content pack. It is updated once when the detector set
	// rebuilds (content.go), not hashed on every decision.
	token := l.contentPackToken()
	in := l.input(bundle, obs, found, datasets, fingerprints)
	verdict, claims := l.decide(bundle, in, hash, token)
	if ocrTimeoutHold && !verdict.Verdict.Blocks() && !verdict.Verdict.RequiresApproval() && !verdict.Verdict.RequiresJustification() {
		verdict.Verdict = policy.Pending
		if verdict.Message == "" {
			verdict.Message = "Inspection timed out; transfer held pending review"
		}
	}
	res := l.result(obs, found, verdict, hash, true, datasets, fingerprints, userFloored).holding(claims).withContext(in)
	res.Event.Classification.Source = origin.source
	res.Event.Classification.RuleID = origin.ruleID
	res.Event.Classification.InheritedFrom = origin.inheritedFrom
	if x.NotRead {
		res.Event.Object.DetectedType = extract.ImageNotRead
	} else if ocrTimeoutHold && verdict.Verdict == policy.Pending {
		res.Event.Object.DetectedType = x.Kind
	}
	return res, nil
}

// decide is the policy step: the verdict cache, the evaluator, and the claim
// on every single-use grant the decision was waived by.
//
// The cache is keyed on what actually determines the verdict: the content
// hash, the bundle, and a fingerprint of everything else the evaluator is
// about to look at. Layer 2 (OCR engine/model/language) and Layer 3
// (classifier ruleset version) are folded into the key so changes there
// invalidate cached decisions.
//
// A claim that fails means another decision in flight holds (or has spent)
// that grant since the bundle was read: decide again without it, so one
// "approve once" never waives two operations decided at the same moment.
// Each retry drops at least one grant, so this ends.
func (l *Loop) decide(bundle *policy.Bundle, in policy.Input, hash, contentPackHash string) (policy.Decision, []string) {
	for {
		verdict := l.cachedDecision(bundle, in, hash, contentPackHash)
		held, lost := l.claim(verdict.GrantsUsed)
		if len(lost) == 0 {
			return verdict, held
		}
		for _, id := range held {
			l.opt.Grants.Release(id)
		}
		bundle = bundle.WithoutGrants(lost)
	}
}

func (l *Loop) cachedDecision(bundle *policy.Bundle, in policy.Input, hash, contentPackHash string) policy.Decision {
	ocrEngine := ""
	if l.opt.OCR != nil && l.opt.OCR.Available() {
		ocrEngine = "tesseract"
	}
	contentHash := hashKeyForContent(hash, contentPackHash, ocrEngine)

	key := cacheKey{hash: contentHash, context: in.CacheFingerprint()}
	if hash != "" && bundle != nil {
		key.bundleVersion = bundle.Version
		// Overrides and approved exceptions both lapse on the endpoint's
		// clock without the bundle version moving; either changing is a miss.
		key.overrides = bundle.OverrideEpoch(in)
		if g := bundle.GrantEpoch(in); g != "" {
			key.overrides += "|grants:" + g
		}
		// So does an expiring rule or policy exception.
		if n := l.deadlines.passed(bundle, in.At); n > 0 {
			key.overrides += "|passed:" + strconv.Itoa(n)
		}
		// And a time-of-day condition changes with the clock (PRD 3.2).
		if te := bundle.TimeEpoch(in); te != "" {
			key.overrides += "|time:" + te
		}
		if cached, ok := l.cache.get(key); ok {
			return cached
		}
	}

	verdict := policy.Decision{Verdict: policy.Log}
	if bundle != nil {
		verdict = policy.Evaluate(bundle, in)
	}
	if hash != "" && bundle != nil {
		l.cache.put(key, verdict)
	}
	return verdict
}

// claim takes every grant ids names for this decision. held are the
// single-use ones it now holds; lost are the ones no longer available.
func (l *Loop) claim(ids []string) (held, lost []string) {
	if l.opt.Grants == nil {
		return nil, nil
	}
	for _, id := range ids {
		h, ok := l.opt.Grants.Claim(id)
		if !ok {
			lost = append(lost, id)
			continue
		}
		if h {
			held = append(held, id)
		}
	}
	return held, lost
}

// holding attaches the single-use grants a result holds.
func (r Result) holding(claims []string) Result {
	r.claims = claims
	return r
}

// shouldSkip applies the filters that cost nothing.
func (l *Loop) shouldSkip(obs collector.Observation) bool {
	if obs.Object.Path == "" {
		return len(obs.Inline) == 0
	}
	// OpWrite is a gated open whose intent is putting data onto a removable
	// destination: the file is empty at open time, so the cheap filters below
	// -- which all answer a content question -- cannot answer the question a
	// write rule asks. A policy that blocks writes by operation and
	// destination is the point of intercepting the open, and skipping the
	// observation here would leave that rule dormant on the platform that
	// gates it: a fail-open gap this path must not have. The only filter a
	// write must respect is the agent's own state, which is checked below and
	// kept for writes.
	if obs.Operation == collector.OpWrite {
		path := filepath.ToSlash(obs.Object.Path)
		for _, dir := range l.skipDirs {
			if strings.Contains(path, "/"+dir+"/") {
				return true
			}
		}
		return false
	}
	if obs.Operation == collector.OpDelete {
		return true
	}
	if obs.Object.Size == 0 && len(obs.Inline) == 0 {
		return true
	}
	if skipExtensions[strings.ToLower(filepath.Ext(obs.Object.Path))] &&
		!(l.opt.OCR.Available() && extract.IsImageExtension(obs.Object.Path)) &&
		// DLP-7: the extension is a claim; text or a document behind a
		// .jpg or .exe name is inspected.
		!extract.Disguised(obs.Object.Path) {
		return true
	}

	// Never inspect our own state.
	return l.ownState(obs.Object.Path)
}

// ownState reports whether path is inside the agent's own directories.
func (l *Loop) ownState(path string) bool {
	path = filepath.ToSlash(path)
	for _, dir := range l.skipDirs {
		if strings.Contains(path, "/"+dir+"/") {
			return true
		}
	}
	return false
}

// imageNotRead reports an image the inspection cap or the OCR cap did not
// hold whole. The bytes on hand are not the page, so they are not read.
func imageNotRead(content string, obs collector.Observation, truncated bool) bool {
	data := []byte(content)
	_, magic := extract.ImageKind(data)
	if !magic && !extract.IsImageExtension(obs.Object.Path) {
		return false
	}
	if len(data) > extract.MaxOCRImageBytes || obs.Object.Size > int64(extract.MaxOCRImageBytes) {
		return true
	}
	return truncated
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
func (l *Loop) evaluate(bundle *policy.Bundle, obs collector.Observation, found detection.Result,
	datasets map[string]policy.DatasetHit, fingerprints map[string]policy.FingerprintHit) (policy.Decision, []string, policy.Input) {
	in := l.input(bundle, obs, found, datasets, fingerprints)
	if bundle == nil {
		return policy.Decision{Verdict: policy.Log}, nil, in
	}
	d, claims := l.decide(bundle, in, "", l.contentPackToken())
	return d, claims, in
}

// withContext records on the event the policy context the verdict was
// decided in (PRD 3.2), for the simulator's replay.
func (r Result) withContext(in policy.Input) Result {
	r.Event.Context = eventContext(in)
	return r
}

// input assembles what the evaluator sees.
//
// Separated from evaluate so that the verdict cache can key on this exact value
// rather than on a hand-picked subset of it. A key assembled independently is a
// second, silent definition of "what determines a verdict", and it was wrong:
// see policy.Input.CacheFingerprint.
func (l *Loop) input(bundle *policy.Bundle, obs collector.Observation, found detection.Result,
	datasets map[string]policy.DatasetHit, fingerprints map[string]policy.FingerprintHit) policy.Input {

	user := obs.Actor.User
	if user == "" {
		user = l.opt.DefaultUser
	}

	in := policy.Input{
		// Never earlier than the control plane has vouched for: a clock set
		// back must not revive an expired allow (clock.go).
		At:         l.decisionTime(bundle),
		Channel:    policy.Channel(obs.Channel),
		Operation:  obs.Operation,
		Label:      found.Label.Name,
		LabelRank:  found.Label.Rank,
		Counts:     found.Counts,
		Confidence: found.Confidence,
		User:       user,
		DeviceID:   l.opt.DeviceID,
		// The endpoint is the one place that knows this for certain. Without it
		// `device.os` compared against an empty string, so "apply this rule only
		// on Windows" -- the ordinary way to scope a rule in a mixed fleet --
		// matched nothing at all.
		OS:           runtime.GOOS,
		Process:      obs.Actor.Process,
		MCPProcesses: bundleMCPProcesses(bundle),
		Destination: policy.Destination{
			Kind:   obs.Destination.Kind,
			Domain: obs.Destination.Domain,
			Serial: obs.Destination.Serial,
			// Without these two, a policy naming approved USB vendors or products
			// evaluates against empty strings and never matches -- which is what
			// it did, silently, from the day the selector was added.
			USBVID:     obs.Destination.USBVID,
			USBPID:     obs.Destination.USBPID,
			Account:    obs.Destination.Account,
			Encrypted:  obs.Destination.Encrypted,
			Recipients: obs.Destination.Recipients,
		},
		Datasets:      datasets,
		Fingerprints:  fingerprints,
		SourceDomains: obs.Object.SourceDomains,
		TrueType:      obs.Object.TrueType,
		Disguised:     obs.Object.Disguised,
		Print:         printFacts(obs.Print),
	}
	l.fillContext(bundle, obs, &in)
	return in
}

func printPagesOf(j *collector.PrintJob) int {
	if j == nil {
		return 0
	}
	return j.Pages
}

// printFacts is the print gate's job as the policy selector reads it.
func printFacts(j *collector.PrintJob) policy.PrintFacts {
	if j == nil {
		return policy.PrintFacts{}
	}
	return policy.PrintFacts{Printer: j.Printer, Virtual: j.Virtual, Pages: j.Pages, PagesToday: j.PagesToday}
}

// result assembles the event that goes to the spool.
//
// Note what does not go in: no file content, no unredacted match values, no
// match offsets -- those stay on this machine. See docs/ARCHITECTURE.md §5.
//
// Evidence, when a policy asked for it, is masked values only and is subject to
// the same rule: captureEvidence reads detection.Match.Redacted and never the
// matched text.
func (l *Loop) result(obs collector.Observation, found detection.Result,
	verdict policy.Decision, hash string, inspected bool,
	datasets map[string]policy.DatasetHit, fingerprints map[string]policy.FingerprintHit,
	userFloored bool) Result {

	matches := make([]protocol.MatchSummary, 0, len(found.Counts))
	for detector, count := range found.Counts {
		matches = append(matches, protocol.MatchSummary{
			Detector:   detector,
			Count:      count,
			Confidence: found.Confidence[detector],
		})
	}

	applied := l.opt.Enforce && !l.suppressed.Load() &&
		verdict.Verdict != policy.Allow && verdict.Verdict != policy.Log

	// Enforced means the operation was actually stopped, and the two
	// user-facing verdicts do not stop things the way a block does. Warn never
	// does: it says something and the file goes anyway. Justify stops only when
	// the person at the keyboard declined to give a reason -- if they gave one,
	// the control ran, the data moved, and reporting that as enforced would tell
	// a reviewer the opposite of what happened. Approve is Justify's mirror:
	// it stops unless obs already carries a remote approver's grant for this
	// exact content, set by the agent itself on a later attempt of the same
	// operation -- never by anything the first attempt could assert about
	// itself.
	if obs.MonitorOnly {
		// Nothing on this path can stop it (collector.Observation.MonitorOnly).
		applied = false
	}
	switch verdict.Verdict {
	case policy.Warn:
		applied = false
	case policy.Justify:
		applied = applied && obs.Declined
	case policy.Approve:
		applied = applied && !obs.Approved
	}

	evidence := captureEvidence(verdict.Evidence, found, hash)

	explained := explain(verdict, found, datasets, fingerprints)
	explained.topics = coachingTopics(explained, obs, len(datasets) > 0)

	confidence := 0.0
	for _, c := range found.Confidence {
		if c > confidence {
			confidence = c
		}
	}

	var redactedContent string
	// Not for a document or an archive: the match positions are in its
	// extracted text, and a plain-text "redaction" would replace the file.
	// Nor for an image read by OCR: its matches are in the recognised text.
	_, image := extract.ImageKind(obs.Inline)
	if verdict.RedactContent && len(obs.Inline) > 0 && len(found.Matches) > 0 && !extract.IsContainer(obs.Inline) && !image {
		if obs.Channel == collector.ChannelAIPrompt {
			// A prompt gets typed placeholders, not masks: see redactTyped.
			redactedContent = redactTyped(string(obs.Inline), found.Matches)
		} else {
			redactedContent = redactContent(string(obs.Inline), found.Matches)
		}
	}

	// stripped, not len(found.Matches) > 0, is the gate: cdr.Sanitize's own
	// return says definitively whether it changed anything, which is a more
	// precise signal here than "some detector matched somewhere in the file"
	// -- a document can trip an unrelated detector without carrying a
	// macro, and cdr.Sanitize is what actually knows whether there was a
	// macro part to remove. A Sanitize error (a malformed or oversized zip)
	// leaves sanitizedContent nil rather than forwarding a partial rewrite.
	var sanitizedContent []byte
	if verdict.SanitizeAttachment && len(obs.Inline) > 0 {
		if out, stripped, err := cdr.Sanitize(obs.Inline); err == nil && stripped {
			sanitizedContent = out
		}
	}

	return Result{
		Verdict:          verdict.Verdict,
		Applied:          applied,
		Watermark:        verdict.Watermark,
		enforcing:        l.opt.Enforce && !l.suppressed.Load(),
		Inspected:        inspected,
		Message:          verdict.Message,
		NotifyUser:       verdict.NotifyUser,
		Reasons:          verdict.Reasons,
		RedactedContent:  redactedContent,
		SanitizedContent: sanitizedContent,
		Explain:          explained,
		Event: protocol.Event{
			Schema:     protocol.Schema,
			EventID:    newEventID(),
			DeviceID:   l.opt.DeviceID,
			OccurredAt: obs.OccurredAt.UTC(),
			Channel:    obs.Channel,
			Operation:  obs.Operation,
			// The envelope (PRD 50). Everything a decision reports was seen
			// happening, so it is observed; the correlation id is the user
			// action this observation belongs to (Correlator).
			CorrelationID:   l.corr.For(obs),
			SourceComponent: firstNonEmpty(obs.Source, "decision"),
			OS:              l.opt.OS,
			Provenance:      protocol.ProvenanceObserved,
			Actor: protocol.Actor{
				User:    firstNonEmpty(obs.Actor.User, l.opt.DefaultUser),
				SID:     obs.Actor.SID,
				Process: obs.Actor.Process,
			},
			Object: protocol.Object{
				Path:      obs.Object.Path,
				Size:      obs.Object.Size,
				SHA256:    hash,
				TrueType:  obs.Object.TrueType,
				Disguised: obs.Object.Disguised != nil && *obs.Object.Disguised,
			},
			Destination: protocol.Destination{
				Kind: obs.Destination.Kind,
				// Reported as well as matched on. The endpoint uses the vendor
				// and product to decide; the console and the SIEM need them to
				// say *which* device, and an investigator asking "was it the
				// issued IronKey or something somebody brought in" cannot
				// answer that from a drive letter.
				VID:    obs.Destination.USBVID,
				PID:    obs.Destination.USBPID,
				Serial: obs.Destination.Serial,
				Volume: obs.Destination.Volume,
				Domain: obs.Destination.Domain,
				Path:   obs.Destination.Path,
				// What explain classified the account as, so the console
				// can say "personal Dropbox" rather than "Dropbox".
				Account: obs.Destination.Account,
			},
			Classification: protocol.Classification{
				Label:       found.Label.Name,
				Confidence:  confidence,
				UserApplied: userFloored,
			},
			Matches: matches,
			// Both are wire evidence, counts only: the whole shape the
			// package comments on DatasetHit and FingerprintHit describe.
			// Carried here, not computed here -- datasetHits and
			// fingerprintHits only sort and translate what step 4 and step
			// 4a above already decided.
			Datasets:     datasetHits(datasets),
			Fingerprints: fingerprintHits(fingerprints),
			Verdict: protocol.VerdictSummary{
				Action:        string(verdict.Verdict),
				PolicyID:      verdict.PolicyID,
				PolicyVersion: verdict.PolicyVersion,
				Justification: obs.Justification,
				Declined:      obs.Declined,
				Approved:      obs.Approved,
				Enforced:      applied,
				// The same gates redactedContent/sanitizedContent above were
				// just computed from, not verdict.RedactContent/SanitizeAttachment
				// alone: a policy can ask for either and still have nothing to
				// rewrite (no detector match, no macro part), and reporting the
				// policy's intent rather than what actually happened would tell
				// a reviewer the opposite of the truth.
				Redacted:  redactedContent != "",
				Sanitized: sanitizedContent != nil,
			},
			Transcript: transcriptText(l.bundles.Bundle(), obs),
			Agent: protocol.AgentInfo{
				Version: l.opt.AgentVersion,
				Mode:    modeOf(l.opt.Enforce),
			},
			Evidence:     evidence,
			PrintStamped: obs.PrintStamped,
			PrintPages:   printPagesOf(obs.Print),
			PrintVirtual: obs.Print != nil && obs.Print.Virtual,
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

// SetSuppressed turns verdict application on or off without restarting.
//
// The verdict is still computed and still recorded; only Applied changes. That
// is the same separation monitor mode relies on, which is why the kill switch
// needed no new path through the decision loop.
func (l *Loop) SetSuppressed(suppressed bool) { l.suppressed.Store(suppressed) }

// FailClosedFor reports whether a decision that ran out of its budget on obs
// should be answered with a deny instead of the usual allow.
//
// True only while enforcement is applied (enforce mode, kill switch not
// thrown) and the current bundle holds an enabled fail-closed blocking policy
// that could apply to the observation's channel. Monitor mode, a suppressed
// agent and a device with no bundle all return false, so the default stays
// fail-open (ADR-0004).
func (l *Loop) FailClosedFor(obs collector.Observation) bool {
	if !l.opt.Enforce || l.suppressed.Load() {
		return false
	}
	return policy.FailClosedPossible(l.bundles.Bundle(), obs.Channel)
}

// datasetHits renders exact-match results for the wire.
//
// Sorted by name so that the same file produces the same event bytes every
// time: a map's iteration order would make two identical observations differ,
// which breaks deduplication at the server and makes any byte-level comparison
// in a test flake.
//
// Counts only. What matched is the tenant's own customer data and it stays on
// this machine, exactly as the evidence rules require.
func datasetHits(datasets map[string]policy.DatasetHit) []protocol.DatasetHit {
	if len(datasets) == 0 {
		return nil
	}
	names := make([]string, 0, len(datasets))
	for name := range datasets {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]protocol.DatasetHit, 0, len(names))
	for _, name := range names {
		hit := datasets[name]
		out = append(out, protocol.DatasetHit{
			Dataset: name, Records: hit.Records, Fields: hit.Fields,
		})
	}
	return out
}

// fingerprintHits renders document-fingerprint results for the wire.
// datasetHits' own shape and reasoning, applied to the other exact-content
// match: sorted by name for the same determinism, counts and a similarity
// fraction only -- what matched is the tenant's own reference document and
// it stays on this machine.
func fingerprintHits(fingerprints map[string]policy.FingerprintHit) []protocol.FingerprintHit {
	if len(fingerprints) == 0 {
		return nil
	}
	names := make([]string, 0, len(fingerprints))
	for name := range fingerprints {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]protocol.FingerprintHit, 0, len(names))
	for _, name := range names {
		hit := fingerprints[name]
		out = append(out, protocol.FingerprintHit{
			Name: name, Matched: hit.Matched, Total: hit.Total, Similarity: hit.Similarity,
		})
	}
	return out
}

// authoredByUser reports whether a channel carries text the person typed or
// chose to send themselves -- an AI prompt, or a paste or upload into a web
// page -- rather than a file that happened to be copied. On these the
// test-data rule (detection.Options.IgnoreNegativeContext) is off: a word
// like "test" or "example" is how people phrase a request, not a fixtures
// marker, and honouring it let a real identifier through.
func authoredByUser(channel string) bool {
	return channel == collector.ChannelAIPrompt || channel == collector.ChannelBrowserUpload
}

// bundleMCPProcesses is the bundle's MCP process list, or none before the
// agent has received a bundle: an agent with no policy yet allows and logs,
// and must not panic on every file it sees.
func bundleMCPProcesses(b *policy.Bundle) []string {
	if b == nil {
		return nil
	}
	return b.MCPProcesses
}

// scanRest scans a plain file past its first window (DLP-7) and returns the
// merged result and a cache key covering every byte read: two files that
// share their first window must not share a verdict.
func (l *Loop) scanRest(reg *detection.Registry, path, content, hash string, opts detection.Options, found detection.Result) (detection.Result, string) {
	f, err := os.Open(path)
	if err != nil {
		return found, hash
	}
	defer f.Close()
	if _, err := f.Seek(int64(len(content)), io.SeekStart); err != nil {
		return found, hash
	}
	sum := sha256.New()
	sum.Write([]byte(hash))
	prefix := content[max(0, len(content)-detection.StreamOverlap):]
	res, complete := reg.ScanRest(found, f, []byte(prefix), opts, detection.StreamOptions{
		Window:   int(l.opt.MaxInspectBytes),
		MaxBytes: l.opt.DeepInspectBytes - l.opt.MaxInspectBytes,
		Deadline: time.Now().Add(l.opt.DeepInspectBudget),
	}, sum)
	res.Truncated = !complete
	if !complete {
		// A cut read depends on timing; never cache it under a key a full
		// read of the same file would also produce.
		sum.Write([]byte{0})
	}
	return res, hex.EncodeToString(sum.Sum(nil))
}
