package decision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/content"
	"github.com/dataspace-security/dssone/internal/license"
	"github.com/dataspace-security/dssone/internal/policy"
)

// The endpoint's side of detector content updates.
//
// # Why the agent verifies the pack again
//
// The control plane has already checked the vendor signature before putting the
// pack in a bundle, and the bundle itself is signed with a key this agent pinned
// at enrollment. So the pack arrives over two layers of trust already.
//
// It is checked a third time, here, against a key compiled into the agent, and
// the reason is what the pack *is*. A content pack is an instruction about what
// to look for -- which means a forged one is an instruction to stop looking. An
// operator who has taken over the control plane can already publish a permissive
// policy, and that is bad; being able to blind the detector set underneath it is
// worse, because a permissive policy is visible in the console and a missing
// detector is not. Verifying the vendor's own signature on the endpoint means a
// compromised control plane can withhold a content update but cannot forge one.
//
// # Falling back rather than failing
//
// A pack that does not verify, or that this build is too old to apply, leaves
// the agent on its built-in detector set. That set is complete and working --
// packs add to it, they do not constitute it -- so the endpoint keeps detecting
// everything it detected before the update. Refusing to evaluate would turn a
// bad content file into an unprotected laptop, which is never the right trade in
// this product.
//
// It is logged every time the pack changes, not every evaluation.

// contentSet is a detector set and the token it was built from, so that a
// bundle arriving unchanged does not recompile a regex.
type contentSet struct {
	token string
	reg   *detection.Registry
	// version is the pack version in use, 0 for the built-in set.
	version int
	// rejected is true when a pack was present and could not be applied.
	rejected bool
	// rejectedCustom is, per tenant detector, why this build would not run it.
	// The keys are the detector ids the bundle named, so the endpoint can say
	// *which* of its detectors stopped working rather than that some did.
	rejectedCustom map[string]string
}

// detectorsFor returns the detector set for a bundle, building it the first time
// a given content token is seen.
//
// Cached on the token rather than the bundle version: policy changes constantly
// and content rarely, and recompiling a detector set on every policy publish
// would put regex compilation on the path of every file the fleet touches.
func (l *Loop) detectorsFor(b policy.Bundle) *detection.Registry {
	base := l.baseDetectorsFor(b)
	off := disabledBuiltIns(b.DisabledDetectors)
	if len(off) == 0 {
		return base
	}
	key := strings.Join(off, ",")
	if cur := l.disabled.Load(); cur != nil && cur.base == base && cur.key == key {
		return cur.reg
	}
	reg := base.Without(off...)
	l.log().Info("built-in detectors switched off by the tenant", "detectors", key,
		"running", len(reg.IDs()))
	l.disabled.Store(&disabledSet{base: base, key: key, reg: reg})
	return reg
}

// disabledSet is a detector set with the tenant's switched-off built-ins
// removed, and what it was built from, so an unchanged bundle reuses it.
type disabledSet struct {
	base *detection.Registry
	key  string
	reg  *detection.Registry
}

type disabledHolder = atomic.Pointer[disabledSet]

// disabledBuiltIns is the bundle's switched-off list, sorted and deduplicated,
// without any custom detector id: those are the tenant's own and are removed
// by deleting them, not by this list.
func disabledBuiltIns(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id == "" || strings.HasPrefix(id, detection.CustomPrefix) || slices.Contains(out, id) {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// baseDetectorsFor is the detector set before the tenant's switched-off
// built-ins are removed: the pack's or the built-in set, plus the tenant's
// own detectors.
func (l *Loop) baseDetectorsFor(b policy.Bundle) *detection.Registry {
	if b.Content == "" && len(b.CustomDetectors) == 0 {
		// No pack and no tenant detectors. The built-in set, which is what
		// every deployment ran before either existed.
		return l.detect
	}
	key := b.Content + "|" + customKey(b.CustomDetectors)
	if cur := l.content.Load(); cur != nil && cur.token == key {
		return cur.reg
	}

	set := &contentSet{token: key, reg: l.detect}
	// Compute a stable, compact token for the verdict cache key once per
	// detector-set build. The full content string is up to 5 MB; a SHA-256
	// hex digest is 64 bytes and changes whenever the pack or the tenant's
	// detectors change, which is exactly the invalidation the cache needs.
	if b.Content != "" {
		h := sha256.Sum256([]byte(b.Content))
		l.setContentPackToken(hex.EncodeToString(h[:]))
	} else {
		l.setContentPackToken("")
	}
	var ext detection.Extension
	if b.Content != "" {
		if pack, err := l.parsePack(b.Content); err == nil {
			ext, set.version = pack.Extension, pack.Version
		} else {
			// Loud, and then carry on with the built-ins (and the tenant's own
			// detectors, which do not depend on the pack). See the package
			// comment.
			set.rejected = true
			l.log().Error("detector content rejected; continuing with the built-in detector set",
				"err", err)
		}
	}
	// Split the tenant's detectors into the ones that build and the ones that
	// do not. One bad spec must not take the other nineteen with it: the pack,
	// the built-in set and every good tenant detector keep running, and each
	// drop is named (by id, with the engine's own reason) so the endpoint can
	// report it. The cache key above still hashes the full set, so a fixed
	// detector arriving in the next bundle rebuilds and stops being dropped.
	valid, dropped := filterValidPatterns(b.CustomDetectors)
	for id, reason := range dropped {
		// Named, not just counted: the report this feeds says which detector
		// stopped working on which machines, and the reason is usually a
		// version-skew message worth copying into the ticket.
		l.log().Warn("custom detector dropped; the others keep running",
			"detector", id, "reason", reason)
	}
	if reg, err := detection.Extend(ext.With(valid)); err == nil {
		set.reg = reg
		set.rejectedCustom = dropped
		l.log().Info("detector content updated", "pack_version", set.version,
			"custom_detectors", len(b.CustomDetectors), "active_custom", len(valid),
			"dropped_custom", len(dropped), "detectors", len(reg.IDs()))
	} else if reg, err2 := detection.Extend(ext); err2 == nil {
		// The filtered subset still would not build against the pack. Not
		// expected -- filterValidPatterns applies the same checks -- so treat
		// it as a defect: drop every tenant detector, keep the pack, and say
		// so per detector.
		set.reg = reg
		set.rejectedCustom = allRejected(b.CustomDetectors, err.Error())
		l.log().Error("custom detectors rejected; continuing without them",
			"err", err, "detectors", len(b.CustomDetectors))
	} else {
		set.rejectedCustom = allRejected(b.CustomDetectors, err2.Error())
		l.log().Error("detector content rejected; continuing with the built-in detector set", "err", err2)
	}
	l.content.Store(set)
	return set.reg
}

// filterValidPatterns splits a tenant's detector set into the specs this
// build will run and the ones it drops, with the engine's reason for each drop.
//
// Each spec is built on its own -- the same check the control plane runs when a
// detector is saved, so a detector the server accepted normally builds here
// too, and a drop usually means version skew (this build is older than what
// the detector uses). The two checks that only fail across the set are applied
// here as well, per spec, so they cost one detector rather than all of them: a
// second spec with an id already taken, and specs beyond the custom-detector
// limit.
func filterValidPatterns(specs []detection.PatternSpec) (valid []detection.PatternSpec, dropped map[string]string) {
	dropped = map[string]string{}
	seen := make(map[string]bool, len(specs))
	for _, spec := range specs {
		switch {
		case seen[spec.ID]:
			// Keyed by id, so the first (kept) copy is not reported: the
			// detector by that id is running.
			continue
		case len(valid) >= detection.MaxCustomDetectors:
			dropped[spec.ID] = fmt.Sprintf("detection: more than %d custom detectors; this one is over the limit",
				detection.MaxCustomDetectors)
			continue
		}
		if _, err := detection.Extend(detection.Extension{Patterns: []detection.PatternSpec{spec}}); err != nil {
			dropped[spec.ID] = err.Error()
			continue
		}
		seen[spec.ID] = true
		delete(dropped, spec.ID) // an earlier, broken copy under this id
		valid = append(valid, spec)
	}
	return valid, dropped
}

// allRejected names every spec in the set as rejected, with reason: used when
// the merged set would not build and so no tenant detector runs.
func allRejected(specs []detection.PatternSpec, reason string) map[string]string {
	out := make(map[string]string, len(specs))
	for _, spec := range specs {
		out[spec.ID] = reason
	}
	return out
}

// customKey identifies a tenant detector set, so an unchanged one reuses the
// registry already built and a changed one rebuilds it.
func customKey(specs []detection.PatternSpec) string {
	if len(specs) == 0 {
		return ""
	}
	raw, _ := json.Marshal(specs)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func (l *Loop) parsePack(token string) (content.Pack, error) {
	key, _, err := license.VendorKey()
	if err != nil {
		return content.Pack{}, err
	}
	return content.Parse(key, token)
}

// ContentState reports the detector content pack in use -- 0 for the built-in
// set -- and whether one was refused.
//
// It resolves against the current bundle rather than reporting whatever the last
// evaluation happened to leave behind. That matters on a quiet machine: content
// used to be resolved lazily, on the first file inspected, so a laptop that had
// received a pack and not yet touched a file reported the built-in set. The
// console would have shown it as behind -- or worse, shown a fleet as healthy
// because nothing had rejected a pack it had not looked at yet.
//
// Cheap to call: detectorsFor returns the cached set unless the content token
// has changed.
func (l *Loop) ContentState() (version int, rejected bool) {
	l.detectorsFor(bundleOr(l.bundles.Bundle()))
	if cur := l.content.Load(); cur != nil {
		return cur.version, cur.rejected
	}
	return 0, false
}

// ContentVersion reports the detector content pack in use, or 0 for the
// built-in set.
func (l *Loop) ContentVersion() int {
	v, _ := l.ContentState()
	return v
}

// CustomRejected reports, per tenant detector id, why this endpoint would not
// run it. Never nil: an empty map is the explicit "every tenant detector runs"
// report, which is what lets the control plane clear a drop it recorded once
// the detector is fixed (a nil map is how it recognises an agent too old to
// report the field at all).
//
// Resolved against the current bundle, like ContentState, so a quiet machine
// reports what it would run rather than what its last evaluation left behind.
func (l *Loop) CustomRejected() map[string]string {
	out := map[string]string{}
	b := bundleOr(l.bundles.Bundle())
	if len(b.CustomDetectors) == 0 {
		// detectorsFor does not touch the cached set when the bundle has
		// no tenant detectors, so the cache could still describe an
		// earlier bundle's drops. Nothing to drop is nothing dropped.
		return out
	}
	l.detectorsFor(b)
	if cur := l.content.Load(); cur != nil {
		for id, reason := range cur.rejectedCustom {
			out[id] = reason
		}
	}
	return out
}

// ContentRejected reports that this endpoint was handed a content pack and
// refused it.
//
// Reported separately from the version because the two are the same number and
// not the same event: an endpoint on the built-in set because nothing was sent
// is ordinary, and an endpoint on the built-in set because the signature did not
// verify is either a corrupt file or somebody editing what the fleet looks for.
// Until this was reported it existed only in one machine's local log.
func (l *Loop) ContentRejected() bool {
	_, rejected := l.ContentState()
	return rejected
}

func (l *Loop) log() *slog.Logger {
	if l.opt.Log != nil {
		return l.opt.Log
	}
	return slog.Default()
}

// contentHolder is the atomic the loop embeds. Named so the zero value is
// usable without a constructor.
type contentHolder = atomic.Pointer[contentSet]

// bundleOr makes a nil bundle behave like an empty one. An agent that has not
// yet received its first bundle still inspects files -- it just has no policy to
// apply and no content pack, which is the built-in detector set.
func bundleOr(b *policy.Bundle) policy.Bundle {
	if b == nil {
		return policy.Bundle{}
	}
	return *b
}

// Detectors is the detector set for the current bundle, for other scanners
// on the endpoint (discovery) to use the same one the live channels do.
func (l *Loop) Detectors() *detection.Registry {
	return l.detectorsFor(bundleOr(l.bundles.Bundle()))
}
