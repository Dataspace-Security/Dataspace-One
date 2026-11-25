package decision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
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
	// Split the tenant's detectors into the ones that build on their own and
	// the ones that do not. One bad spec must not take the other nineteen
	// with it: the built-in set and every good tenant detector keep running,
	// and each drop is named (by id, with the engine's own reason) so the
	// endpoint can report it. A spec that passes alone but breaks the merged
	// set (a duplicate id) is caught by the full build below, which drops all
	// the tenant detectors rather than the pack.
	valid, dropped := filterValidCustom(b.CustomDetectors)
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
		// Even the individually-valid subset would not build against the pack --
		// so drop every tenant detector, keep the pack, and say so per detector.
		// The server validates each one, so this is a defect or version skew,
		// not a user error.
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

// filterValidCustom splits a tenant's detector set into the specs that build
// on their own and the ones that do not, keeping the engine's reason for each
// drop. The per-spec check is the very call the control plane runs when a
// detector is saved, so a detector the server accepted builds here too -- a
// drop therefore means version skew (this build is older than the detector
// uses), not a fresh user error, which is why it is worth reporting.
func filterValidCustom(specs []detection.PatternSpec) (valid []detection.PatternSpec, dropped map[string]string) {
	dropped = map[string]string{}
	for _, spec := range specs {
		if _, err := detection.Extend(detection.Extension{Patterns: []detection.PatternSpec{spec}}); err == nil {
			valid = append(valid, spec)
		} else {
			dropped[spec.ID] = err.Error()
		}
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
// run it -- or nil when everything it was given runs, so the heartbeat field
// is empty and the server treats the record as clean.
//
// This is what turns "a detector the organisation defined" into a number the
// console can show: one bad detector dropped on one machine is a defect worth
// logging locally; the same drop on a third of the fleet is version skew an
// administrator has to act on. Reported the same way the pack's version is --
// resolved against the current bundle, not read off the last evaluation.
func (l *Loop) CustomRejected() map[string]string {
	l.detectorsFor(bundleOr(l.bundles.Bundle()))
	if cur := l.content.Load(); cur != nil && len(cur.rejectedCustom) > 0 {
		out := make(map[string]string, len(cur.rejectedCustom))
		for id, reason := range cur.rejectedCustom {
			out[id] = reason
		}
		return out
	}
	return nil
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
