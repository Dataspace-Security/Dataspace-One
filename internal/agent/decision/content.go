package decision

import (
	"log/slog"
	"sync/atomic"

	"github.com/dataspace-security/dlp/internal/detection"
	"github.com/dataspace-security/dlp/internal/detection/content"
	"github.com/dataspace-security/dlp/internal/license"
	"github.com/dataspace-security/dlp/internal/policy"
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
}

// detectorsFor returns the detector set for a bundle, building it the first time
// a given content token is seen.
//
// Cached on the token rather than the bundle version: policy changes constantly
// and content rarely, and recompiling a detector set on every policy publish
// would put regex compilation on the path of every file the fleet touches.
func (l *Loop) detectorsFor(b policy.Bundle) *detection.Registry {
	if b.Content == "" {
		// No pack. The built-in set, which is what every deployment ran before
		// packs existed.
		return l.detect
	}
	if cur := l.content.Load(); cur != nil && cur.token == b.Content {
		return cur.reg
	}

	set := &contentSet{token: b.Content, reg: l.detect}
	if reg, version, err := l.buildContent(b.Content); err == nil {
		set.reg, set.version = reg, version
		l.log().Info("detector content updated",
			"pack_version", version, "detectors", len(reg.IDs()))
	} else {
		// Loud, and then carry on with the built-ins. See the package comment.
		set.rejected = true
		l.log().Error("detector content rejected; continuing with the built-in detector set",
			"err", err)
	}
	l.content.Store(set)
	return set.reg
}

func (l *Loop) buildContent(token string) (*detection.Registry, int, error) {
	key, _, err := license.VendorKey()
	if err != nil {
		return nil, 0, err
	}
	pack, err := content.Parse(key, token)
	if err != nil {
		return nil, 0, err
	}
	reg, err := pack.Registry()
	if err != nil {
		return nil, 0, err
	}
	return reg, pack.Version, nil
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
