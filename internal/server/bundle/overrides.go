package bundle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Risk-adaptive overrides (watchlist and stricter-on-repeat) ride the signed
// bundle as policy.Override entries, evaluated on the endpoint against its own
// clock. How they get there:
//
//   - Every publish and restore carries the overrides in force at compile
//     time (signAndRoll), so a bundle never drops one that is live.
//   - A change -- a watch added or revoked, a block opened or lifted, a switch
//     turned off -- calls RefreshOverrides, which re-signs what each scope is
//     already serving with the new override list and nothing else changed.
//
// The re-sign does not start a new rollout at the internal ring. Ring staging
// exists to catch a rule set that misbehaves, and the rule set is unchanged:
// the complete content is re-recorded as complete, and the content still
// rolling takes over its rollout's exact place (ring, soak clock, hold). A
// policy edit sitting unpublished in the editor is not shipped by this --
// only a publish ships policy changes. That is what lets an override reach
// every ring within a long-poll, where waiting for the next publish could
// take days and a fresh rollout would take hours.
//
// Expiry needs no refresh at all: the endpoint lapses an override itself. A
// lift does, because ending a block early has to reach the endpoint; until
// it does, the endpoint is stricter than the server, never looser.

// overridesFor is the override list a bundle for this scope carries now.
//
// A watch on group G is carried unscoped in G's own bundle (every device
// holding it is in G) and, scoped to G's member devices, in the tenant-wide
// bundle -- which is what a device in G receives while G has no bundle of
// its own reaching its ring. A group with no devices contributes nothing to
// the tenant-wide bundle: an empty device list would mean every device.
//
// A per-user block is carried in every scope's bundle, because a user is not
// tied to a device.
func (s *Service) overridesFor(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID) ([]policy.Override, error) {
	settings, err := s.db.AdaptiveSettings(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("bundle: adaptive settings: %w", err)
	}
	now := s.now()
	var out []policy.Override

	if settings.WatchlistEnabled {
		watches, err := s.db.LiveWatches(ctx, tenantID, now)
		if err != nil {
			return nil, fmt.Errorf("bundle: watches: %w", err)
		}
		for _, w := range watches {
			var devices []string
			switch {
			case groupID != nil && *groupID == w.DeviceGroupID:
				// Unscoped: the bundle is the group's own.
			case groupID == nil:
				ids, err := s.db.GroupDeviceIDs(ctx, tenantID, w.DeviceGroupID)
				if err != nil {
					return nil, fmt.Errorf("bundle: watched group devices: %w", err)
				}
				if len(ids) == 0 {
					continue
				}
				for _, id := range ids {
					devices = append(devices, id.String())
				}
			default:
				continue
			}
			for _, r := range w.Rules {
				out = append(out, policy.Override{
					ID: w.ID.String(), Kind: policy.OverrideWatchlist,
					PolicyID: r.PolicyID.String(), Verdict: policy.Verdict(r.Verdict),
					Devices: devices, Expires: w.Until.UTC(),
				})
			}
		}
	}

	if settings.StrictRepeatEnabled {
		blocks, err := s.db.LiveEscalations(ctx, tenantID, now)
		if err != nil {
			return nil, fmt.Errorf("bundle: escalations: %w", err)
		}
		for _, e := range blocks {
			out = append(out, policy.Override{
				ID: e.ID.String(), Kind: policy.OverrideRepeat,
				PolicyID: e.PolicyID.String(), Verdict: policy.Block,
				Users: []string{e.ActorUser}, Expires: e.ExpiresAt.UTC(),
			})
		}
	}

	slices.SortFunc(out, func(a, b policy.Override) int {
		if c := strings.Compare(a.ID, b.ID); c != 0 {
			return c
		}
		return strings.Compare(a.PolicyID, b.PolicyID)
	})
	return out, nil
}

// sameOverrides reports whether two override lists say the same thing.
func sameOverrides(a, b []policy.Override) bool {
	return slices.EqualFunc(a, b, func(x, y policy.Override) bool {
		return x.ID == y.ID && x.Kind == y.Kind && x.PolicyID == y.PolicyID &&
			x.Verdict == y.Verdict && x.Expires.Equal(y.Expires) &&
			slices.Equal(x.Users, y.Users) && slices.Equal(x.Devices, y.Devices)
	})
}

// RefreshResult is what an override refresh did.
type RefreshResult struct {
	// Bundles are the re-signed bundles now being served.
	Bundles []store.Bundle `json:"-"`
	// Versions are their versions, for the audit record and the console.
	Versions []int64 `json:"versions"`
	// Held are the scopes left alone because their newest rollout is halted
	// and waiting for a person; "" is the tenant-wide scope. Their next
	// publish, restore or rollback carries the overrides.
	Held []string `json:"held,omitempty"`
}

// RefreshOverrides re-signs whatever each of the tenant's scopes is serving
// whose override list differs from the one in force now. Idempotent: with
// nothing changed it signs nothing.
//
// Safe to run concurrently with itself on several replicas: it repeats until
// what is served matches what is in force, so a refresh that read an older
// state and landed second is corrected by the pass that follows it.
func (s *Service) RefreshOverrides(ctx context.Context, tenantID uuid.UUID) (RefreshResult, error) {
	var res RefreshResult
	for attempt := 0; attempt < 4; attempt++ {
		res.Held = nil
		changed, err := s.refreshPass(ctx, tenantID, &res)
		if err != nil {
			return res, err
		}
		if !changed {
			return res, nil
		}
	}
	return res, nil
}

func (s *Service) refreshPass(ctx context.Context, tenantID uuid.UUID, res *RefreshResult) (bool, error) {
	scopes, err := s.db.LatestBundlePerScope(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("bundle: scopes: %w", err)
	}
	changed := false
	for _, scope := range scopes {
		groupID := scope.DeviceGroupID
		served, err := s.db.ServedBundlesInScope(ctx, tenantID, groupID)
		if err != nil {
			return changed, err
		}
		if served.Complete == nil && served.RollingBundle == nil {
			continue
		}
		if served.Halted {
			name := ""
			if groupID != nil {
				name = groupID.String()
			}
			res.Held = append(res.Held, name)
			continue
		}
		want, err := s.overridesFor(ctx, tenantID, groupID)
		if err != nil {
			return changed, err
		}

		// What the scope serves, oldest first: the complete content, each
		// stopped rollout's, then the rolling one's. Re-signing one gives it
		// a newer version than every bundle after it, so from the first that
		// needs it, every later one is re-signed too, in order -- otherwise a
		// ring would be moved back onto older content.
		type link struct {
			bundle  store.Bundle
			stopped *store.Rollout
			rolling bool
		}
		var chain []link
		if served.Complete != nil {
			chain = append(chain, link{bundle: *served.Complete})
		}
		for i := range served.Stopped {
			chain = append(chain, link{bundle: served.Stopped[i].Bundle, stopped: &served.Stopped[i].Rollout})
		}
		if served.RollingBundle != nil {
			chain = append(chain, link{bundle: *served.RollingBundle, rolling: true})
		}
		first := -1
		for i := range chain {
			need, err := differs(&chain[i].bundle, want)
			if err != nil {
				return changed, err
			}
			if need {
				first = i
				break
			}
		}
		if first < 0 {
			continue
		}

		var signed []store.Bundle
		var completeID, rollingID *uuid.UUID
		var stopped []store.RefreshedStopped
		for _, l := range chain[first:] {
			b, err := s.resign(ctx, tenantID, l.bundle, want)
			if err != nil {
				s.discard(ctx, tenantID, signed)
				return changed, err
			}
			signed = append(signed, b)
			switch {
			case l.rolling:
				rollingID = &b.ID
			case l.stopped != nil:
				stopped = append(stopped, store.RefreshedStopped{BundleID: b.ID, From: *l.stopped})
			default:
				completeID = &b.ID
			}
		}
		if err := s.db.RecordOverrideRefresh(ctx, tenantID, completeID, stopped, rollingID, served.Rolling, s.now()); err != nil {
			s.discard(ctx, tenantID, signed)
			if errors.Is(err, store.ErrRolloutMoved) {
				changed = true // read again and retry
				continue
			}
			return changed, fmt.Errorf("bundle: record override refresh: %w", err)
		}
		for _, b := range signed {
			res.Bundles = append(res.Bundles, b)
			res.Versions = append(res.Versions, b.Version)
		}
		changed = true
		s.notifier.Notify(tenantID, groupID, signed[len(signed)-1].Version)
	}
	return changed, nil
}

func (s *Service) discard(ctx context.Context, tenantID uuid.UUID, signed []store.Bundle) {
	ids := make([]uuid.UUID, 0, len(signed))
	for _, b := range signed {
		ids = append(ids, b.ID)
	}
	// Best effort: a bundle left behind is never served, and the next
	// refresh does not read it.
	_ = s.db.DeleteUnrolledBundles(ctx, tenantID, ids)
}

// differs reports whether a served bundle's override list is not want. A
// missing bundle never differs.
func differs(b *store.Bundle, want []policy.Override) (bool, error) {
	if b == nil {
		return false, nil
	}
	var decoded policy.Bundle
	if err := json.Unmarshal(b.Payload, &decoded); err != nil {
		return false, fmt.Errorf("bundle: v%d does not decode: %w", b.Version, err)
	}
	return !sameOverrides(decoded.Overrides, want), nil
}

// resign signs old's exact content under a new version with only the
// override list replaced. Not signAndRoll: the content pack and features stay
// the ones old was signed with, so the one difference a device sees is the
// override list, and no rollout is started here.
func (s *Service) resign(ctx context.Context, tenantID uuid.UUID, old store.Bundle, overrides []policy.Override) (store.Bundle, error) {
	var b policy.Bundle
	if err := json.Unmarshal(old.Payload, &b); err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: v%d does not decode: %w", old.Version, err)
	}
	b.Overrides = overrides

	key, err := s.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return store.Bundle{}, err
	}
	signer, err := pki.LoadSigningKey(ctx, key.PublicKey, key.PrivateKey, s.sealer)
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: load signing key: %w", err)
	}
	manifest, err := json.Marshal(ManifestOf(b))
	if err != nil {
		return store.Bundle{}, fmt.Errorf("bundle: manifest: %w", err)
	}
	from := old.Version
	return s.insertSigned(ctx, tenantID, old.DeviceGroupID, nil, b, store.BundleMeta{
		Manifest:     manifest,
		Note:         fmt.Sprintf("Adaptive overrides refreshed (content of v%d, %d override(s))", old.Version, len(overrides)),
		RestoredFrom: &from,
		// Same policies, so the same cutover marker (see Restore).
		HonoursCreateIncident: old.HonoursCreateIncident,
	}, key.ID, signer)
}
