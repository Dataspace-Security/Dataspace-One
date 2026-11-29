package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The publish review: what is live in each scope, what a publish would change,
// how two published versions differ, and putting an earlier version's content
// back. Reads are open to every role, like GET /api/v1/bundles and the policy
// reads they summarise -- an auditor needs the history as much as anyone.
// Every write needs policy.publish, the permission publish itself needs.

// Policy states relative to the live bundle of a scope.
const (
	policyLive          = "live"             // enabled, and live exactly as it is
	policyChanged       = "changed"          // enabled, live in an older form
	policyUnpublished   = "unpublished"      // enabled, not in the live bundle
	policyDisabledLive  = "disabled_pending" // disabled, still in the live bundle
	policyDisabled      = "disabled"         // disabled, not in the live bundle
	policyUnknownStatus = "unknown"          // the live bundle's contents are unreadable
)

type rollingInfo struct {
	RolloutID uuid.UUID `json:"rollout_id"`
	Version   int64     `json:"version"`
	Ring      int16     `json:"ring"`
	RingName  string    `json:"ring_name"`
}

type scopeHead struct {
	DeviceGroupID *uuid.UUID `json:"device_group_id,omitempty"`
	// Name is "All devices" for the tenant-wide scope, else the group's name.
	Name string `json:"name"`
	// Live is the newest bundle this scope's devices are being given. For a
	// group with no bundle of its own it is the tenant-wide bundle, which is
	// what those devices fall back to, and Inherited says so.
	Live      *bundleSummary `json:"live,omitempty"`
	Inherited bool           `json:"inherited,omitempty"`
	// ContentsRecorded is false when the live bundle's contents cannot be
	// read, in which case Pending is null rather than a guess.
	ContentsRecorded bool         `json:"contents_recorded"`
	Pending          *int         `json:"pending"`
	Rolling          *rollingInfo `json:"rolling,omitempty"`
}

type policyStatus struct {
	State string `json:"state"`
	// LiveVersion is the bundle version the state is relative to.
	LiveVersion int64 `json:"live_version,omitempty"`
	// InBundle is the policy version the live bundle carries, if any.
	InBundle int `json:"in_bundle,omitempty"`
}

type pendingResponse struct {
	Scope  scopeHead   `json:"scope"`
	Scopes []scopeHead `json:"scopes"`
	// Changes is what publishing to Scope now would change, against its live
	// bundle (or everything, when there is none).
	Changes []bundle.Change `json:"changes"`
	// PolicyCount and ClassifierCount are what a publish would ship.
	PolicyCount     int                     `json:"policy_count"`
	ClassifierCount int                     `json:"classifier_count"`
	Policies        map[string]policyStatus `json:"policies"`
	// CanPublish is whether the caller holds policy.publish, so the console
	// shows the publish controls only to someone the server would let use them.
	CanPublish bool `json:"can_publish"`
	// OwnBundleGroups are the device groups with a bundle of their own, in
	// the console's group order. Their devices run that bundle, never the
	// tenant-wide one, so a tenant-wide publish does not reach them.
	OwnBundleGroups []ownBundleGroup `json:"own_bundle_groups"`
}

type ownBundleGroup struct {
	DeviceGroupID uuid.UUID `json:"device_group_id"`
	Name          string    `json:"name"`
	Version       int64     `json:"version"`
}

const allDevices = "All devices"

func (s *Server) rollingInfo(r *http.Request, tenantID uuid.UUID, groupID *uuid.UUID) *rollingInfo {
	ro, err := s.db.RollingInScope(r.Context(), tenantID, groupID)
	if err != nil {
		return nil
	}
	return &rollingInfo{RolloutID: ro.ID, Version: ro.BundleVersion, Ring: ro.Ring, RingName: rollout.RingName(ro.Ring)}
}

// handleBundlePending answers "what is live, and what is not yet" for the
// Policies page: every scope's live version and pending count, and for one
// scope the full list of changes and each policy's status against it.
func (s *Server) handleBundlePending(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if s.bundles == nil {
		writeError(w, r, http.StatusServiceUnavailable, "policy distribution is not configured")
		return
	}
	ctx := r.Context()

	groups, err := s.db.ListDeviceGroups(ctx, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	groupName := make(map[uuid.UUID]string, len(groups))
	for _, g := range groups {
		groupName[g.ID] = g.Name
	}

	var want *uuid.UUID
	if raw := r.URL.Query().Get("device_group_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device_group_id")
			return
		}
		if _, ok := groupName[id]; !ok {
			writeError(w, r, http.StatusNotFound, "no such device group")
			return
		}
		want = &id
	}

	heads, err := s.db.LatestBundlePerScope(ctx, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	draft, err := s.bundles.Draft(ctx, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	var tenantHead *store.Bundle
	byGroup := map[uuid.UUID]store.Bundle{}
	for i := range heads {
		if heads[i].DeviceGroupID == nil {
			tenantHead = &heads[i]
		} else {
			byGroup[*heads[i].DeviceGroupID] = heads[i]
		}
	}

	// head builds one scope's summary; it returns the live manifest too.
	head := func(groupID *uuid.UUID, b *store.Bundle, inherited bool) (scopeHead, bundle.Manifest, bool) {
		h := scopeHead{DeviceGroupID: groupID, Name: allDevices, Inherited: inherited,
			Rolling: s.rollingInfo(r, p.TenantID, groupID)}
		if groupID != nil {
			h.Name = groupName[*groupID]
		}
		if b == nil {
			// Nothing published yet: every enabled policy is pending.
			n := len(bundle.Diff(bundle.Manifest{}, draft))
			h.ContentsRecorded = true
			h.Pending = &n
			return h, bundle.Manifest{}, true
		}
		sum := summarize(*b)
		h.Live = &sum
		m, ok := bundle.ManifestFor(*b)
		h.ContentsRecorded = ok
		if ok && !b.HonoursCreateIncident {
			// A bundle from before migration 0124: a create_incident that
			// 0124 rewrote to the verdict rule is not a pending change,
			// because that is what this bundle already does. The count, the
			// change list and each policy's status all read m.
			m = bundle.AlignPreCutover(m, draft)
		}
		if ok {
			n := len(bundle.Diff(m, draft))
			h.Pending = &n
		}
		return h, m, ok
	}

	out := pendingResponse{
		PolicyCount: len(draft.Policies), ClassifierCount: len(draft.Classifiers),
		Policies:        map[string]policyStatus{},
		OwnBundleGroups: []ownBundleGroup{},
	}

	tenantScope, tenantManifest, tenantOK := head(nil, tenantHead, false)
	out.Scopes = append(out.Scopes, tenantScope)
	// Groups with a bundle of their own, in the console's group order.
	for _, g := range groups {
		if b, ok := byGroup[g.ID]; ok {
			id := g.ID
			h, _, _ := head(&id, &b, false)
			out.Scopes = append(out.Scopes, h)
			out.OwnBundleGroups = append(out.OwnBundleGroups,
				ownBundleGroup{DeviceGroupID: id, Name: g.Name, Version: b.Version})
		}
	}

	// The scope under review, and the manifest its changes are measured from.
	live, liveOK := tenantManifest, tenantOK
	liveBundle := tenantHead
	out.Scope = tenantScope
	if want != nil {
		if b, ok := byGroup[*want]; ok {
			out.Scope, live, liveOK = head(want, &b, false)
			liveBundle = &b
		} else {
			// No bundle of its own: its devices run the tenant-wide one.
			out.Scope, live, liveOK = head(want, tenantHead, true)
		}
	}

	set, _, err := s.effectivePermissions(ctx, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out.CanPublish = set.Has(rbac.PolicyPublish)

	policies, err := s.db.ReviewPolicies(ctx, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	if !liveOK {
		// The live bundle exists but its contents cannot be read. Say so for
		// every policy rather than guess which are live.
		out.Changes = []bundle.Change{}
		for _, pol := range policies {
			out.Policies[pol.ID.String()] = policyStatus{State: policyUnknownStatus}
		}
		writeJSON(w, r, http.StatusOK, out)
		return
	}

	out.Changes = refineChanges(bundle.Diff(live, draft), policies, liveBundle)
	out.Policies = policyStatuses(policies, live, draft, liveBundle)
	writeJSON(w, r, http.StatusOK, out)
}

// refineChanges tells the two reasons a policy can enter or leave a bundle
// apart, which only the policy table knows: a policy that appears was either
// created since the live bundle or turned back on, and one that disappears
// was either disabled or deleted.
func refineChanges(changes []bundle.Change, policies []store.ReviewPolicy, live *store.Bundle) []bundle.Change {
	byID := make(map[string]store.ReviewPolicy, len(policies))
	for _, p := range policies {
		byID[p.ID.String()] = p
	}
	for i, c := range changes {
		if c.Kind != bundle.KindPolicy {
			continue
		}
		pol, exists := byID[c.ID]
		switch c.Change {
		case "added":
			if live != nil && exists && pol.CreatedAt.Before(live.CompiledAt) {
				changes[i].Change = "enabled"
			}
		case "removed":
			if exists {
				changes[i].Change = "disabled"
			} else {
				changes[i].Change = "deleted"
			}
		}
	}
	if changes == nil {
		changes = []bundle.Change{}
	}
	return changes
}

func policyStatuses(policies []store.ReviewPolicy, live, draft bundle.Manifest, liveBundle *store.Bundle) map[string]policyStatus {
	var liveVersion int64
	if liveBundle != nil {
		liveVersion = liveBundle.Version
	}
	inLive := make(map[string]bundle.ManifestPolicy, len(live.Policies))
	for _, p := range live.Policies {
		inLive[p.ID] = p
	}
	inDraft := make(map[string]bundle.ManifestPolicy, len(draft.Policies))
	for _, p := range draft.Policies {
		inDraft[p.ID] = p
	}

	out := make(map[string]policyStatus, len(policies))
	for _, pol := range policies {
		id := pol.ID.String()
		was, wasLive := inLive[id]
		now, willShip := inDraft[id]
		st := policyStatus{LiveVersion: liveVersion}
		if wasLive {
			st.InBundle = was.Version
		}
		switch {
		case willShip && wasLive && was.Hash == now.Hash:
			st.State = policyLive
		case willShip && wasLive:
			st.State = policyChanged
		case willShip:
			st.State = policyUnpublished
		case wasLive:
			st.State = policyDisabledLive
		default:
			// Disabled and not live -- or enabled with no published version
			// yet, which compiles to nothing.
			st.State = policyDisabled
			if pol.Enabled {
				st.State = policyUnpublished
			}
		}
		out[id] = st
	}
	return out
}

type compareResponse struct {
	From             bundleSummary   `json:"from"`
	To               bundleSummary   `json:"to"`
	ContentsRecorded bool            `json:"contents_recorded"`
	Changes          []bundle.Change `json:"changes"`
}

// handleCompareBundles lists what changed from one published version to
// another: any two, in either order, in any scope.
func (s *Server) handleCompareBundles(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	from, errFrom := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	to, errTo := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
	if errFrom != nil || errTo != nil || from <= 0 || to <= 0 {
		writeError(w, r, http.StatusBadRequest, "from and to must be bundle versions")
		return
	}

	read := func(v int64) (store.Bundle, bool) {
		b, err := s.db.BundleByVersion(r.Context(), tenantID, v)
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, fmt.Sprintf("there is no bundle v%d", v))
			return b, false
		}
		if err != nil {
			s.fail(w, r, err)
			return b, false
		}
		return b, true
	}
	a, ok := read(from)
	if !ok {
		return
	}
	b, ok := read(to)
	if !ok {
		return
	}

	out := compareResponse{From: summarize(a), To: summarize(b), Changes: []bundle.Change{}}
	ma, okA := bundle.ManifestFor(a)
	mb, okB := bundle.ManifestFor(b)
	out.ContentsRecorded = okA && okB
	if out.ContentsRecorded {
		if changes := bundle.Diff(ma, mb); changes != nil {
			out.Changes = changes
		}
	}
	writeJSON(w, r, http.StatusOK, out)
}

type restoreRequest struct {
	// Note is required: a restore puts older rules back in front of the
	// fleet, and the history has to say why.
	Note string `json:"note"`
}

// restore is the shared body of a restore and a rollback, after each has
// decided which version to put back. It writes the response.
func (s *Server) restore(w http.ResponseWriter, r *http.Request, p tenancy.Principal, version int64,
	note string, rolledBack *store.Rollout) {

	ctx := r.Context()
	source, err := s.db.BundleByVersion(ctx, p.TenantID, version)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, fmt.Sprintf("there is no bundle v%d", version))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// Old rules may predate a downgrade; the plan gate applies to what would
	// ship, whatever its age.
	old, err := bundle.DecodePolicies(source)
	if err != nil {
		s.fail(w, r, fmt.Errorf("bundle v%d does not decode: %w", version, err))
		return
	}
	rules := make([]planRule, 0, len(old))
	for _, pol := range old {
		rules = append(rules, planRule{Name: pol.Name, Match: pol.Match})
	}
	feature, beyond, err := s.rulesBeyondPlanIn(ctx, p.TenantID, rules)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(beyond) > 0 {
		writePlanRequiredMsg(w, r, feature, fmt.Sprintf(
			"Not restored: v%d's %s use%s %s, which this plan does not include. An owner can upgrade under Billing & plan.",
			version, strings.Join(beyond, ", "), pluralWord(len(beyond), "s", ""), billing.FeatureNames[feature]))
		return
	}

	superseded := s.supersedable(ctx, p.TenantID, source.DeviceGroupID)
	var rolledBackID *uuid.UUID
	if rolledBack != nil {
		rolledBackID = &rolledBack.ID
		if superseded != nil && *superseded == rolledBack.BundleVersion {
			// It is closed as rolled back, not superseded.
			superseded = nil
		}
	}
	record, _, err := s.bundles.Restore(ctx, p.TenantID, version, &p.UserID, note, rolledBackID)
	if err != nil {
		if errors.Is(err, bundle.ErrBundleTooLarge) {
			writeError(w, r, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.fail(w, r, err)
		return
	}

	detail := scopeDetail(map[string]any{
		"version":       record.Version,
		"restored_from": version,
		"policy_count":  record.PolicyCount,
		"size_bytes":    len(record.Payload),
		"note":          note,
	}, source.DeviceGroupID)
	if superseded != nil {
		detail["superseded_version"] = *superseded
	}
	if rolledBack != nil {
		detail["rollback_of"] = rolledBack.BundleVersion
		detail["rollout_id"] = rolledBack.ID.String()
	}
	s.auditOn(r, p, "bundle.restore", "policy_bundle", record.ID.String(), detail)

	from := version
	writeJSON(w, r, http.StatusCreated, publishResponse{
		BundleID:     record.ID,
		Version:      record.Version,
		PolicyCount:  record.PolicyCount,
		CompiledAt:   record.CompiledAt,
		SizeBytes:    len(record.Payload),
		Note:         note,
		RestoredFrom: &from,
		Superseded:   superseded,
	})
}

// handleRestoreBundle republishes an earlier version's content as a new
// version in that version's scope, and starts its rollout at the pilot ring.
func (s *Server) handleRestoreBundle(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	if s.bundles == nil {
		writeError(w, r, http.StatusServiceUnavailable, "policy distribution is not configured")
		return
	}
	version, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
	if err != nil || version <= 0 {
		writeError(w, r, http.StatusBadRequest, "malformed bundle version")
		return
	}
	var req restoreRequest
	if !decodeBody(w, r, &req) {
		return
	}
	note, ok := bundleNote(w, r, req.Note, true)
	if !ok {
		return
	}

	// A restore publishes, so a tenant that put publishing behind a second
	// person gets the same rule here. A rollback does not: like turning
	// enforcement back on, it is the way out of trouble, and making it wait
	// for a colleague would lengthen exactly the incident it ends.
	mode, err := s.changes.Mode(r.Context(), p.TenantID, store.ChangeActionBundlePublish)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if mode == store.ChangeModeTwoPerson {
		if _, err := s.db.BundleByVersion(r.Context(), p.TenantID, version); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeError(w, r, http.StatusNotFound, fmt.Sprintf("there is no bundle v%d", version))
				return
			}
			s.fail(w, r, err)
			return
		}
		a, err := s.changes.Request(r.Context(), p, store.ChangeActionBundlePublish,
			publishParams{Note: note, RestoreFrom: &version}, note)
		if err != nil {
			s.changeError(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusAccepted, map[string]any{
			"approval_id": a.ID, "status": a.Status, "action": a.Action, "expires_at": a.ExpiresAt,
			"message": "This restore needs a second person to approve it before it starts.",
		})
		return
	}
	s.restore(w, r, p, version, note, nil)
}

// handleRollbackRollout undoes a rollout that is moving or was halted: it
// closes it as rolled back, so no device that has not yet taken that bundle
// is offered it again, and restores the last good version before it as a
// new version whose rollout starts at the pilot ring.
//
// Devices that already took the bad bundle keep it until the restored one
// reaches their ring -- they refuse anything older than what they hold, and
// that check is not something a control plane gets to switch off.
func (s *Server) handleRollbackRollout(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	if s.bundles == nil {
		writeError(w, r, http.StatusServiceUnavailable, "policy distribution is not configured")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rollout id")
		return
	}
	var req restoreRequest
	if !decodeBody(w, r, &req) {
		return
	}
	note, ok := bundleNote(w, r, req.Note, true)
	if !ok {
		return
	}

	ro, err := s.db.RolloutByID(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNoRollout) {
		writeError(w, r, http.StatusNotFound, "no such rollout")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if ro.Status != "rolling" && ro.Status != store.RolloutStatusPaused && ro.Status != "halted" {
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"v%d's rollout is %s; only a rollout in progress, paused or halted can be rolled back. Restore an earlier version from Published versions instead.",
			ro.BundleVersion, ro.Status))
		return
	}
	target, err := s.db.RollbackTarget(r.Context(), p.TenantID, ro.DeviceGroupID, ro.BundleVersion)
	if errors.Is(err, store.ErrNoEarlierBundle) {
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"v%d is the first bundle published for this scope, so there is nothing earlier to roll back to. Halt it, or disable the policy and publish.",
			ro.BundleVersion))
		return
	}
	if errors.Is(err, store.ErrNewerBundle) {
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"a newer bundle than v%d has been published for this scope since; roll that one back, or restore a version from Published versions.",
			ro.BundleVersion))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.restore(w, r, p, target, note, &ro)
}

// decodeBody reads a small JSON body; an empty one leaves dst as it is.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.ContentLength == 0 {
		return true
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(dst); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return false
	}
	return true
}

// rollbackTarget is the version a Roll back on this rollout would restore,
// for the rollout page to name before anyone presses it.
func (s *Server) rollbackTarget(r *http.Request, tenantID uuid.UUID, ro store.Rollout) *int64 {
	if ro.Status != "rolling" && ro.Status != store.RolloutStatusPaused && ro.Status != "halted" {
		return nil
	}
	v, err := s.db.RollbackTarget(r.Context(), tenantID, ro.DeviceGroupID, ro.BundleVersion)
	if err != nil {
		return nil
	}
	return &v
}
