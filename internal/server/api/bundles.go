package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

type publishRequest struct {
	// DeviceGroupID selects which group the bundle is for. Null publishes the
	// tenant-wide bundle, which devices in no group receive.
	DeviceGroupID *uuid.UUID `json:"device_group_id,omitempty"`
	// Note is why this is being published. Recorded on the bundle and in the
	// bundle.publish audit entry. The console requires one; the API keeps it
	// optional so existing API-key automation that publishes without one
	// goes on working.
	Note string `json:"note,omitempty"`
	// Speed is how the rollout moves: standard (the default), cautious or
	// emergency. An emergency publish always waits for a second person;
	// see publishParams.
	Speed string `json:"speed,omitempty"`
	// AllowEmpty publishes a bundle with no enabled policies, which stops
	// every device in scope enforcing and detecting by policy. Refused
	// without it; the console sends it only after the admin ticks that they
	// understand.
	AllowEmpty bool `json:"allow_empty,omitempty"`
	// CarryRing starts this release at the ring the release it replaces had
	// reached, not at the pilot ring (v2 release model, plan item 7). Ignored
	// when there is nothing to replace; refused for an emergency publish.
	CarryRing bool `json:"carry_ring,omitempty"`
}

// errEmptyPublish is the refusal of a publish carrying no enabled policies
// that did not say allow_empty.
const errEmptyPublish = "Not published: this publish carries 0 enabled policies, so devices in scope would stop enforcing and detecting by policy. Enable a policy, or send allow_empty: true to publish it anyway."

// maxBundleNote matches the policy_bundles_note_length constraint (0092).
const maxBundleNote = 2000

type publishResponse struct {
	BundleID     uuid.UUID `json:"bundle_id"`
	Version      int64     `json:"version"`
	PolicyCount  int       `json:"policy_count"`
	CompiledAt   time.Time `json:"compiled_at"`
	SizeBytes    int       `json:"size_bytes"`
	Note         string    `json:"note,omitempty"`
	RestoredFrom *int64    `json:"restored_from,omitempty"`
	// Superseded is the version whose rollout this publish closed early, if
	// one was still moving through the rings in the same scope.
	Superseded *int64 `json:"superseded,omitempty"`
	Speed      string `json:"speed,omitempty"`
}

// bundleNote trims a note and enforces its length. ok is false after an
// error has been written.
func bundleNote(w http.ResponseWriter, r *http.Request, note string, required bool) (string, bool) {
	note = strings.TrimSpace(note)
	if required && note == "" {
		writeError(w, r, http.StatusBadRequest, "a note is required: say why, for whoever reads the history next")
		return "", false
	}
	if len([]rune(note)) > maxBundleNote {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("the note is longer than %d characters", maxBundleNote))
		return "", false
	}
	return note, true
}

// supersedable is the version still rolling in a scope, which a publish to
// that scope will close as superseded. Nil when nothing is rolling.
func (s *Server) supersedable(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID) *int64 {
	r, err := s.db.RollingInScope(ctx, tenantID, groupID)
	if err != nil {
		return nil
	}
	v := r.BundleVersion
	return &v
}

func scopeDetail(detail map[string]any, groupID *uuid.UUID) map[string]any {
	detail["scope"] = "tenant"
	if groupID != nil {
		detail["scope"] = "device_group"
		detail["device_group_id"] = groupID.String()
	}
	return detail
}

// handlePublishBundle compiles the tenant's enabled policies and distributes
// them.
//
// Admin-only: publishing changes what every endpoint in the group enforces, up
// to and including blocking work. It is the most consequential button in the
// console.
func (s *Server) handlePublishBundle(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	if s.bundles == nil {
		writeError(w, r, http.StatusServiceUnavailable, "policy distribution is not configured")
		return
	}

	var req publishRequest
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed request")
			return
		}
	}
	note, ok := bundleNote(w, r, req.Note, false)
	if !ok {
		return
	}

	// Rules a trial or a higher plan left enabled would ship again; say which,
	// so the admin turns them off or upgrades knowingly.
	feature, beyond, err := s.rulesBeyondPlan(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(beyond) > 0 {
		writePlanRequiredMsg(w, r, feature, fmt.Sprintf(
			"Not published: %s use%s %s, which this plan does not include. Turn %s off, or an owner can upgrade under Billing & plan.",
			strings.Join(beyond, ", "), pluralWord(len(beyond), "s", ""), billing.FeatureNames[feature], pluralWord(len(beyond), "it", "them")))
		return
	}

	speed := req.Speed
	if speed == "" {
		speed = rollout.SpeedStandard
	}
	if !rollout.ValidSpeed(speed) {
		writeError(w, r, http.StatusBadRequest, "speed must be standard, cautious or emergency")
		return
	}
	if req.CarryRing && speed == rollout.SpeedEmergency {
		writeError(w, r, http.StatusBadRequest, "an emergency publish always starts at the pilot ring; it cannot carry on from the earlier release")
		return
	}
	if req.DeviceGroupID != nil {
		groups, err := s.db.ListDeviceGroups(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		found := false
		for _, g := range groups {
			found = found || g.ID == *req.DeviceGroupID
		}
		if !found {
			writeError(w, r, http.StatusNotFound, "no such device group")
			return
		}
	}

	// What would ship. An empty bundle is a valid thing to publish -- it is
	// how every policy comes off a scope at once -- but never by accident.
	draft, err := s.bundles.Draft(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(draft.Policies) == 0 && !req.AllowEmpty {
		writeError(w, r, http.StatusBadRequest, errEmptyPublish)
		return
	}

	// A second person: always for an emergency publish, which skips the
	// soak and the impact gate; for any publish when the tenant has put
	// publishing behind two people. The request pins what is in the draft
	// now, so the approver approves exactly what was reviewed.
	needsApproval := speed == rollout.SpeedEmergency
	// gaps-p8 (GC6): a workspace that approves publishes beyond the pilot
	// ring only starts this one on the pilot ring now, without widening on
	// its own; widening it waits for a second person (gateWiden).
	pilotOnly := false
	if !needsApproval {
		mode, err := s.changes.Mode(r.Context(), p.TenantID, store.ChangeActionBundlePublish)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		needsApproval = mode == store.ChangeModeTwoPerson
		if needsApproval {
			if pilotOnly, err = s.publishBeyondPilot(r.Context(), p.TenantID); err != nil {
				s.fail(w, r, err)
				return
			}
			needsApproval = !pilotOnly
		}
	}
	if needsApproval {
		a, err := s.changes.Request(r.Context(), p, store.ChangeActionBundlePublish, publishParams{
			DeviceGroupID: req.DeviceGroupID, Note: note, Speed: speed, CarryRing: req.CarryRing,
			Draft: bundle.Digest(draft), Policies: len(draft.Policies),
		}, note)
		if err != nil {
			s.changeError(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusAccepted, map[string]any{
			"approval_id": a.ID, "status": a.Status, "action": a.Action, "expires_at": a.ExpiresAt,
			"speed":   speed,
			"message": "This publish needs a second person to approve it before it starts.",
		})
		return
	}

	superseded := s.supersedable(r.Context(), p.TenantID, req.DeviceGroupID)
	opts := rollout.RolloutOptionsFor(speed)
	opts.CarryRing = req.CarryRing
	if pilotOnly {
		// A workspace that approves widening starts on the pilot ring.
		opts.AutoPromote = false
		opts.CarryRing = false
	}
	record, err := s.bundles.PublishWith(r.Context(), p.TenantID, req.DeviceGroupID, &p.UserID, note,
		opts)
	if err != nil {
		if errors.Is(err, bundle.ErrBundleTooLarge) {
			writeError(w, r, http.StatusUnprocessableEntity, err.Error())
			return
		}
		s.fail(w, r, err)
		return
	}

	// Publishing changes what every agent in scope evaluates, so it is on the
	// hash chain like the policy edits that feed it: who shipped which version,
	// to which group, carrying how many rules, and in their words why.
	s.auditOn(r, p, "bundle.publish", "policy_bundle", record.ID.String(),
		publishDetail(record, req.DeviceGroupID, note, speed, superseded))

	writeJSON(w, r, http.StatusCreated, publishResponse{
		BundleID:    record.ID,
		Version:     record.Version,
		PolicyCount: record.PolicyCount,
		CompiledAt:  record.CompiledAt,
		SizeBytes:   len(record.Payload),
		Note:        note,
		Superseded:  superseded,
		Speed:       speed,
	})
}

// publishDetail is the bundle.publish audit entry's detail.
func publishDetail(record store.Bundle, groupID *uuid.UUID, note, speed string, superseded *int64) map[string]any {
	detail := scopeDetail(map[string]any{
		"version":      record.Version,
		"policy_count": record.PolicyCount,
		"size_bytes":   len(record.Payload),
		"speed":        speed,
	}, groupID)
	if note != "" {
		detail["note"] = note
	}
	if superseded != nil {
		detail["superseded_version"] = *superseded
	}
	return detail
}

// publishParams is what an approved bundle.publish applies.
type publishParams struct {
	DeviceGroupID *uuid.UUID `json:"device_group_id,omitempty"`
	Note          string     `json:"note"`
	Speed         string     `json:"speed,omitempty"`
	// CarryRing is the request's carry_ring, kept so the approved publish
	// starts where the requester asked.
	CarryRing bool `json:"carry_ring,omitempty"`
	// Draft is bundle.Digest of what would have been published when this
	// was requested; Policies is how many policies that was, for the
	// approver's list.
	Draft    string `json:"draft,omitempty"`
	Policies int    `json:"policies,omitempty"`
	// RestoreFrom, when set, makes this a restore of that version's content
	// rather than a publish of the draft; Speed and Draft are then unused.
	RestoreFrom *int64 `json:"restore_from,omitempty"`
}

type bundleSummary struct {
	ID           uuid.UUID  `json:"id"`
	Version      int64      `json:"version"`
	GroupID      *uuid.UUID `json:"device_group_id,omitempty"`
	PolicyCount  int        `json:"policy_count"`
	CompiledAt   time.Time  `json:"compiled_at"`
	Note         string     `json:"note,omitempty"`
	RestoredFrom *int64     `json:"restored_from,omitempty"`
	PublishedBy  string     `json:"published_by,omitempty"`
}

func summarize(b store.Bundle) bundleSummary {
	return bundleSummary{
		ID: b.ID, Version: b.Version, GroupID: b.DeviceGroupID,
		PolicyCount: b.PolicyCount, CompiledAt: b.CompiledAt,
		Note: b.Note, RestoredFrom: b.RestoredFrom, PublishedBy: b.CompiledByEmail,
	}
}

func (s *Server) handleListBundles(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	records, err := s.db.ListBundles(r.Context(), tenantID, 50)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	out := make([]bundleSummary, 0, len(records))
	for _, b := range records {
		out = append(out, summarize(b))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"bundles": out})
}

// handleListQuarantinedDevices surfaces devices that stopped checking in. A
// fleet going quiet is the signal that a rollout broke something.
func (s *Server) handleListQuarantinedDevices(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	devices, err := s.db.ListQuarantinedDevices(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"devices": devices})
}
