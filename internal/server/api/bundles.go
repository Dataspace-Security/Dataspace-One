package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

type publishRequest struct {
	// DeviceGroupID selects which group the bundle is for. Null publishes the
	// tenant-wide bundle, which devices in no group receive.
	DeviceGroupID *uuid.UUID `json:"device_group_id,omitempty"`
}

type publishResponse struct {
	BundleID    uuid.UUID `json:"bundle_id"`
	Version     int64     `json:"version"`
	PolicyCount int       `json:"policy_count"`
	CompiledAt  time.Time `json:"compiled_at"`
	SizeBytes   int       `json:"size_bytes"`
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

	record, err := s.bundles.Publish(r.Context(), p.TenantID, req.DeviceGroupID, &p.UserID)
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
	// to which group, carrying how many rules.
	detail := map[string]any{
		"version":      record.Version,
		"policy_count": record.PolicyCount,
		"size_bytes":   len(record.Payload),
		"scope":        "tenant",
	}
	if req.DeviceGroupID != nil {
		detail["scope"] = "device_group"
		detail["device_group_id"] = req.DeviceGroupID.String()
	}
	s.auditOn(r, p, "bundle.publish", "policy_bundle", record.ID.String(), detail)

	writeJSON(w, r, http.StatusCreated, publishResponse{
		BundleID:    record.ID,
		Version:     record.Version,
		PolicyCount: record.PolicyCount,
		CompiledAt:  record.CompiledAt,
		SizeBytes:   len(record.Payload),
	})
}

type bundleSummary struct {
	ID          uuid.UUID  `json:"id"`
	Version     int64      `json:"version"`
	GroupID     *uuid.UUID `json:"device_group_id,omitempty"`
	PolicyCount int        `json:"policy_count"`
	CompiledAt  time.Time  `json:"compiled_at"`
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
		out = append(out, bundleSummary{
			ID: b.ID, Version: b.Version, GroupID: b.DeviceGroupID,
			PolicyCount: b.PolicyCount, CompiledAt: b.CompiledAt,
		})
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
