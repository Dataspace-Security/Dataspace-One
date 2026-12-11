package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// retentionRequest is the settings body. Pointers so that omitting a field
// leaves it alone: a console form that only edits the evidence window must not
// silently reset the other two to whatever it last read.
type retentionRequest struct {
	EventDays    *int `json:"event_days"`
	EvidenceDays *int `json:"evidence_days"`
	IncidentDays *int `json:"incident_days"`
	// LakeDays is the log-lake window. Omitted by clients that predate it,
	// which leaves the stored (or default) value untouched.
	LakeDays *int `json:"lake_days"`
	// ActivityDays is the activity-log archive window (0641). Omitted by
	// clients that predate it, which leaves the stored value untouched.
	ActivityDays *int `json:"activity_days"`
	// Reason is why the windows are changing. It is recorded on the audit
	// row and is required whenever any window gets shorter (RET-1), and when
	// the workspace requires a second person to approve retention changes
	// (change_approval_settings) it is the request's reason.
	Reason string `json:"reason"`
}

// handleGetRetention returns the tenant's windows, or the defaults.
//
// Not admin-gated. What a DLP vendor does with your data and for how long is
// exactly the question an auditor is here to answer, and the flag saying whether
// the numbers were chosen or shipped is part of that answer.
func (s *Server) handleGetRetention(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	settings, err := s.db.RetentionSettingsFor(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoRetentionSettings) {
		settings = retention.Defaults
		settings.TenantID = tenantID
	} else if err != nil {
		s.fail(w, r, err)
		return
	}

	planCap := billing.TenantRetentionCap(r.Context(), s.db, tenantID)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"retention": settings,
		// The most days of history the tenant's plan keeps, 0 for no cap. The
		// sweeper deletes at the shorter of this and the configured window, so
		// a window longer than the plan's is a setting that takes no effect;
		// the console says so rather than show 400 days beside a plan that
		// keeps 30.
		"plan_cap_days": planCap,
		// Every kind of data, configurable or not, with what applies to it:
		// Settings > Data retention.
		"classes": retentionClasses(settings, planCap),
		// The bounds, so the console can label the field rather than let the
		// user discover the floor by being refused.
		"limits": map[string]int{
			"min_event_days":    retention.MinEventDays,
			"min_evidence_days": retention.MinEvidenceDays,
			"min_incident_days": retention.MinIncidentDays,
			"min_lake_days":     retention.MinLakeDays,
			"max_days":          retention.MaxDays,
		},
		// What the sweep does not touch, stated to whoever reads this page
		// rather than only in a doc. A settings page that lists three classes
		// invites the reader to assume it lists all of them.
		// Prose, not identifiers: this goes on a page an auditor reads, and
		// "audit_log — append-only by grant" is a column name shown to somebody
		// who does not have the schema.
		"not_swept": []map[string]string{
			{
				"class": "The audit log",
				"reason": "kept indefinitely. No application role can delete a row -- " +
					"it is append-only by grant and hash-chained, so trimming it would " +
					"break the verification it exists for",
			},
			{
				"class":  "Quarantined files",
				"reason": "there is no server-side quarantine store yet, so there is nothing to sweep",
			},
		},
	})
}

// handleSetRetention changes the windows.
//
// Admin-only and audited. Shortening retention destroys evidence, and an
// investigation that finds the events gone deserves a record of who decided
// that and when.
func (s *Server) handleSetRetention(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RetentionChange)
	if !ok {
		return
	}

	var req retentionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}

	// Start from what is stored, so a partial body is a partial change.
	before, err := s.storedRetention(r, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	current, clamped := proposedRetention(before, req)
	current.TenantID = p.TenantID
	current.UpdatedBy = &p.UserID

	if err := retention.Validate(current); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// A shorter window permanently deletes data at the next sweep, so it
	// needs a stated reason, which goes on the audit row. The console always
	// asks for one before it sends a shortening; this holds API clients to
	// the same rule. Lengthening a window loses nothing and needs no reason.
	req.Reason = strings.TrimSpace(req.Reason)
	if len(shortenedWindows(before, current)) > 0 && req.Reason == "" {
		writeError(w, r, http.StatusBadRequest,
			"shortening a retention window permanently deletes data at the next sweep, so give a reason for the change")
		return
	}

	// Two-person mode parks the validated change for a second person; the
	// default (direct) falls through unchanged.
	if s.gateChange(w, r, p, store.ChangeActionRetention, retentionParams{
		EventDays: current.EventDays, EvidenceDays: current.EvidenceDays,
		IncidentDays: current.IncidentDays, LakeDays: current.LakeDays, ActivityDays: current.ActivityDays,
	}, req.Reason) {
		return
	}

	saved, err := s.db.PutRetentionSettings(r.Context(), current)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// Both sides of the change. "Retention is 30 days" is a fact; "retention was
	// cut from 400 days to 30" is the sentence an auditor is looking for.
	s.auditChange(r, p, "retention.configure", "tenant", p.TenantID.String(), map[string]any{
		"event_days":    map[string]int{"from": before.EventDays, "to": saved.EventDays},
		"evidence_days": map[string]int{"from": before.EvidenceDays, "to": saved.EvidenceDays},
		"incident_days": map[string]int{"from": before.IncidentDays, "to": saved.IncidentDays},
		"lake_days":     map[string]int{"from": before.LakeDays, "to": saved.LakeDays},
		"activity_days": map[string]int{"from": before.ActivityDays, "to": saved.ActivityDays},
		"was_default":   before.Default,
		// A window we shortened rather than the administrator is exactly the
		// thing they should be able to find later, when they wonder why evidence
		// stopped being kept as long as they thought.
		"evidence_clamped_to_event_window": clamped,
		// RET-1: which windows got shorter, and the reason the console
		// asks for before it sends a shortening. Both are what an
		// investigation that finds the events gone reads first.
		"shortened": shortenedWindows(before, saved),
		"reason":    req.Reason,
	}, retentionState(before), retentionState(saved))

	writeJSON(w, r, http.StatusOK, map[string]any{
		"retention": saved,
		"clamped":   clamped,
	})
}

// storedRetention is the tenant's stored windows, or the shipped defaults
// when it never chose.
func (s *Server) storedRetention(r *http.Request, tenantID uuid.UUID) (store.RetentionSettings, error) {
	current, err := s.db.RetentionSettingsFor(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoRetentionSettings) {
		return retention.Defaults, nil
	}
	return current, err
}

// proposedRetention applies a (partial) request to what is stored, the way
// PUT /api/v1/retention stores it.
//
// Shortening the event window below the evidence window is not a
// contradiction unless the caller asked for both. Evidence is a column on
// the event row, so the row's deletion takes it either way -- the stored
// number is the only thing that can be wrong. Clamping makes it true;
// refusing would mean an administrator asking to keep events for 45 days
// gets an error about a field they did not mention.
//
// Only when they did not name it. Asking for 45 and 90 in the same body is a
// genuine contradiction and is refused by retention.Validate, with the reason.
func proposedRetention(current store.RetentionSettings, req retentionRequest) (store.RetentionSettings, bool) {
	if req.EventDays != nil {
		current.EventDays = *req.EventDays
	}
	if req.EvidenceDays != nil {
		current.EvidenceDays = *req.EvidenceDays
	}
	if req.IncidentDays != nil {
		current.IncidentDays = *req.IncidentDays
	}
	if req.LakeDays != nil {
		current.LakeDays = *req.LakeDays
	}
	if req.ActivityDays != nil {
		current.ActivityDays = *req.ActivityDays
	}
	clamped := false
	if req.EvidenceDays == nil && current.EvidenceDays > current.EventDays {
		current.EvidenceDays = current.EventDays
		clamped = true
	}
	return current, clamped
}

// shortenedWindows names the classes whose window got shorter, in the
// order the settings page lists them.
func shortenedWindows(before, after store.RetentionSettings) []string {
	out := []string{}
	if after.EventDays < before.EventDays {
		out = append(out, "events")
	}
	if after.EvidenceDays < before.EvidenceDays {
		out = append(out, "evidence")
	}
	if after.LakeDays < before.LakeDays {
		out = append(out, "lake")
	}
	if after.ActivityDays < before.ActivityDays {
		out = append(out, "activity")
	}
	if after.IncidentDays < before.IncidentDays {
		out = append(out, "incidents")
	}
	return out
}

// retentionImpactClass is one window in a proposed change, and roughly how
// much the next sweep would delete under it.
type retentionImpactClass struct {
	Key       string `json:"key"`
	Field     string `json:"field"`
	FromDays  int    `json:"from_days"`
	ToDays    int    `json:"to_days"`
	Shortened bool   `json:"shortened"`
	// Rows is how many rows the next sweep would delete (events, incidents)
	// or clear (match evidence) at the new window; nil when the server
	// cannot count it (the log lake is objects in a bucket, not rows) or
	// the window is not getting shorter.
	Rows *int64 `json:"rows"`
	// RowsCapped says the count stopped at store.RetentionImpactCap: there
	// are at least that many.
	RowsCapped bool `json:"rows_capped,omitempty"`
}

// handleRetentionImpact is the preview the console shows before it sends a
// shortening (RET-1): for each window, the old and new number of days and
// roughly how many rows the next sweep would remove at the new one. Nothing
// is stored. Same permission as the change itself.
//
// POST /api/v1/retention/impact  (the PUT /api/v1/retention body)
func (s *Server) handleRetentionImpact(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RetentionChange)
	if !ok {
		return
	}
	var req retentionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	before, err := s.storedRetention(r, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	after, clamped := proposedRetention(before, req)
	if err := retention.Validate(after); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	// The sweep applies the shorter of the window and the plan's cap, so the
	// count is taken at the window the sweep will actually use.
	planCap := billing.TenantRetentionCap(r.Context(), s.db, p.TenantID)
	eff := retention.CapToPlan(after, planCap)
	now := time.Now()
	cutoff := func(days int) time.Time { return now.Add(-time.Duration(days) * 24 * time.Hour) }

	classes := []retentionImpactClass{
		{Key: "events", Field: "event_days", FromDays: before.EventDays, ToDays: after.EventDays},
		{Key: "evidence", Field: "evidence_days", FromDays: before.EvidenceDays, ToDays: after.EvidenceDays},
		{Key: "lake", Field: "lake_days", FromDays: before.LakeDays, ToDays: after.LakeDays},
		{Key: "incidents", Field: "incident_days", FromDays: before.IncidentDays, ToDays: after.IncidentDays},
	}
	var q store.RetentionImpactQuery
	for i := range classes {
		c := &classes[i]
		c.Shortened = c.ToDays < c.FromDays
		if !c.Shortened {
			continue
		}
		switch c.Key {
		case "events":
			q.EventsBefore = cutoff(eff.EventDays)
		case "evidence":
			q.EvidenceBefore = cutoff(eff.EvidenceDays)
		case "incidents":
			q.IncidentsBefore = cutoff(eff.IncidentDays)
		}
	}
	counts, err := s.db.RetentionImpact(r.Context(), p.TenantID, q)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for i := range classes {
		c := &classes[i]
		if !c.Shortened {
			continue
		}
		var n int64
		switch c.Key {
		case "events":
			n = counts.Events
		case "evidence":
			n = counts.Evidence
		case "incidents":
			n = counts.Incidents
		default:
			continue
		}
		c.Rows = &n
		c.RowsCapped = n >= store.RetentionImpactCap
	}

	body := map[string]any{
		"classes":       classes,
		"clamped":       clamped,
		"plan_cap_days": planCap,
	}
	// A hold in force means the sweep deletes nothing it covers, whatever the
	// windows say; the counts above already leave held rows out.
	if hold, err := s.db.GetLegalHold(r.Context(), p.TenantID); err == nil {
		body["legal_hold"] = hold.Scope
	}
	writeJSON(w, r, http.StatusOK, body)
}

// handleGetLegalHold answers "is deletion frozen for this tenant -- retention
// and DSAR erasure -- and since when". Open read, like the retention windows: whether a product is
// keeping an investigation's records is exactly the question a regulator or an
// auditor asks, and the reason and holder are part of the answer.
func (s *Server) handleGetLegalHold(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	hold, err := s.db.GetLegalHold(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoLegalHold) {
		writeJSON(w, r, http.StatusOK, map[string]any{"legal_hold": nil})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"legal_hold": hold})
}

// handleSetLegalHold freezes retention deletion of everything in the
// workspace, and makes DSAR erasure keep everything of the person it names
// (store.EraseSubjectDataBy). Owner only, a fresh second
// factor, and on the audit chain: it is the one switch that stops the
// retention clock from finishing a still-open investigation, and "who decided
// to keep the records, and why" is asked under pressure, not "which uuid".
func (s *Server) handleSetLegalHold(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
		// gaps-p8 (GC10): scope "workspace" (default) or "scoped" with
		// the people and devices the hold covers.
		legalHoldScopeRequest
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	scope, msg := s.parseLegalHoldScope(r, p.TenantID, req.legalHoldScopeRequest)
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	// The reason is the part of the hold a reviewer reads later ("why were
	// these records kept?"), so a hold without one is refused rather than
	// stored blank.
	if req.Reason == "" {
		writeError(w, r, http.StatusBadRequest, "a legal hold needs a reason")
		return
	}
	if !s.requireStepUp(w, r, p, "retention.legal_hold") {
		return
	}
	var prior *store.LegalHold
	if h, err := s.db.GetLegalHold(r.Context(), p.TenantID); err == nil {
		prior = &h
	} else if !errors.Is(err, store.ErrNoLegalHold) {
		s.fail(w, r, err)
		return
	}
	hold, err := s.db.SetScopedLegalHold(r.Context(), p.TenantID, p.UserID, req.Reason, scope)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	covers := "deletion frozen for all incidents, open and resolved"
	if hold.Scope == store.LegalHoldScoped {
		covers = "deletion frozen for the named people and devices"
	}
	s.auditChange(r, p, "retention.legal_hold", "tenant", p.TenantID.String(), map[string]any{
		"reason":    hold.Reason,
		"held_at":   hold.HeldAt,
		"scope":     hold.Scope,
		"people":    len(hold.People),
		"devices":   len(hold.DeviceIDs),
		"incidents": covers,
	}, holdState(prior), holdState(&hold))
	writeJSON(w, r, http.StatusOK, map[string]any{"legal_hold": hold})
}

// handleReleaseLegalHold re-enables retention deletion and DSAR erasure. It
// erases nothing itself: data an erasure request kept during the hold is
// erased by a new request after the release. Owner only and stepped
// up, so that lifting the protection is held to the same bar as the one that
// froze it; the audit chain records the release with the reason that set the
// hold, so a reviewer can read the whole interval.
func (s *Server) handleReleaseLegalHold(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	if !s.requireStepUp(w, r, p, "retention.legal_hold_release") {
		return
	}
	var prior *store.LegalHold
	if h, err := s.db.GetLegalHold(r.Context(), p.TenantID); err == nil {
		prior = &h
	} else if !errors.Is(err, store.ErrNoLegalHold) {
		s.fail(w, r, err)
		return
	}
	removed, err := s.db.ReleaseLegalHold(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditChange(r, p, "retention.legal_hold_release", "tenant", p.TenantID.String(), map[string]any{
		"removed": removed,
	}, holdState(prior), holdState(nil))
	writeJSON(w, r, http.StatusOK, map[string]any{"released": removed})
}

// retentionState is the windows as the Audit log's before → after panel
// shows them (gaps-p8).
func retentionState(r store.RetentionSettings) map[string]any {
	return map[string]any{
		"event_days": r.EventDays, "evidence_days": r.EvidenceDays,
		"incident_days": r.IncidentDays, "lake_days": r.LakeDays,
	}
}
