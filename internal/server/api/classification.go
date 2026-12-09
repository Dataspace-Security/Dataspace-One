package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The classification lifecycle (PRD 1.4): rules that label by writer, the
// workspace's settings, label review and expiry, label history, and the
// downgrade gate on the console's "set a label" command.

func init() {
	// A label downgrade held for a second person is replayed through the
	// same handler once approved (p8_approvals.go): every check runs again
	// as the approver.
	replayRoutes["label.set"] = replayRoute{http.MethodPost, "/api/v1/devices/{id}/label",
		func(s *Server) http.HandlerFunc { return s.handleSetLabelFloor }}
}

func (s *Server) classificationRoutes() {
	s.registerReplayExecutor(store.ChangeActionLabelDowngrade)
	s.mux.Handle("GET /api/v1/classification/settings", s.authenticated(s.handleGetClassificationSettings))
	s.mux.Handle("PUT /api/v1/classification/settings", s.authenticated(s.handlePutClassificationSettings))
	s.mux.Handle("GET /api/v1/classification/rules", s.authenticated(s.handleListClassificationRules))
	s.mux.Handle("POST /api/v1/classification/rules", s.authenticated(s.handleSaveClassificationRule))
	s.mux.Handle("PUT /api/v1/classification/rules/{id}", s.authenticated(s.handleSaveClassificationRule))
	s.mux.Handle("DELETE /api/v1/classification/rules/{id}", s.authenticated(s.handleDeleteClassificationRule))
	s.mux.Handle("GET /api/v1/labels/history", s.authenticated(s.handleLabelHistory))
	s.mux.Handle("GET /api/v1/labels/reviews", s.authenticated(s.handleLabelReviews))
	s.mux.Handle("POST /api/v1/labels/{id}/review", s.authenticated(s.handleReviewLabel))
}

// --- Settings -------------------------------------------------------------

func (s *Server) handleGetClassificationSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
	if !ok {
		return
	}
	cs, err := s.db.ClassificationSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	mode, err := s.changes.Mode(r.Context(), p.TenantID, store.ChangeActionLabelDowngrade)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"label_inheritance": cs.LabelInheritance, "review_days": cs.ReviewDays, "updated_at": cs.UpdatedAt,
		// Whether a downgrade waits for a second person is the change
		// approval setting for label.downgrade, shown here for context.
		"downgrade_approval": mode == store.ChangeModeTwoPerson,
	})
}

func (s *Server) handlePutClassificationSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var in store.ClassificationSettings
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if in.ReviewDays != nil && (*in.ReviewDays < 1 || *in.ReviewDays > 1825) {
		writeError(w, r, http.StatusBadRequest, "review_days must be between 1 and 1825, or left out")
		return
	}
	if err := s.db.SetClassificationSettings(r.Context(), p.TenantID, in, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "classification.settings", "tenant", p.TenantID.String(), map[string]any{
		"label_inheritance": in.LabelInheritance, "review_days": in.ReviewDays,
	})
	s.handleGetClassificationSettings(w, r)
}

// --- Rules ----------------------------------------------------------------

func (s *Server) handleListClassificationRules(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
	if !ok {
		return
	}
	rules, err := s.db.ListClassificationRules(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"rules": rules})
}

// validateClassificationRule checks a rule names a label the workspace has
// and at least one person, group or process, each list bounded.
func (s *Server) validateClassificationRule(ctx context.Context, tenantID uuid.UUID, rule *store.ClassificationRule) error {
	rule.Name = strings.TrimSpace(rule.Name)
	if rule.Name == "" || len(rule.Name) > 200 {
		return errors.New("a rule needs a name of at most 200 characters")
	}
	custom, err := s.db.ListTenantLabels(ctx, tenantID)
	if err != nil {
		return err
	}
	label, ok := detection.ParseLabelNameIn(tenantLabelsAsDetection(custom), rule.Label)
	if !ok {
		return errors.New("label must be PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, HIGHLY_RESTRICTED, " +
			"or one of this workspace's own labels")
	}
	rule.Label = label.Name
	if len(rule.Users)+len(rule.Groups)+len(rule.Processes) == 0 {
		return errors.New("a rule needs at least one user, directory group or process, or it would label nothing")
	}
	for field, list := range map[string][]string{"users": rule.Users, "groups": rule.Groups, "processes": rule.Processes} {
		if err := boundedList(field, list); err != nil {
			return errors.New(strings.TrimPrefix(err.Error(), "match: "))
		}
	}
	if len(rule.Groups) > 0 {
		have, err := s.db.DirectoryGroupsExist(ctx, tenantID, rule.Groups)
		if err != nil {
			return err
		}
		for _, g := range rule.Groups {
			if !have[g] {
				return fmt.Errorf("groups: %q is not a directory group in this workspace", g)
			}
		}
	}
	return nil
}

// handleSaveClassificationRule creates (POST) or replaces (PUT) a rule. Admin,
// audited; devices pick it up on the next publish.
func (s *Server) handleSaveClassificationRule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var rule store.ClassificationRule
	if err := decodeJSON(w, r, &rule); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	rule.ID = uuid.Nil
	if raw := r.PathValue("id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed rule id")
			return
		}
		rule.ID = id
	} else {
		rule.Enabled = true
	}
	if err := s.validateClassificationRule(r.Context(), p.TenantID, &rule); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.db.SaveClassificationRule(r.Context(), p.TenantID, rule, p.UserID)
	switch {
	case errors.Is(err, store.ErrClassificationRuleNotFound):
		writeError(w, r, http.StatusNotFound, "not found")
		return
	case errors.Is(err, store.ErrClassificationRuleNameTaken):
		writeError(w, r, http.StatusConflict, "a classification rule with that name already exists")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "classification.rule_save", "classification_rule", saved.ID.String(), map[string]any{
		"name": saved.Name, "label": saved.Label, "users": len(saved.Users), "groups": saved.Groups,
		"processes": saved.Processes, "enabled": saved.Enabled,
	})
	writeJSON(w, r, http.StatusOK, saved)
}

func (s *Server) handleDeleteClassificationRule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rule id")
		return
	}
	if err := s.db.DeleteClassificationRule(r.Context(), p.TenantID, id); err != nil {
		if errors.Is(err, store.ErrClassificationRuleNotFound) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "classification.rule_delete", "classification_rule", id.String(), map[string]any{})
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}

// --- History and review -----------------------------------------------------

// handleLabelHistory is GET /api/v1/labels/history?device_id=&path=&sha256=:
// every label change for a file on a device, or for every copy of the same
// content. Paths are file names people chose, so the read is for the roles
// that may triage.
func (s *Server) handleLabelHistory(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := store.LabelHistoryFilter{Path: q.Get("path"), SHA256: strings.ToLower(q.Get("sha256"))}
	if raw := q.Get("device_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device id")
			return
		}
		f.DeviceID = &id
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil {
		f.Limit = n
	}
	history, err := s.db.LabelHistory(r.Context(), p.TenantID, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var current *store.FileLabel
	if f.DeviceID != nil && f.Path != "" {
		if fl, found, err := s.db.FileLabelAt(r.Context(), p.TenantID, *f.DeviceID, f.Path); err == nil && found {
			current = &fl
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"history": history, "current": current})
}

// handleLabelReviews is GET /api/v1/labels/reviews[?expired=true]: labels
// with a review date, the overdue first. An expired label is flagged for
// reassessment; it is not changed or removed by expiring.
func (s *Server) handleLabelReviews(w http.ResponseWriter, r *http.Request) {
	p, ok := s.investigatorOr403(w, r)
	if !ok {
		return
	}
	labels, err := s.db.LabelReviews(r.Context(), p.TenantID, r.URL.Query().Get("expired") == "true", 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	expired := 0
	for _, l := range labels {
		if l.Expired {
			expired++
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"labels": labels, "expired": expired})
}

type reviewLabelRequest struct {
	// NextReviewAt is the next review date; nil keeps the label with no
	// further review due.
	NextReviewAt *time.Time `json:"next_review_at"`
	Note         string     `json:"note"`
}

// handleReviewLabel records that a person reassessed a label and kept it.
// Changing it is the "set a label" command, with its downgrade gate.
func (s *Server) handleReviewLabel(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed label id")
		return
	}
	var req reviewLabelRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	now := time.Now().UTC()
	if req.NextReviewAt != nil && !req.NextReviewAt.After(now) {
		writeError(w, r, http.StatusBadRequest, "next_review_at must be in the future")
		return
	}
	if len(req.Note) > 2000 {
		writeError(w, r, http.StatusBadRequest, "note is too long")
		return
	}
	fl, err := s.db.ReviewFileLabel(r.Context(), p.TenantID, id, req.NextReviewAt, p.UserID, p.Email,
		strings.TrimSpace(req.Note), now)
	if errors.Is(err, store.ErrFileLabelNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "label.review", "file_label", id.String(), map[string]any{
		"path": fl.Path, "label": fl.Label, "next_review_at": req.NextReviewAt,
	})
	writeJSON(w, r, http.StatusOK, fl)
}

// --- The downgrade gate -------------------------------------------------------

// minLabelJustification is the shortest justification a downgrade accepts,
// the change approvals' own minimum reason.
const minLabelJustification = 10

// labelChange is what labelChangeGate worked out about a label request.
type labelChange struct {
	from      string
	downgrade bool
}

// labelChangeGate is called by handleSetLabelFloor once the request is
// valid. A label lower than the file's current one -- or clearing a label --
// is a downgrade: it needs a justification, and, when the workspace puts
// label.downgrade behind two-person approval, it is held for a second person
// (202) and replayed through the handler once approved. It reports false when
// it has answered.
func (s *Server) labelChangeGate(w http.ResponseWriter, r *http.Request, p tenancy.Principal, deviceID uuid.UUID,
	req setLabelRequest) (labelChange, bool) {

	current, found, err := s.db.FileLabelAt(r.Context(), p.TenantID, deviceID, req.Path)
	if err != nil {
		s.fail(w, r, err)
		return labelChange{}, false
	}
	if !found || current.Label == "" {
		return labelChange{}, true
	}
	ch := labelChange{from: current.Label}
	custom, err := s.db.ListTenantLabels(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return labelChange{}, false
	}
	labels := tenantLabelsAsDetection(custom)
	cur, okCur := detection.ParseLabelNameIn(labels, current.Label)
	switch {
	case req.Label == "":
		ch.downgrade = true
	case okCur:
		next, _ := detection.ParseLabelNameIn(labels, req.Label)
		ch.downgrade = next.Rank < cur.Rank
	}
	if !ch.downgrade {
		return ch, true
	}
	if len(strings.TrimSpace(req.Justification)) < minLabelJustification {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("this lowers the file's label from %s, which needs "+
			"a justification of at least %d characters", current.Label, minLabelJustification))
		return labelChange{}, false
	}
	body, err := json.Marshal(req)
	if err != nil {
		s.fail(w, r, err)
		return labelChange{}, false
	}
	target := req.Label
	if target == "" {
		target = "no label"
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionLabelDowngrade, "label.set",
		map[string]string{"id": deviceID.String()}, body,
		fmt.Sprintf("lower the label of %s from %s to %s", req.Path, current.Label, target)) {
		return labelChange{}, false
	}
	return ch, true
}

// recordManualLabel keeps the label set by hand in the file's label history,
// with the justification, the review date and, for a replayed approval, the
// approval that let it through.
func (s *Server) recordManualLabel(ctx context.Context, p tenancy.Principal, deviceID uuid.UUID, req setLabelRequest, ch labelChange) {
	now := time.Now().UTC()
	review := req.ReviewDueAt
	if review == nil && req.Label != "" {
		if cs, err := s.db.ClassificationSettings(ctx, p.TenantID); err == nil && cs.ReviewDays != nil {
			due := now.Add(time.Duration(*cs.ReviewDays) * 24 * time.Hour)
			review = &due
		}
	}
	m := store.ManualLabel{
		DeviceID: deviceID, Path: req.Path, FromLabel: ch.from, Label: strings.ToUpper(req.Label),
		Justification: strings.TrimSpace(req.Justification), ReviewDueAt: review,
		ActorID: p.UserID, ActorEmail: p.Email,
	}
	if ra, ok := ctx.Value(replayAuditKey{}).(replayAudit); ok && ra.approvalID != uuid.Nil {
		id := ra.approvalID
		m.ChangeApprovalID = &id
	}
	if err := s.db.RecordManualLabel(ctx, p.TenantID, m, now); err != nil {
		s.log.Warn("label history not recorded", "tenant", p.TenantID, "device", deviceID, "err", err)
	}
}
