package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/coaching"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Employee privacy: pseudonyms until a case is opened, coaching notes, and
// employees' own "Report as false positive". See internal/server/people for
// the display rule and internal/coaching for the notes.

// --- Who sees what -----------------------------------------------------------

// peopleView is how the caller sees user references: as recorded when the
// tenant does not pseudonymise or the caller holds people.identify, as
// pseudonyms otherwise. Every list that shows a user asks this. A failure
// to work it out hides every user rather than showing real names.
//
// Under four-eyes reveal (PRD 38) people.identify no longer shows names:
// a standing permission to see every name is exactly the one-person reveal
// the rule exists to remove. Owners then see names the way everyone else
// does -- through an approved request.
func (s *Server) peopleView(r *http.Request) people.View {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		return people.Opaque()
	}
	view, err := s.people.ForTenant(r.Context(), p.TenantID)
	if err != nil {
		s.log.Warn("could not read the pseudonym setting; hiding users", "err", err)
		return people.Opaque()
	}
	if !view.Pseudonymous() {
		return view
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		return people.Opaque()
	}
	if set.Has(rbac.PeopleIdentify) {
		settings, err := s.db.PrivacySettings(r.Context(), p.TenantID)
		if err != nil {
			return people.Opaque()
		}
		if !settings.FourEyes() {
			return people.Plain()
		}
	}
	return view
}

// incidentRow is an incident as a list shows it.
type incidentRow struct {
	store.Incident
	// UserPseudonymous says UserRef is a pseudonym, not the recorded user.
	UserPseudonymous bool `json:"user_pseudonymous,omitempty"`
	// IdentityRevealed says an analyst has opened or assigned the case, so
	// its user is shown as recorded whatever the setting.
	IdentityRevealed bool `json:"identity_revealed,omitempty"`
	// EmployeeFPReports counts the events in this incident that the
	// employee reported as a false positive from the block or warn message.
	EmployeeFPReports int `json:"employee_fp_reports"`
	// Tickets are the ServiceNow and Jira records made for this incident,
	// with their keys and links (0111).
	Tickets []store.IncidentTicket `json:"tickets,omitempty"`
	// Summary is the incident's top event in brief -- file, matches,
	// destination -- for the queue's plain "What happened" sentence.
	Summary *store.IncidentSummary `json:"summary,omitempty"`
	// RepeatOffender says the person on this incident reached the
	// workspace's repeat-offender threshold (PRD 4/5): an indicator for the
	// reviewer, never a verdict (Rule 23). RepeatIncidents is their count
	// over the window.
	RepeatOffender  bool `json:"repeat_offender,omitempty"`
	RepeatIncidents int  `json:"repeat_incidents,omitempty"`
}

// incidentRows shows incidents under the caller's view, with the employee
// false-positive count each carries.
func (s *Server) incidentRows(r *http.Request, incidents []store.Incident) ([]incidentRow, error) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, len(incidents))
	for i, inc := range incidents {
		ids[i] = inc.ID
	}
	revealed, err := s.db.RevealedIncidents(r.Context(), tenantID, ids)
	if err != nil {
		return nil, err
	}
	reports, err := s.db.IncidentEmployeeReportCounts(r.Context(), tenantID, ids)
	if err != nil {
		return nil, err
	}
	tickets, err := s.db.IncidentTicketsFor(r.Context(), tenantID, ids)
	if err != nil {
		return nil, err
	}
	summaries, err := s.db.IncidentSummaries(r.Context(), tenantID, ids)
	if err != nil {
		return nil, err
	}
	repeat, err := s.repeatCounts(r, tenantID, incidents)
	if err != nil {
		return nil, err
	}
	view := s.peopleView(r)
	out := make([]incidentRow, len(incidents))
	for i, inc := range incidents {
		row := incidentRow{Incident: inc, IdentityRevealed: revealed[inc.ID], EmployeeFPReports: reports[inc.ID],
			Tickets: tickets[inc.ID]}
		if n := repeat[inc.UserRef]; n > 0 && inc.UserRef != "" {
			row.RepeatOffender, row.RepeatIncidents = true, n
		}

		row.UserRef, row.UserPseudonymous = view.User(inc.UserRef, row.IdentityRevealed)
		if sum, ok := summaries[inc.ID]; ok {
			// A path or a destination can name the person (a home folder),
			// so both are shown under the same view as the user.
			sum.ObjectPath = view.Path(sum.ObjectPath, row.IdentityRevealed)
			sum.DestinationDetail = view.Path(sum.DestinationDetail, row.IdentityRevealed)
			row.Summary = &sum
		}
		out[i] = row
	}
	return out, nil
}

// eventRow is an event as a list shows it.
type eventRow struct {
	store.Event
	// UserPseudonymous says ActorUser is a pseudonym.
	UserPseudonymous bool `json:"user_pseudonymous,omitempty"`
	// EmployeeFPReport is set when the employee reported this event as a
	// false positive from the message it showed them.
	EmployeeFPReport *store.EmployeeReport `json:"employee_fp_report,omitempty"`
}

// eventRows shows events under the caller's view: an event in an opened
// case shows its user as recorded.
func (s *Server) eventRows(r *http.Request, events []store.Event) ([]eventRow, error) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		return nil, err
	}
	keys := make([]store.EventKey, len(events))
	var incidentIDs []uuid.UUID
	for i, e := range events {
		keys[i] = store.EventKey{DeviceID: e.DeviceID, EventID: e.EventID}
		if e.IncidentID != nil {
			incidentIDs = append(incidentIDs, *e.IncidentID)
		}
	}
	reports, err := s.db.EmployeeReportsFor(r.Context(), tenantID, keys)
	if err != nil {
		return nil, err
	}
	view := s.peopleView(r)
	revealed := map[uuid.UUID]bool{}
	if view.Pseudonymous() {
		if revealed, err = s.db.RevealedIncidents(r.Context(), tenantID, incidentIDs); err != nil {
			return nil, err
		}
	}
	out := make([]eventRow, len(events))
	for i, e := range events {
		row := eventRow{Event: e}
		if rep, ok := reports[keys[i]]; ok {
			row.EmployeeFPReport = &rep
		}
		open := e.IncidentID != nil && revealed[*e.IncidentID]
		row.ActorUser, row.UserPseudonymous = view.User(e.ActorUser, open)
		// An unverified mailbox names a person as plainly as a user does, so
		// it is hidden the same way.
		row.UnverifiedMailbox, _ = view.User(e.UnverifiedMailbox, open)
		row.ObjectPath = view.Path(e.ObjectPath, open)
		row.RiskFactors = truthfulFactors(e.RiskFactors, e.Enforced)
		row.DestinationDetail = view.Path(e.DestinationDetail, open)
		out[i] = row
	}
	return out, nil
}

// showLakeRecord is a lake record under a view: the user, and the account
// name in a home-directory path.
func showLakeRecord(view people.View, rec lake.Record) lake.Record {
	rec.ActorUser, _ = view.User(rec.ActorUser, false)
	rec.ObjectPath = view.Path(rec.ObjectPath, false)
	rec.DestinationDetail = view.Path(rec.DestinationDetail, false)
	return rec
}

// approvalRow is an approval request as a list shows it.
type approvalRow struct {
	store.ApprovalRequest
	UserPseudonymous bool `json:"user_pseudonymous,omitempty"`
}

func (s *Server) approvalRows(r *http.Request, approvals []store.ApprovalRequest) []approvalRow {
	view := s.peopleView(r)
	out := make([]approvalRow, len(approvals))
	for i, a := range approvals {
		row := approvalRow{ApprovalRequest: a}
		row.ActorUser, row.UserPseudonymous = view.User(a.ActorUser, false)
		row.ObjectPath = view.Path(a.ObjectPath, false)
		out[i] = row
	}
	return out
}

// revealOnOpen records that an analyst opened a case -- assigned it, moved
// it into investigation, or opened it explicitly -- when the tenant shows
// pseudonyms: from then on the case shows its real user, and the moment is
// audited as a reveal. Nothing is recorded while pseudonyms are off: there
// is nothing to reveal. Best-effort after the action it follows; a failure
// is logged and leaves the case pseudonymous.
func (s *Server) revealOnOpen(r *http.Request, p tenancy.Principal, incidentID uuid.UUID, via string) {
	view, err := s.people.ForTenant(r.Context(), p.TenantID)
	if err != nil || !view.Pseudonymous() {
		return
	}
	// Under four-eyes, assigning or opening a case reveals nothing: a name
	// is shown only after a second person approves a request.
	if on, _, err := s.fourEyesOn(r, p.TenantID); err != nil || on {
		return
	}
	_, first, err := s.db.RevealIncidentIdentity(r.Context(), p.TenantID, incidentID, p.UserID, time.Now())
	if err != nil {
		s.log.Warn("could not record an identity reveal", "incident_id", incidentID, "err", err)
		return
	}
	if first {
		s.auditOn(r, p, "incident.identity_reveal", "incident", incidentID.String(), map[string]any{"via": via})
	}
}

// handleRevealIncident opens a case for the purpose of seeing who it is
// about: POST /api/v1/incidents/{id}/reveal. Triage roles only; audited the
// first time, like every other way of opening a case.
func (s *Server) handleRevealIncident(w http.ResponseWriter, r *http.Request) {
	p, incidentID, ok := s.triageOr403(w, r)
	if !ok {
		return
	}
	view, err := s.people.ForTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !view.Pseudonymous() {
		inc, err := s.db.GetIncident(r.Context(), p.TenantID, incidentID)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "no such incident")
			return
		}
		writeJSON(w, r, http.StatusOK, map[string]any{"user_ref": inc.UserRef, "identity_revealed": true})
		return
	}
	if on, _, err := s.fourEyesOn(r, p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	} else if on {
		s.auditOn(r, p, "incident.identity_reveal_refused", "incident", incidentID.String(),
			map[string]any{"why": "four_eyes"})
		writeJSON(w, r, http.StatusConflict, map[string]any{
			"error":             "seeing who this case is about needs a second person: request a reveal, and another member approves it",
			"requires_approval": true,
		})
		return
	}
	ref, first, err := s.db.RevealIncidentIdentity(r.Context(), p.TenantID, incidentID, p.UserID, time.Now())
	if errors.Is(err, store.ErrIncidentNotFound) {
		writeError(w, r, http.StatusNotFound, "no such incident")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if first {
		s.auditOn(r, p, "incident.identity_reveal", "incident", incidentID.String(), map[string]any{"via": "open"})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"user_ref": ref, "identity_revealed": true})
}

// maskedEvidence holds stored match evidence -- a JSON array of
// {detector, redacted, count} -- to masked match text only: each "redacted"
// value passes detection.EnsureMasked, and every field but those three is
// dropped. Hash-only evidence (policy.EvidenceHash) has no "redacted" and a
// content_sha256 instead, which is kept only when it is a SHA-256 in hex.
// An error means the bytes are not that array, and nothing is shown.
func maskedEvidence(raw []byte) ([]byte, error) {
	var items []struct {
		Detector      string `json:"detector"`
		Redacted      string `json:"redacted,omitempty"`
		Count         int    `json:"count"`
		ContentSHA256 string `json:"content_sha256,omitempty"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].Redacted != "" {
			items[i].Redacted = detection.EnsureMasked(items[i].Redacted)
		}
		if !isSHA256Hex(items[i].ContentSHA256) {
			items[i].ContentSHA256 = ""
		}
	}
	if items == nil {
		return []byte("[]"), nil
	}
	return json.Marshal(items)
}

// isSHA256Hex reports whether s is 64 lowercase hexadecimal characters.
func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// --- Settings ----------------------------------------------------------------

type privacySettingsResponse struct {
	store.PrivacySettings
	// PseudonymsAvailable is false on a deployment with no key-encryption
	// key: there is nothing to seal a pseudonym key with, so the switch
	// cannot be turned on.
	PseudonymsAvailable bool `json:"pseudonyms_available"`
	// MayIdentify says the caller sees real names whatever the setting.
	MayIdentify bool `json:"may_identify"`
}

func (s *Server) privacyResponse(r *http.Request, p tenancy.Principal) (privacySettingsResponse, error) {
	settings, err := s.db.PrivacySettings(r.Context(), p.TenantID)
	if err != nil {
		return privacySettingsResponse{}, err
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		return privacySettingsResponse{}, err
	}
	return privacySettingsResponse{
		PrivacySettings: settings, PseudonymsAvailable: s.sealer != nil,
		MayIdentify: set.Has(rbac.PeopleIdentify),
	}, nil
}

// handleGetPrivacy: GET /api/v1/privacy. Every role may read it: an
// analyst should know whether the names they see are pseudonyms.
func (s *Server) handleGetPrivacy(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	resp, err := s.privacyResponse(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, resp)
}

// handleSetPrivacy: PUT /api/v1/privacy {"coaching_enabled", "pseudonymise_users"}.
// Either field may be left out. Coaching is a policy-publishing matter.
// Pseudonyms are governance: turning them off shows every analyst every
// name, so changing that switch takes rbac.manage (owners), which an
// elevation never grants. Audited either way.
func (s *Server) handleSetPrivacy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	var req struct {
		CoachingEnabled        *bool `json:"coaching_enabled"`
		PseudonymiseUsers      *bool `json:"pseudonymise_users"`
		RevealRequiresApproval *bool `json:"reveal_requires_approval"`
		RevealWindowHours      *int  `json:"reveal_window_hours"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	before, err := s.db.PrivacySettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	after := before
	if req.CoachingEnabled != nil {
		after.CoachingEnabled = *req.CoachingEnabled
	}
	var sealedKey []byte
	if req.PseudonymiseUsers != nil && *req.PseudonymiseUsers != before.PseudonymiseUsers {
		if p, ok = s.requireWith(w, r, rbac.RBACManage,
			"only an owner can change whether names are shown as pseudonyms"); !ok {
			return
		}
		after.PseudonymiseUsers = *req.PseudonymiseUsers
		if after.PseudonymiseUsers {
			if _, existing, err := s.db.PseudonymSettings(r.Context(), p.TenantID); err != nil {
				s.fail(w, r, err)
				return
			} else if len(existing) == 0 {
				if sealedKey, err = s.people.NewKey(r.Context()); err != nil {
					if errors.Is(err, people.ErrNoSealer) {
						writeError(w, r, http.StatusConflict, err.Error())
						return
					}
					s.fail(w, r, err)
					return
				}
			}
		}
	}
	// Who may see names, and for how long: governance, like the pseudonym
	// switch itself. Turning four-eyes off lets one analyst see a name.
	if (req.RevealRequiresApproval != nil && *req.RevealRequiresApproval != before.RevealRequiresApproval) ||
		(req.RevealWindowHours != nil && *req.RevealWindowHours != before.RevealWindowHours) {
		if p, ok = s.requireWith(w, r, rbac.RBACManage,
			"only an owner can change who may reveal a name and for how long"); !ok {
			return
		}
		if req.RevealRequiresApproval != nil {
			after.RevealRequiresApproval = *req.RevealRequiresApproval
		}
		if req.RevealWindowHours != nil {
			if *req.RevealWindowHours < 1 || *req.RevealWindowHours > 168 {
				writeError(w, r, http.StatusBadRequest, "the reveal window is between 1 and 168 hours")
				return
			}
			after.RevealWindowHours = *req.RevealWindowHours
		}
	}
	by := p.UserID
	if err := s.db.SetPrivacySettings(r.Context(), p.TenantID, after, sealedKey, &by, time.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	if after.RevealRequiresApproval != before.RevealRequiresApproval || after.RevealWindowHours != before.RevealWindowHours {
		if err := s.db.SetRevealSettings(r.Context(), p.TenantID, after.RevealRequiresApproval,
			after.RevealWindowHours, &by, time.Now()); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	s.auditOn(r, p, "privacy.update", "tenant", p.TenantID.String(), map[string]any{
		"coaching_enabled":   map[string]bool{"from": before.CoachingEnabled, "to": after.CoachingEnabled},
		"pseudonymise_users": map[string]bool{"from": before.PseudonymiseUsers, "to": after.PseudonymiseUsers},
		"reveal_requires_approval": map[string]bool{
			"from": before.RevealRequiresApproval, "to": after.RevealRequiresApproval},
		"reveal_window_hours": map[string]int{"from": before.RevealWindowHours, "to": after.RevealWindowHours},
	})
	resp, err := s.privacyResponse(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, resp)
}

// --- Coaching notes -----------------------------------------------------------

type coachingNoteRow struct {
	coaching.Info
	Override *store.CoachingOverride `json:"override,omitempty"`
}

// handleGetCoaching: GET /api/v1/coaching. The shipped notes in both
// languages, each with the tenant's override if it has one, and whether
// coaching is on. Any role may read it.
func (s *Server) handleGetCoaching(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	settings, err := s.db.PrivacySettings(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	overrides, err := s.db.CoachingOverrides(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	byTopic := map[string]store.CoachingOverride{}
	for _, o := range overrides {
		byTopic[o.Topic] = o
	}
	notes := []coachingNoteRow{}
	for _, info := range coaching.Catalogue() {
		row := coachingNoteRow{Info: info}
		if o, ok := byTopic[info.Topic]; ok {
			row.Override = &o
		}
		notes = append(notes, row)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"enabled": settings.CoachingEnabled, "max_chars": coaching.MaxTextChars, "notes": notes,
	})
}

// handleSetCoachingOverride: PUT /api/v1/coaching/{topic} {"text_en", "text_hi"}.
// Both empty removes the override. Reaches devices with the next publish,
// because it travels in the signed bundle.
func (s *Server) handleSetCoachingOverride(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	topic := r.PathValue("topic")
	if !coaching.Known(topic) {
		writeError(w, r, http.StatusNotFound, "no such coaching note")
		return
	}
	var req struct {
		TextEN string `json:"text_en"`
		TextHI string `json:"text_hi"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	en, hi := strings.TrimSpace(req.TextEN), strings.TrimSpace(req.TextHI)
	for lang, text := range map[string]string{"English": en, "Hindi": hi} {
		if !utf8.ValidString(text) || utf8.RuneCountInString(text) > coaching.MaxTextChars {
			writeError(w, r, http.StatusBadRequest,
				"the "+lang+" text is limited to "+strconv.Itoa(coaching.MaxTextChars)+" characters")
			return
		}
	}
	by := p.UserID
	if err := s.db.SetCoachingOverride(r.Context(), p.TenantID, topic, en, hi, &by, time.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "coaching.override", "coaching_note", topic, map[string]any{
		"english": en != "", "hindi": hi != "",
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"topic": topic, "text_en": en, "text_hi": hi})
}

// --- Employee false-positive reports ----------------------------------------

// handleEmployeeReportSummary: GET /api/v1/false-positive-reports/summary?days=30.
// Per policy, how many of its decisions the employees it stopped reported as
// false positives -- the tuning signal. Counts only; comments are read on the
// events themselves.
func (s *Server) handleEmployeeReportSummary(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	days := 30
	if raw := r.URL.Query().Get("days"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 365 {
			writeError(w, r, http.StatusBadRequest, "days must be between 1 and 365")
			return
		}
		days = n
	}
	since := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	policies, err := s.db.EmployeeReportsByPolicy(r.Context(), tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"since": since, "days": days, "policies": policies})
}
