package api

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/triage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The triage inbox: tags, bulk actions, escalation to the subject's manager,
// tuning from false positives, and trusted activity. The single-incident
// actions (assign, status, resolve, notes) are in triage.go and incidents.go;
// everything here uses the same permission, incident.triage, except trusted
// activity, which changes what reaches the queue and so is policy.publish.

func (s *Server) registerTriageInbox() {
	s.mux.Handle("POST /api/v1/incidents/bulk", s.authenticated(s.handleBulkIncidents))
	s.mux.Handle("GET /api/v1/incidents/tuning", s.authenticated(s.handleIncidentTuning))
	s.mux.Handle("POST /api/v1/incidents/{id}/tags", s.authenticated(s.handleIncidentTags))
	s.mux.Handle("GET /api/v1/incidents/{id}/escalation", s.authenticated(s.handleIncidentEscalation))
	s.mux.Handle("POST /api/v1/incidents/{id}/escalate", s.authenticated(s.handleEscalateIncident))
	s.mux.Handle("GET /api/v1/trusted-activity", s.authenticated(s.handleListTrustedActivity))
	s.mux.Handle("POST /api/v1/trusted-activity", s.authenticated(s.handleCreateTrustedActivity))
	s.mux.Handle("POST /api/v1/trusted-activity/{id}/remove", s.authenticated(s.handleRemoveTrustedActivity))
	s.mux.Handle("POST /api/v1/trusted-activity/{id}/restore", s.authenticated(s.handleRestoreTrustedActivity))
}

// --- False-positive detail ------------------------------------------------------

// fpCauses is the closed vocabulary 0103 checks.
var fpCauses = map[string]bool{"detector": true, "destination": true, "policy": true, "other": true}

var detectorID = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,63}$`)

// checkFPDetail validates what an analyst said misfired. Both are optional;
// both are dropped by the store unless the resolution is false_positive.
func checkFPDetail(resolution, detector, cause string) (string, string, error) {
	detector = strings.ToLower(strings.TrimSpace(detector))
	cause = strings.ToLower(strings.TrimSpace(cause))
	if resolution != "false_positive" {
		if detector != "" || cause != "" {
			return "", "", errors.New("fp_detector and fp_cause apply only to a false_positive resolution")
		}
		return "", "", nil
	}
	if detector != "" && !detectorID.MatchString(detector) {
		return "", "", errors.New("fp_detector must be a detector id")
	}
	if cause != "" && !fpCauses[cause] {
		return "", "", errors.New("fp_cause must be detector, destination, policy or other")
	}
	return detector, cause, nil
}

// --- Tags -------------------------------------------------------------------------

var tagPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9 _.:/-]{0,39}$`)

const maxTagsPerRequest = 10

// normaliseTags lower-cases, trims and dedupes, and refuses anything the
// schema would.
func normaliseTags(raw []string) ([]string, error) {
	if len(raw) > maxTagsPerRequest {
		return nil, fmt.Errorf("at most %d tags at a time", maxTagsPerRequest)
	}
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		t = strings.Join(strings.Fields(strings.ToLower(t)), " ")
		if !tagPattern.MatchString(t) {
			return nil, fmt.Errorf("tag %q must be 1-40 lower-case letters, digits, spaces or _ . : / -", truncateRunes(t, 40))
		}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out, nil
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

type tagsRequest struct {
	Add    []string `json:"add"`
	Remove []string `json:"remove"`
}

// handleIncidentTags adds and removes tags on one incident.
//
// POST /api/v1/incidents/{id}/tags
func (s *Server) handleIncidentTags(w http.ResponseWriter, r *http.Request) {
	p, incidentID, ok := s.triageOr403(w, r)
	if !ok {
		return
	}
	var req tagsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	add, err := normaliseTags(req.Add)
	if err == nil {
		req.Remove, err = normaliseTags(req.Remove)
	}
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if len(add) == 0 && len(req.Remove) == 0 {
		writeError(w, r, http.StatusBadRequest, "name a tag to add or remove")
		return
	}
	ids := []uuid.UUID{incidentID}
	found := []uuid.UUID{}
	if len(add) > 0 {
		if found, err = s.db.AddIncidentTags(r.Context(), p.TenantID, ids, add, p.UserID); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if len(req.Remove) > 0 {
		if found, err = s.db.RemoveIncidentTags(r.Context(), p.TenantID, ids, req.Remove); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if len(found) == 0 {
		writeError(w, r, http.StatusNotFound, "no such incident")
		return
	}
	if len(add) > 0 {
		s.auditOn(r, p, "incident.tag", "incident", incidentID.String(), map[string]any{"tags": add})
	}
	if len(req.Remove) > 0 {
		s.auditOn(r, p, "incident.untag", "incident", incidentID.String(), map[string]any{"tags": req.Remove})
	}
	inc, err := s.db.GetIncident(r.Context(), p.TenantID, incidentID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"tags": nonNilTags(inc.Tags)})
}

func nonNilTags(t []string) []string {
	if t == nil {
		return []string{}
	}
	return t
}

// --- Bulk actions ---------------------------------------------------------------

// maxBulkIncidents bounds one bulk request: a day's queue, not the archive.
const maxBulkIncidents = 200

type bulkRequest struct {
	IDs    []uuid.UUID `json:"ids"`
	Action string      `json:"action"`
	// assign: the user to hand the incidents to; null unassigns.
	AssignedTo *uuid.UUID `json:"assigned_to"`
	// resolve: the verdict and, on a false positive, what misfired.
	Resolution string `json:"resolution"`
	FPDetector string `json:"fp_detector"`
	FPCause    string `json:"fp_cause"`
	// resolve: why, optional. Written to each incident closed as an ordinary,
	// append-only note, and its id put in that incident's audit entry, the
	// same as a note added by hand -- so a bulk close carries the same
	// justification in the case history as a single one.
	Note string `json:"note"`
	// tag, untag.
	Tags []string `json:"tags"`
}

// handleBulkIncidents applies one action to many incidents: assign, resolve,
// tag or untag. Same permission as the single-incident action, the same
// validation, and one audit entry per incident changed -- an auditor asking
// "who closed this case" must find the answer on that case, not on a batch
// record that names it among two hundred others.
//
// POST /api/v1/incidents/bulk
func (s *Server) handleBulkIncidents(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	var req bulkRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	ids := slices.Clone(req.IDs)
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	ids = slices.Compact(ids)
	switch {
	case len(ids) == 0:
		writeError(w, r, http.StatusBadRequest, "select at least one incident")
		return
	case len(ids) > maxBulkIncidents:
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("at most %d incidents at a time", maxBulkIncidents))
		return
	}

	ctx := r.Context()
	var (
		changed []uuid.UUID
		err     error
		action  string
		detail  map[string]any
	)
	switch req.Action {
	case "assign":
		if req.AssignedTo != nil {
			u, err := s.db.FindUserByID(ctx, p.TenantID, *req.AssignedTo)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "no such user in this tenant")
				return
			}
			switch {
			case u.Disabled:
				writeError(w, r, http.StatusBadRequest, u.Email+" is suspended and cannot work an incident")
				return
			case !canTriageRole(u.Role):
				writeError(w, r, http.StatusBadRequest, u.Email+" is an "+u.Role+" and cannot work an incident; assign an owner, admin or analyst")
				return
			}
		}
		changed, err = s.db.BulkAssignIncidents(ctx, p.TenantID, ids, req.AssignedTo)
		action, detail = "incident.assign", map[string]any{"assigned_to": req.AssignedTo, "bulk": true}
	case "resolve":
		if !validResolutions[req.Resolution] {
			writeError(w, r, http.StatusBadRequest, "resolution must be false_positive, true_positive, or accepted_risk")
			return
		}
		detector, cause, ferr := checkFPDetail(req.Resolution, req.FPDetector, req.FPCause)
		if ferr != nil {
			writeError(w, r, http.StatusBadRequest, ferr.Error())
			return
		}
		if utf8.RuneCountInString(strings.TrimSpace(req.Note)) > 8000 {
			writeError(w, r, http.StatusBadRequest, "a note is limited to 8000 characters")
			return
		}
		changed, err = s.db.BulkResolveIncidents(ctx, p.TenantID, ids,
			store.Resolution{Resolution: req.Resolution, FPDetector: detector, FPCause: cause}, p.UserID)
		detail = map[string]any{"resolution": req.Resolution, "bulk": true}
		if detector != "" {
			detail["fp_detector"] = detector
		}
		if cause != "" {
			detail["fp_cause"] = cause
		}
		action = "incident.resolve"
	case "tag", "untag":
		tags, terr := normaliseTags(req.Tags)
		if terr != nil {
			writeError(w, r, http.StatusBadRequest, terr.Error())
			return
		}
		if len(tags) == 0 {
			writeError(w, r, http.StatusBadRequest, "name at least one tag")
			return
		}
		if req.Action == "tag" {
			changed, err = s.db.AddIncidentTags(ctx, p.TenantID, ids, tags, p.UserID)
		} else {
			changed, err = s.db.RemoveIncidentTags(ctx, p.TenantID, ids, tags)
		}
		action, detail = "incident."+req.Action, map[string]any{"tags": tags, "bulk": true}
	default:
		writeError(w, r, http.StatusBadRequest, "action must be assign, resolve, tag or untag")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	note := strings.TrimSpace(req.Note)
	for _, id := range changed {
		entry := detail
		if req.Action == "resolve" && note != "" {
			// The body lives in incident_notes, as every note's does; the
			// audit entry points at it rather than copying it.
			n, nerr := s.db.AddIncidentNote(ctx, p.TenantID, id, p.UserID, p.Email, note)
			if nerr != nil {
				s.fail(w, r, nerr)
				return
			}
			entry = maps.Clone(detail)
			entry["note_id"] = n.ID
		}
		s.auditOn(r, p, action, "incident", id.String(), entry)
		if req.Action == "resolve" {
			s.emitIncidentResolved(r, p, id, req.Resolution)
		}
	}
	if req.Action == "assign" && req.AssignedTo != nil && *req.AssignedTo != p.UserID && len(changed) > 0 {
		// One notice per incident, the same as the single assign, capped so
		// a bulk hand-over of two hundred is not two hundred emails: the
		// first few tell the person, the queue tells them the rest.
		for _, id := range changed[:min(len(changed), 5)] {
			s.notifyAssigned(r, p, id, *req.AssignedTo)
		}
	}
	if changed == nil {
		changed = []uuid.UUID{}
	}
	// skipped is what was asked for and not changed: another tenant's or a
	// deleted incident, or (for resolve) one already resolved.
	writeJSON(w, r, http.StatusOK, map[string]any{
		"action": req.Action, "changed": changed, "skipped": len(ids) - len(changed),
	})
}

// --- Escalation to the subject's manager ----------------------------------------

// escalationCooldown refuses a second escalation of the same incident this
// soon: a double click must not send a manager two emails.
const escalationCooldown = 10 * time.Minute

type escalationState struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	Manager   string `json:"manager,omitempty"`
	// Subject is the account the incident's user was matched to.
	Subject     string     `json:"subject,omitempty"`
	EscalatedAt *time.Time `json:"escalated_at,omitempty"`
	// UserPseudonymous says Subject and Manager are pseudonyms: the caller
	// sees the incident's user as one (peopleView), and a manager names
	// whose case it is as plainly as the user does.
	UserPseudonymous bool `json:"user_pseudonymous,omitempty"`
}

// escalationFor works out whether an incident can be escalated, and to whom.
// The state is shown under the caller's view, as the incident list shows
// the case: with pseudonyms on, a reader without people.identify sees the
// incident's pseudonym for the subject and a pseudonym for the manager until
// the case is opened. The SubjectManager returned is as recorded, for the
// email itself.
func (s *Server) escalationFor(r *http.Request, tenantID uuid.UUID, inc store.Incident) (escalationState, store.SubjectManager, error) {
	st := escalationState{EscalatedAt: inc.ManagerEscalatedAt}
	view := s.peopleView(r)
	revealed := false
	if view.Pseudonymous() {
		open, err := s.db.RevealedIncidents(r.Context(), tenantID, []uuid.UUID{inc.ID})
		if err != nil {
			return st, store.SubjectManager{}, err
		}
		revealed = open[inc.ID]
	}
	// The subject is the incident's user, so it is shown as the incident
	// list shows that user: the same pseudonym on both.
	subjectShown, pseudonymous := view.User(inc.UserRef, revealed)
	showSubject := func(email string) string {
		if pseudonymous {
			return subjectShown
		}
		return email
	}
	st.UserPseudonymous = pseudonymous
	if s.mailer == nil {
		st.Reason = "Email is not configured on this server, so a manager cannot be notified."
		return st, store.SubjectManager{}, nil
	}
	m, err := s.db.ManagerForSubject(r.Context(), tenantID, inc.UserRef)
	switch {
	case errors.Is(err, store.ErrSubjectUnknown):
		if strings.TrimSpace(inc.UserRef) == "" {
			st.Reason = "This incident does not name a user, so there is no manager to escalate to."
		} else {
			st.Reason = "No directory record matches this user. Managers come from your identity provider over SCIM (Settings › SCIM)."
		}
		return st, m, nil
	case errors.Is(err, store.ErrNoManager):
		st.Subject = showSubject(m.SubjectEmail)
		st.Reason = "Your identity provider has not sent a manager for " + st.Subject + ". Map the manager attribute in its SCIM settings."
		return st, m, nil
	case err != nil:
		return st, m, err
	}
	st.Available, st.Subject = true, showSubject(m.SubjectEmail)
	st.Manager, _ = view.User(m.ManagerEmail, revealed)
	return st, m, nil
}

func (s *Server) incidentFromPath(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) (store.Incident, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return store.Incident{}, false
	}
	inc, err := s.db.GetIncident(r.Context(), tenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no such incident")
		return store.Incident{}, false
	}
	if err != nil {
		s.fail(w, r, err)
		return store.Incident{}, false
	}
	return inc, true
}

// handleIncidentEscalation says whether "Escalate" is available, and if not,
// why. Readable by any role, like the incident itself.
//
// GET /api/v1/incidents/{id}/escalation
func (s *Server) handleIncidentEscalation(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	inc, ok := s.incidentFromPath(w, r, tenantID)
	if !ok {
		return
	}
	st, _, err := s.escalationFor(r, tenantID, inc)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

type escalateRequest struct {
	// Note is the analyst's own sentence to the manager: what they need from
	// them. Optional, short, and the only free text in the email.
	Note string `json:"note"`
}

// handleEscalateIncident emails the subject's manager.
//
// The manager usually has no console account, so the email has to stand on
// its own -- and it says only what a manager needs to act: that one of their
// reports is involved in a data-protection case, when, on what kind of
// channel, who on the security team is asking, and a link. Never the file,
// the matched data, the policy's rules or the risk arithmetic: the email is
// read outside sign-in, by someone the evidence grant was never given to.
//
// POST /api/v1/incidents/{id}/escalate
func (s *Server) handleEscalateIncident(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	var req escalateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	note := strings.TrimSpace(req.Note)
	if utf8.RuneCountInString(note) > 500 {
		writeError(w, r, http.StatusBadRequest, "the note to the manager is limited to 500 characters")
		return
	}
	inc, ok := s.incidentFromPath(w, r, p.TenantID)
	if !ok {
		return
	}
	st, m, err := s.escalationFor(r, p.TenantID, inc)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !st.Available {
		writeError(w, r, http.StatusConflict, st.Reason)
		return
	}
	now := time.Now()
	if inc.ManagerEscalatedAt != nil && now.Sub(*inc.ManagerEscalatedAt) < escalationCooldown {
		writeError(w, r, http.StatusConflict, "this incident was escalated to the manager a few minutes ago")
		return
	}

	subject, body := managerEscalationEmail(inc, m, p.Email, note, s.consoleURL(r))
	if err := s.mailer.Send(r.Context(), m.ManagerEmail, subject, body); err != nil {
		s.log.Warn("escalate to manager: send failed", "incident", inc.ID, "err", err)
		writeError(w, r, http.StatusBadGateway, "the email could not be sent; nothing was recorded")
		return
	}
	if err := s.db.MarkManagerEscalated(r.Context(), p.TenantID, inc.ID, p.UserID, now); err != nil {
		s.fail(w, r, err)
		return
	}
	// The note goes to the audit log by length only, the same reason
	// incident notes are not copied there.
	s.auditOn(r, p, "incident.escalate", "incident", inc.ID.String(), map[string]any{
		"manager": m.ManagerEmail, "subject": m.SubjectEmail, "note_chars": utf8.RuneCountInString(note),
	})
	// The manager as the caller is shown them (escalationFor), not as
	// emailed: the response is a list view like any other.
	writeJSON(w, r, http.StatusOK, map[string]any{"manager": st.Manager, "escalated_at": now})
}

// managerEscalationEmail is the whole message a manager receives.
func managerEscalationEmail(inc store.Incident, m store.SubjectManager, analyst, note, consoleURL string) (subject, body string) {
	who := m.SubjectName
	if who == "" {
		who = m.SubjectEmail
	}
	channel := channelPhrase(inc.Channel)
	subject = "Data protection: your help is needed with a case involving " + who

	var b strings.Builder
	fmt.Fprintf(&b, "Hello,\n\n")
	fmt.Fprintf(&b, "%s on the security team has asked for your help with a data protection case involving %s, who reports to you.\n\n", analyst, who)
	fmt.Fprintf(&b, "When: %s\n", inc.FirstSeen.UTC().Format("2 January 2006, 15:04 MST"))
	fmt.Fprintf(&b, "What: a company data protection policy matched %s\n", channel)
	fmt.Fprintf(&b, "Severity: %s\n", inc.Severity)
	if note != "" {
		fmt.Fprintf(&b, "\nFrom %s:\n%s\n", analyst, note)
	}
	fmt.Fprintf(&b, "\nPlease reply to %s. You do not need a console account to help.\n", analyst)
	if consoleURL != "" {
		fmt.Fprintf(&b, "If you do have one, the case is here: %sincidents?id=%s\n", consoleURL, inc.ID)
	}
	b.WriteString("\nThis message leaves out file names and the data involved on purpose. Please do not forward it.\n")
	return subject, b.String()
}

// channelPhrase names a channel the way a person outside security would.
func channelPhrase(channel string) string {
	switch channel {
	case "usb":
		return "a copy to a USB drive"
	case "print":
		return "a print job"
	case "clipboard":
		return "a copy and paste"
	case "browser_upload":
		return "an upload from a web browser"
	case "email":
		return "an email"
	case "cloud_sync":
		return "a file synced to cloud storage"
	case "network_share":
		return "a copy to a network share"
	case "archive":
		return "a file archive"
	case "screenshot":
		return "a screenshot"
	case "ai_prompt", "ai_response":
		return "use of an AI assistant"
	case "code_push":
		return "a git push"
	case "bluetooth":
		return "a file sent over Bluetooth"
	case "messaging":
		return "a file sent through a messaging app"
	case "rdp":
		return "data moved through a Remote Desktop session"
	case "file_transfer":
		return "a file sent with a file-transfer client"
	case "":
		return "an activity on a company device"
	}
	return "activity on the " + channel + " channel"
}

// --- Tuning ---------------------------------------------------------------------

// tuningDays is the window the tuning view reads by default.
const tuningDays = 30

// warningPolicy is one row of the warning-response report.
type warningPolicy struct {
	store.WarningResponse
	PolicyName string `json:"policy_name"`
	// ProceedRate is Proceeded over Prompts.
	ProceedRate float64                     `json:"proceed_rate"`
	Reasons     []store.JustificationReason `json:"reasons"`
}

// handleIncidentTuning is the tuning view: false-positive rates by policy and
// detector, a concrete change for each that misfires, and how people answer
// warn and justify prompts. Readable by any role; it is counts about
// policies, not about people.
//
// GET /api/v1/incidents/tuning?days=30
func (s *Server) handleIncidentTuning(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	days := tuningDays
	if raw := r.URL.Query().Get("days"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 365 {
			writeError(w, r, http.StatusBadRequest, "days must be between 1 and 365")
			return
		}
		days = n
	}
	since := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	ctx := r.Context()

	stored, err := s.db.PoliciesAsCode(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	policies := make([]triage.Policy, 0, len(stored))
	names := make(map[uuid.UUID]string, len(stored))
	for _, sp := range stored {
		policies = append(policies, triage.Policy{ID: sp.ID, Name: sp.Name, Stage: sp.Stage,
			Enabled: sp.Enabled, Rule: store.ParsePolicyRule(sp.Document)})
		names[sp.ID] = sp.Name
	}
	resolved, err := s.db.ResolvedIncidentsSince(ctx, tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	trusted, err := s.db.ListTrustedActivity(ctx, tenantID, false)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	trustedHosts := map[uuid.UUID][]string{}
	for _, t := range trusted {
		if t.Destination == "" {
			continue
		}
		key := uuid.Nil
		if t.PolicyID != nil {
			key = *t.PolicyID
		}
		trustedHosts[key] = append(trustedHosts[key], t.Destination)
	}
	report := triage.Build(policies, resolved, trustedHosts)

	responses, reasons, err := s.db.WarningResponses(ctx, tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	warnings := make([]warningPolicy, 0, len(responses))
	for _, wr := range responses {
		row := warningPolicy{WarningResponse: wr, PolicyName: names[wr.PolicyID],
			Reasons: []store.JustificationReason{}}
		if wr.Prompts > 0 {
			row.ProceedRate = float64(wr.Proceeded) / float64(wr.Prompts)
		}
		for _, j := range reasons {
			if j.PolicyID == wr.PolicyID && wr.Verdict == "justify" {
				row.Reasons = append(row.Reasons, j)
			}
		}
		warnings = append(warnings, row)
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"days": days, "policies": report.Policies, "detectors": report.Detectors,
		"suggestions": report.Suggestions, "warnings": warnings,
	})
}

// --- Trusted activity -------------------------------------------------------------

// handleListTrustedActivity lists the entries; ?removed=1 includes the ones
// taken off, so a removal can be seen and undone.
//
// GET /api/v1/trusted-activity
func (s *Server) handleListTrustedActivity(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	entries, err := s.db.ListTrustedActivity(r.Context(), tenantID, r.URL.Query().Get("removed") == "1")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"entries": entries})
}

type trustedRequest struct {
	Destination      string     `json:"destination"`
	DestinationGroup string     `json:"destination_group"`
	PolicyID         *uuid.UUID `json:"policy_id"`
	Note             string     `json:"note"`
}

var trustedHost = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// normaliseTrustedHost accepts what an administrator pastes -- a URL, a host
// with a port, upper case -- and returns the host pattern, or "" when it is
// not one.
func normaliseTrustedHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndexByte(h, '@'); i >= 0 {
		h = h[i+1:]
	}
	if i := strings.IndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	if len(h) > 253 || !trustedHost.MatchString(h) {
		return ""
	}
	return h
}

// handleCreateTrustedActivity trusts a destination: its events are still
// recorded in full and open no incident.
//
// POST /api/v1/trusted-activity
func (s *Server) handleCreateTrustedActivity(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	var req trustedRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	entry := store.TrustedActivity{PolicyID: req.PolicyID, Note: strings.TrimSpace(req.Note)}
	group := strings.ToLower(strings.TrimSpace(req.DestinationGroup))
	switch {
	case strings.TrimSpace(req.Destination) != "" && group != "":
		writeError(w, r, http.StatusBadRequest, "name a destination or a destination group, not both")
		return
	case group != "":
		if _, err := s.db.GetDestinationGroup(r.Context(), p.TenantID, group); errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusBadRequest, "no destination group "+group)
			return
		} else if err != nil {
			s.fail(w, r, err)
			return
		}
		entry.DestinationGroup = group
	default:
		entry.Destination = normaliseTrustedHost(req.Destination)
		if entry.Destination == "" {
			writeError(w, r, http.StatusBadRequest,
				"destination must be a host name such as files.example.com or *.example.com")
			return
		}
	}
	if utf8.RuneCountInString(entry.Note) > 500 {
		writeError(w, r, http.StatusBadRequest, "the note is limited to 500 characters")
		return
	}
	if req.PolicyID != nil {
		if _, err := s.db.GetPolicy(r.Context(), p.TenantID, *req.PolicyID); errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusBadRequest, "no such policy")
			return
		} else if err != nil {
			s.fail(w, r, err)
			return
		}
	}

	created, err := s.db.CreateTrustedActivity(r.Context(), p.TenantID, entry, p.UserID)
	if errors.Is(err, store.ErrTrustedExists) {
		writeError(w, r, http.StatusConflict, "that destination is already trusted for that policy")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "trusted_activity.create", "trusted_activity", created.ID.String(), trustedDetail(created))
	writeJSON(w, r, http.StatusCreated, created)
}

func trustedDetail(t store.TrustedActivity) map[string]any {
	d := map[string]any{}
	if t.Destination != "" {
		d["destination"] = t.Destination
	}
	if t.DestinationGroup != "" {
		d["destination_group"] = t.DestinationGroup
	}
	if t.PolicyID != nil {
		d["policy_id"] = t.PolicyID.String()
	}
	d["events_kept"] = t.EventsKept
	return d
}

func (s *Server) trustedFromPath(w http.ResponseWriter, r *http.Request) (tenancy.Principal, store.TrustedActivity, bool) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return p, store.TrustedActivity{}, false
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed id")
		return p, store.TrustedActivity{}, false
	}
	t, err := s.db.GetTrustedActivity(r.Context(), p.TenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return p, store.TrustedActivity{}, false
	}
	if err != nil {
		s.fail(w, r, err)
		return p, store.TrustedActivity{}, false
	}
	return p, t, true
}

// handleRemoveTrustedActivity takes an entry off: from now on its events open
// incidents again. The entry and its count stay, and can be restored.
//
// POST /api/v1/trusted-activity/{id}/remove
func (s *Server) handleRemoveTrustedActivity(w http.ResponseWriter, r *http.Request) {
	p, t, ok := s.trustedFromPath(w, r)
	if !ok {
		return
	}
	if err := s.db.RemoveTrustedActivity(r.Context(), p.TenantID, t.ID, p.UserID); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusConflict, "that entry is already removed")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "trusted_activity.remove", "trusted_activity", t.ID.String(), trustedDetail(t))
	writeJSON(w, r, http.StatusOK, map[string]any{"id": t.ID, "removed": true})
}

// handleRestoreTrustedActivity puts a removed entry back.
//
// POST /api/v1/trusted-activity/{id}/restore
func (s *Server) handleRestoreTrustedActivity(w http.ResponseWriter, r *http.Request) {
	p, t, ok := s.trustedFromPath(w, r)
	if !ok {
		return
	}
	switch err := s.db.RestoreTrustedActivity(r.Context(), p.TenantID, t.ID); {
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusConflict, "that entry is not removed")
		return
	case errors.Is(err, store.ErrTrustedExists):
		writeError(w, r, http.StatusConflict, "another entry already trusts that destination for that policy")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "trusted_activity.restore", "trusted_activity", t.ID.String(), trustedDetail(t))
	writeJSON(w, r, http.StatusOK, map[string]any{"id": t.ID, "removed": false})
}
