package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Employee self-service: docs/screens/my-activity.md, GA17 and GA18.
//
// # Who signs in here
//
// Until 0170 every account was a console role and every console role
// reaches fleet-wide pages; the people a policy affects had no sign-in. The
// employee role is that sign-in: an account, invited or created at first SSO
// sign-in like any other, that sees only its own activity. My activity is
// its whole console.
//
// # How narrow
//
// The role is refused on every API path outside employeeAllowed, before any
// handler runs (serveAuthenticated). That is deliberate belt-and-braces:
// plenty of read endpoints were written when "signed in" meant "a console
// user", and are gated on nothing more than tenancy. A default-deny list
// means none of them, and none added later, can answer an employee.
//
// # Whose data
//
// Every endpoint below is self-scoped by construction, the property
// handleMyEvents already pins: the actor is the caller's own email from the
// authenticated session, never a request parameter. Requests match on
// approval_requests.actor_user, events on events.actor_user, both exactly.
// Console roles use the same endpoints for their own laptop -- an admin is
// also someone a policy can flag.

// roleEmployee is the self-service-only role (0170).
const roleEmployee = "employee"

// myWindow is how far back My activity looks: the "last 30 days" of the page.
const myWindow = 30 * 24 * time.Hour

// myRequestActionRE matches the two writes an employee may make.
var myRequestActionRE = regexp.MustCompile(`^/api/v1/me/requests/[0-9a-fA-F-]{36}/(withdraw|details)$`)

// employeeAllowed is the employee role's whole API: its own session, its own
// second factor (the enrolment and verification paths mfaExempt already
// names, so an MFA-for-everyone workspace still lets them in), and its own
// self-service reads and writes. Everything else is refused.
func employeeAllowed(method, path string) bool {
	if path != "/api/v1/account" && mfaExempt(method, path) {
		return true
	}
	switch method {
	case http.MethodGet:
		switch path {
		case "/api/v1/me/events", "/api/v1/me/summary", "/api/v1/me/policies", "/api/v1/me/notice",
			// PRD 40: the self-service portal's own requests and settings.
			"/api/v1/me/portal", "/api/v1/me/service-requests":
			return true
		}
	case http.MethodPost:
		return myRequestActionRE.MatchString(path) || path == "/api/v1/me/service-requests" ||
			serviceRequestWithdrawRE.MatchString(path)
	}
	return false
}

// validMemberRole is validRole plus the employee role: the roles a person
// may be invited at or changed to. Service accounts keep validRole -- an
// API key acting as "an employee" has no own activity to see.
func validMemberRole(role string) bool {
	return validRole(role) || role == roleEmployee
}

// validProvisionedRole is what SSO may create an account as: a built-in rbac
// role, or the employee role (which deliberately is not one -- it holds no
// permission, and a custom role assigned to it grants nothing).
func validProvisionedRole(role string) bool {
	return rbac.IsBuiltIn(role) || role == roleEmployee
}

// --- GA17: own devices and requests ------------------------------------------

type mySummary struct {
	Organisation string                  `json:"organisation"`
	WindowDays   int                     `json:"window_days"`
	Devices      []store.MyDevice        `json:"devices"`
	Requests     []store.ApprovalRequest `json:"requests"`
}

// handleMySummary answers GET /api/v1/me/summary: the devices the caller's
// own activity was recorded on in the last 30 days, and the caller's own
// requests (every pending one, plus any filed or decided in the window).
func (s *Server) handleMySummary(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	since := time.Now().Add(-myWindow)
	devices, err := s.db.MyDevices(r.Context(), p.TenantID, p.Email, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	requests, err := s.db.ListMyRequests(r.Context(), p.TenantID, p.Email, since, 50)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, mySummary{
		Organisation: tenant.Name, WindowDays: int(myWindow / (24 * time.Hour)),
		Devices: devices, Requests: requests,
	})
}

// myRequestID parses the path id; a malformed one is answered here.
func myRequestID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return uuid.Nil, false
	}
	return id, true
}

// myRequestError answers the store's refusals for a write on one's own
// request. Someone else's request is a 404, identical to one that does not
// exist, so the endpoint is no oracle for other people's ids.
func (s *Server) myRequestError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrApprovalNotFound):
		writeError(w, r, http.StatusNotFound, "request not found")
	case errors.Is(err, store.ErrRequestNotPending):
		writeError(w, r, http.StatusConflict, "This request has already been decided or withdrawn.")
	case errors.Is(err, store.ErrTooManyRequestDetails):
		writeError(w, r, http.StatusConflict, "This request already has as many notes as it can hold.")
	default:
		s.fail(w, r, err)
	}
}

// handleWithdrawMyRequest answers POST /api/v1/me/requests/{id}/withdraw:
// the requester takes back their own pending request. The held operation
// stays held -- withdrawing is not approval -- and the security team's
// queue shows it as withdrawn. Audited.
func (s *Server) handleWithdrawMyRequest(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, ok := myRequestID(w, r)
	if !ok {
		return
	}
	if err := s.db.WithdrawMyRequest(r.Context(), p.TenantID, id, p.Email, p.UserID); err != nil {
		s.myRequestError(w, r, err)
		return
	}
	s.auditAsRequester(r, p, "approval.withdraw", id, map[string]any{"by_requester": true})
	writeJSON(w, r, http.StatusOK, map[string]any{"id": id, "status": store.ApprovalWithdrawn})
}

// requesterActor is who the audit log says acted on a self-service write
// to one's own request: the request's requester, by role, not by name.
const requesterActor = "requester"

// auditAsRequester records an employee's write on their own request without
// naming them (gaps security M2). The Requests queue shows the requester
// under a pseudonym to anyone without people.identify; an audit row with
// their address -- or the address and client they acted from, which tie
// the row to a device -- next to the request id would undo it for every
// admin and auditor who reads the log. Only the requester can withdraw or
// add to a request (the store checks), so "the requester" loses nothing:
// the request itself names them, under the reader's own view. The actor id
// stays on the row for the record, the way approvals.go keeps decided_by
// on a withdrawn request but does not show it.
func (s *Server) auditAsRequester(r *http.Request, p tenancy.Principal, action string, requestID uuid.UUID, detail map[string]any) {
	s.auditAsRequesterTarget(r, p, action, "approval_request", requestID, detail)
}

// auditAsRequesterTarget is auditAsRequester for any kind of request the
// person filed themselves (a portal request is "service_request").
func (s *Server) auditAsRequesterTarget(r *http.Request, p tenancy.Principal, action, targetType string, requestID uuid.UUID, detail map[string]any) {
	body, err := json.Marshal(detail)
	if err != nil {
		body = []byte("{}")
	}
	ctx := store.WithAuditContext(r.Context(), store.AuditContext{ActorRole: p.Role})
	if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID: p.TenantID, ActorID: &p.UserID, ActorEmail: requesterActor,
		Action: action, TargetType: targetType, TargetID: requestID.String(), Detail: body,
	}); err != nil {
		s.log.Error("audit entry lost: the change was made but its audit row was not written",
			"action", action, "tenant", p.TenantID, "request_id", RequestIDFrom(r.Context()), "err", err)
	}
}

// handleAddMyRequestDetails answers POST /api/v1/me/requests/{id}/details
// {"text": "..."}: a note the requester adds to their own pending request,
// which the approver reads beside the reason. Audited without the text: the
// audit log records that a note was added, the request holds what it says.
func (s *Server) handleAddMyRequestDetails(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, ok := myRequestID(w, r)
	if !ok {
		return
	}
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		writeError(w, r, http.StatusBadRequest, "text is required")
		return
	}
	if utf8.RuneCountInString(text) > 1000 {
		writeError(w, r, http.StatusBadRequest, "text is at most 1000 characters")
		return
	}
	d, err := s.db.AddMyRequestDetail(r.Context(), p.TenantID, id, p.Email, p.UserID, text)
	if err != nil {
		s.myRequestError(w, r, err)
		return
	}
	s.auditAsRequester(r, p, "approval.details_add", id, map[string]any{
		"by_requester": true, "detail_id": d.ID.String(), "length": utf8.RuneCountInString(text),
	})
	writeJSON(w, r, http.StatusCreated, d)
}

// --- GA18: the policies that apply to me -------------------------------------

type myPolicy struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
	// Mode is the verdict the policy applies now, after its stage: a policy
	// on trial ("simulate") only records, whatever it is written to do.
	Mode string `json:"mode"`
	// Explanation is what an administrator wrote for the people the policy
	// affects (0172); empty when none was written. Message is what the
	// on-screen prompt itself says, when the policy shows one.
	Explanation string `json:"explanation,omitempty"`
	Message     string `json:"message,omitempty"`
	// MatchedYou counts the caller's own events this policy decided in the
	// last 30 days. AppliesTo says why it is listed: "everyone" (no person
	// or device scope in its rule) or "you" (it matched your activity).
	MatchedYou int    `json:"matched_you"`
	AppliesTo  string `json:"applies_to"`
	order      int
}

// handleMyPolicies answers GET /api/v1/me/policies.
//
// "Applies to you" is claimed only where it is certain: an enabled policy
// whose rule names no person, group, department or device -- it covers the
// whole workspace -- or one that decided one of the caller's own events in
// the last 30 days. A scoped policy that never matched them is left out
// rather than evaluated against a directory this endpoint cannot see;
// leaving one out is incomplete, listing a wrong one would be untrue.
func (s *Server) handleMyPolicies(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	enabled, err := s.db.EnabledPolicies(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	matched, err := s.db.MyPolicyMatches(r.Context(), p.TenantID, p.Email, time.Now().Add(-myWindow))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	explanations, err := s.db.PolicyExplanations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	out := []myPolicy{}
	for _, cp := range enabled {
		var doc policy.PolicyDocument
		if err := json.Unmarshal(cp.Document, &doc); err != nil {
			s.log.Warn("my policies: undecodable policy document", "policy", cp.ID, "err", err)
			continue
		}
		compiled := policy.ApplyStage(policy.Policy{Action: doc.Action}, policy.Stage(cp.Stage))
		mode := string(compiled.Action.Verdict)
		n := matched[cp.ID]
		appliesTo := ""
		switch {
		case n > 0:
			appliesTo = "you"
		case mode != string(policy.Allow) && !conditionScoped(doc.Match) && !exemptsPerson(doc.Exceptions, p.Email):
			appliesTo = "everyone"
		}
		if appliesTo == "" {
			continue
		}
		mp := myPolicy{
			ID: cp.ID, Name: cp.Name, Mode: mode, MatchedYou: n, AppliesTo: appliesTo,
			Explanation: explanations[cp.ID].Body, order: cp.Order,
		}
		if compiled.Action.NotifyUser || policy.Verdict(mode) != policy.Log {
			mp.Message = strings.TrimSpace(compiled.Action.Message)
		}
		out = append(out, mp)
	}
	// What noticed you first, most often first; then the workspace-wide
	// rules in evaluation order.
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].MatchedYou > 0) != (out[j].MatchedYou > 0) {
			return out[i].MatchedYou > 0
		}
		if out[i].MatchedYou != out[j].MatchedYou {
			return out[i].MatchedYou > out[j].MatchedYou
		}
		return out[i].order < out[j].order
	})
	// Whether the workspace's devices apply a block or only record it, so the
	// page never tells someone "Blocks" while every device only monitors (M2).
	// Only the mode word goes out, never counts; the person's own events
	// already say "monitor mode -- not actually stopped".
	fleetMode := ""
	if st, err := s.db.EnforcementState(r.Context(), p.TenantID); err != nil {
		s.log.Warn("my policies: enforcement state", "err", err)
	} else {
		fleetMode = fleetModeWord(st)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"policies": out, "window_days": int(myWindow / (24 * time.Hour)), "fleet_mode": fleetMode,
	})
}

// fleetModeWord is "monitor" when no live device enforces, "enforce" when
// every one does, "mixed" otherwise, and "" with no live devices.
func fleetModeWord(st store.EnforcementCapability) string {
	switch {
	case st.InEnforce == 0 && st.Monitoring == 0:
		return ""
	case st.InEnforce == 0:
		return "monitor"
	case st.Monitoring == 0:
		return "enforce"
	default:
		return "mixed"
	}
}

// conditionScoped reports whether a rule names a person or a device anywhere
// in it, however deep under all/any/not -- i.e. whether it might not cover
// everyone. A negated scope ("everyone except finance") counts as scoped.
func conditionScoped(c policy.Condition) bool {
	if c.Subject != nil && (len(c.Subject.Users) > 0 || len(c.Subject.Groups) > 0 || len(c.Subject.Departments) > 0) {
		return true
	}
	if c.Device != nil && (len(c.Device.IDs) > 0 || len(c.Device.Tags) > 0 || len(c.Device.OS) > 0 || len(c.Device.Groups) > 0) {
		return true
	}
	for _, sub := range c.All {
		if conditionScoped(sub) {
			return true
		}
	}
	for _, sub := range c.Any {
		if conditionScoped(sub) {
			return true
		}
	}
	return c.Not != nil && conditionScoped(*c.Not)
}

// exemptsPerson reports whether a still-active exception names this person.
func exemptsPerson(exceptions []policy.Exception, email string) bool {
	now := time.Now()
	for _, e := range exceptions {
		if e.Expires != nil && !now.Before(*e.Expires) {
			continue
		}
		for _, u := range e.Subject.Users {
			if strings.EqualFold(strings.TrimSpace(u), email) {
				return true
			}
		}
	}
	return false
}

// --- GA18: explanations, written by administrators ---------------------------

const policyExplanationMax = 1000

// handleGetPolicyExplanation answers GET /api/v1/policies/{id}/employee-explanation:
// what the people this policy affects are told about why it exists. Any
// console role may read it, as any may read the policy.
func (s *Server) handleGetPolicyExplanation(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	policyID, ok := s.tenantPolicyID(w, r, p)
	if !ok {
		return
	}
	all, err := s.db.PolicyExplanations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	e, found := all[policyID]
	if !found {
		e = store.PolicyExplanation{PolicyID: policyID}
	}
	writeJSON(w, r, http.StatusOK, e)
}

// handleSetPolicyExplanation answers PUT /api/v1/policies/{id}/employee-explanation
// {"body": "..."}; an empty body removes it. Gated as editing the policy is
// (policy.publish), audited -- it is what the company tells its employees --
// but it publishes nothing: the rule, and every device's bundle, are
// untouched.
func (s *Server) handleSetPolicyExplanation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	policyID, ok := s.tenantPolicyID(w, r, p)
	if !ok {
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	body := strings.TrimSpace(req.Body)
	if utf8.RuneCountInString(body) > policyExplanationMax {
		writeError(w, r, http.StatusBadRequest, "body is at most 1000 characters")
		return
	}
	before, err := s.db.PolicyExplanations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.SetPolicyExplanation(r.Context(), p.TenantID, policyID, body, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "policy.explanation_update", "policy", policyID.String(), map[string]any{
		"had_text": before[policyID].Body != "", "has_text": body != "",
	})
	after, err := s.db.PolicyExplanations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	e, found := after[policyID]
	if !found {
		e = store.PolicyExplanation{PolicyID: policyID}
	}
	writeJSON(w, r, http.StatusOK, e)
}

// tenantPolicyID parses the path id and confirms the policy is this
// tenant's (RLS answers "no rows" for another tenant's id).
func (s *Server) tenantPolicyID(w http.ResponseWriter, r *http.Request, p tenancy.Principal) (uuid.UUID, bool) {
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return uuid.Nil, false
	}
	if _, err := s.db.GetPolicy(r.Context(), p.TenantID, policyID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "policy not found")
			return uuid.Nil, false
		}
		s.fail(w, r, err)
		return uuid.Nil, false
	}
	return policyID, true
}

// --- GA18: the notice, in the languages an administrator wrote --------------

// noticeLanguage is one language a notice translation may be written in.
type noticeLanguage struct {
	Code  string `json:"code"`
	Label string `json:"label"`
}

// noticeLanguages is the closed list, each named in its own script. India's
// most spoken languages first; English is the shipped notice itself.
var noticeLanguages = []noticeLanguage{
	{"hi", "हिन्दी"}, {"bn", "বাংলা"}, {"mr", "मराठी"}, {"te", "తెలుగు"},
	{"ta", "தமிழ்"}, {"gu", "ગુજરાતી"}, {"ur", "اردو"}, {"kn", "ಕನ್ನಡ"},
	{"or", "ଓଡ଼ିଆ"}, {"ml", "മലയാളം"}, {"pa", "ਪੰਜਾਬੀ"}, {"as", "অসমীয়া"},
}

const noticeTranslationMax = 2000

func noticeLanguageLabel(code string) (string, bool) {
	for _, l := range noticeLanguages {
		if l.Code == code {
			return l.Label, true
		}
	}
	return "", false
}

type labelledTranslation struct {
	store.NoticeTranslation
	Label string `json:"label"`
}

func labelTranslations(in []store.NoticeTranslation) []labelledTranslation {
	out := make([]labelledTranslation, 0, len(in))
	for _, t := range in {
		label, ok := noticeLanguageLabel(t.Lang)
		if !ok {
			continue
		}
		out = append(out, labelledTranslation{NoticeTranslation: t, Label: label})
	}
	return out
}

// handleListNoticeTranslations answers GET /api/v1/notice/translations: the
// languages a translation may be written in, and those written so far.
// Readable by every console role, as the notice settings are.
func (s *Server) handleListNoticeTranslations(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner", "admin", "analyst", "auditor")
	if !ok {
		return
	}
	ts, err := s.db.NoticeTranslations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"languages": noticeLanguages, "translations": labelTranslations(ts),
	})
}

// handleSetNoticeTranslation answers PUT /api/v1/notice/translations/{lang}
// {"body": "..."}; an empty body removes that language. Owner or admin and
// audited, as editing the notice is. A person writes it: nothing here
// translates anything.
func (s *Server) handleSetNoticeTranslation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	lang := r.PathValue("lang")
	if _, ok := noticeLanguageLabel(lang); !ok {
		writeError(w, r, http.StatusBadRequest, "unsupported language")
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	body := strings.TrimSpace(req.Body)
	if utf8.RuneCountInString(body) > noticeTranslationMax {
		writeError(w, r, http.StatusBadRequest, "body is at most 2000 characters")
		return
	}
	before, err := s.db.NoticeTranslations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	had := false
	for _, t := range before {
		if t.Lang == lang {
			had = true
		}
	}
	if err := s.db.SetNoticeTranslation(r.Context(), p.TenantID, lang, body, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "notice.translation_update", "tenant", p.TenantID.String(), map[string]any{
		"lang": lang, "had_text": had, "has_text": body != "",
	})
	ts, err := s.db.NoticeTranslations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"languages": noticeLanguages, "translations": labelTranslations(ts),
	})
}

type myNotice struct {
	Published    bool                  `json:"published"`
	Organisation string                `json:"organisation"`
	ContactEmail string                `json:"contact_email,omitempty"`
	ExtraText    string                `json:"extra_text,omitempty"`
	UpdatedAt    *time.Time            `json:"updated_at,omitempty"`
	URL          string                `json:"url,omitempty"`
	Translations []labelledTranslation `json:"translations"`
}

// handleMyNotice answers GET /api/v1/me/notice: the employee notice as the
// person it is addressed to reads it -- whether it is published, whom to
// write to, the organisation's own paragraph, and the translations an
// administrator wrote. Readable by every role, the employee's included;
// the admin-only details of the settings (who last edited them) are left
// out. Translations are shown only once the notice is published.
func (s *Server) handleMyNotice(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	settings, err := s.db.NoticeSettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := myNotice{
		Published: settings.Published, Organisation: tenant.Name,
		ContactEmail: settings.ContactEmail, Translations: []labelledTranslation{},
	}
	if settings.Published {
		out.ExtraText, out.UpdatedAt = settings.ExtraText, settings.UpdatedAt
		out.URL = s.noticeResponseFor(r, settings, tenant.Slug).URL
		ts, err := s.db.NoticeTranslations(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out.Translations = labelTranslations(ts)
	}
	writeJSON(w, r, http.StatusOK, out)
}

// selfServiceRoutes registers the gaps-p4 routes (called once from routes).
func (s *Server) selfServiceRoutes() {
	s.mux.Handle("GET /api/v1/me/summary", s.authenticated(s.handleMySummary))
	s.mux.Handle("POST /api/v1/me/requests/{id}/withdraw", s.authenticated(s.handleWithdrawMyRequest))
	s.mux.Handle("POST /api/v1/me/requests/{id}/details", s.authenticated(s.handleAddMyRequestDetails))
	s.mux.Handle("GET /api/v1/me/policies", s.authenticated(s.handleMyPolicies))
	s.mux.Handle("GET /api/v1/me/notice", s.authenticated(s.handleMyNotice))
	s.mux.Handle("GET /api/v1/policies/{id}/employee-explanation", s.authenticated(s.handleGetPolicyExplanation))
	s.mux.Handle("PUT /api/v1/policies/{id}/employee-explanation", s.authenticated(s.handleSetPolicyExplanation))
	s.mux.Handle("GET /api/v1/notice/translations", s.authenticated(s.handleListNoticeTranslations))
	s.mux.Handle("PUT /api/v1/notice/translations/{lang}", s.authenticated(s.handleSetNoticeTranslation))
}
