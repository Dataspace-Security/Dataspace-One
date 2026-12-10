package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// The self-service portal's requests (PRD 40, 0551). A person -- most often
// on the employee role, but any member -- asks ahead of time for USB access,
// a DLP exception or software, tracks it, and may withdraw it; the security
// team decides it in a queue. The end-user prompt on the device deep-links
// here with the kind, policy and event reference filled in.
//
// Self-scoped by construction like the rest of /me: the requester is the
// session's account, never a body field, and someone else's request is a 404.
// The decider is never the requester (store and schema both refuse it).

// serviceRequestWithdrawRE is the employee role's one write on a portal
// request (employeeAllowed).
var serviceRequestWithdrawRE = regexp.MustCompile(`^/api/v1/me/service-requests/[0-9a-fA-F-]{36}/withdraw$`)

// portalLanguages is the portal and prompt languages (PRD 40), in the order
// the language picker lists them. The console's string tables
// (web/console/src/lib/i18n.ts) carry the same codes; a test keeps them equal.
var portalLanguages = []string{"en", "hi", "mr", "ta", "te", "bn", "kn", "gu"}

func (s *Server) serviceRequestRoutes() {
	s.mux.Handle("GET /api/v1/me/portal", s.authenticated(s.handleMyPortal))
	s.mux.Handle("GET /api/v1/me/service-requests", s.authenticated(s.handleListMyServiceRequests))
	s.mux.Handle("POST /api/v1/me/service-requests", s.authenticated(s.handleCreateServiceRequest))
	s.mux.Handle("POST /api/v1/me/service-requests/{id}/withdraw", s.authenticated(s.handleWithdrawServiceRequest))
	s.mux.Handle("GET /api/v1/service-requests", s.authenticated(s.handleListServiceRequests))
	s.mux.Handle("POST /api/v1/service-requests/{id}/decide", s.authenticated(s.handleDecideServiceRequest))
	s.mux.Handle("GET /api/v1/self-service/settings", s.authenticated(s.handleGetSelfServiceSettings))
	s.mux.Handle("PUT /api/v1/self-service/settings", s.authenticated(s.handlePutSelfServiceSettings))
}

// handleMyPortal answers GET /api/v1/me/portal: what the portal needs to
// draw itself -- whether own events are shown, and the languages it offers.
func (s *Server) handleMyPortal(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	st, err := s.db.GetSelfServiceSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"show_own_events": st.ShowOwnEvents, "languages": portalLanguages,
		"kinds": []string{store.ServiceRequestUSB, store.ServiceRequestException, store.ServiceRequestSoftware},
	})
}

type serviceRequestBody struct {
	Kind          string `json:"kind"`
	Subject       string `json:"subject"`
	Justification string `json:"justification"`
	Duration      string `json:"duration"`
	DeviceID      string `json:"device_id"`
	PolicyID      string `json:"policy_id"`
	SourceRef     string `json:"source_ref"`
	Language      string `json:"language"`
}

var languageTagRE = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$`)

// handleCreateServiceRequest answers POST /api/v1/me/service-requests.
func (s *Server) handleCreateServiceRequest(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if p.ServiceAccountTokenID != uuid.Nil {
		writeError(w, r, http.StatusForbidden, "a request is filed by a person, not an API token")
		return
	}
	var body serviceRequestBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	body.Subject = strings.TrimSpace(body.Subject)
	body.Justification = strings.TrimSpace(body.Justification)
	switch {
	case !store.ValidServiceRequestKind(body.Kind):
		writeError(w, r, http.StatusBadRequest, "kind must be usb_access, dlp_exception or software")
		return
	case body.Subject == "" || utf8.RuneCountInString(body.Subject) > 200:
		writeError(w, r, http.StatusBadRequest, "say what you need in 1 to 200 characters")
		return
	case utf8.RuneCountInString(body.Justification) < 10 || utf8.RuneCountInString(body.Justification) > 2000:
		writeError(w, r, http.StatusBadRequest, "say why you need it in 10 to 2000 characters")
		return
	case !store.ValidServiceRequestDuration(body.Duration):
		writeError(w, r, http.StatusBadRequest, "duration must be 1d, 7d, 30d or permanent")
		return
	case utf8.RuneCountInString(body.SourceRef) > 200:
		writeError(w, r, http.StatusBadRequest, "the reference is too long")
		return
	}
	lang := body.Language
	if lang == "" || !languageTagRE.MatchString(lang) {
		lang = "en"
	}
	req := store.ServiceRequest{
		Kind: body.Kind, RequesterID: p.UserID, RequesterEmail: p.Email, Subject: body.Subject,
		Justification: body.Justification, Duration: body.Duration, SourceRef: body.SourceRef, Language: lang,
	}
	if body.DeviceID != "" {
		if id, err := uuid.Parse(body.DeviceID); err == nil {
			req.DeviceID = &id
		}
	}
	if body.PolicyID != "" {
		if id, err := uuid.Parse(body.PolicyID); err == nil {
			req.PolicyID = &id
		}
	}
	out, err := s.db.CreateServiceRequest(r.Context(), p.TenantID, req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditAsServiceRequester(r, p, "service_request.create", out.ID, map[string]any{"kind": out.Kind})
	// The approvers, by name: never the whole workspace, which includes other
	// employees (see remediation.EscalateOverdue for the same reason).
	if ids, err := s.db.ChangeApprovers(r.Context(), p.TenantID, false, p.UserID); err == nil {
		for i, id := range ids {
			id := id
			s.notify.Emit(r.Context(), p.TenantID, notify.ServiceRequestFiled, notify.Payload{
				Title: "A self-service request is waiting", Body: "Someone asked for " + serviceKindWords(out.Kind) + ".",
				Link: "/service-requests", Recipient: &id, SkipRoutes: i > 0,
			})
		}
	}
	writeJSON(w, r, http.StatusCreated, out)
}

func serviceKindWords(kind string) string {
	switch kind {
	case store.ServiceRequestUSB:
		return "USB access"
	case store.ServiceRequestException:
		return "a DLP exception"
	case store.ServiceRequestSoftware:
		return "software"
	}
	return kind
}

// auditAsServiceRequester writes the requester's own act without naming
// them, for the reason auditAsRequester gives.
func (s *Server) auditAsServiceRequester(r *http.Request, p tenancy.Principal, action string, id uuid.UUID, detail map[string]any) {
	s.auditAsRequesterTarget(r, p, action, "service_request", id, detail)
}

func (s *Server) handleListMyServiceRequests(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rows, err := s.db.ListServiceRequests(r.Context(), p.TenantID, &p.UserID, "", 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"requests": rows})
}

func (s *Server) serviceRequestError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrServiceRequestNotFound):
		writeError(w, r, http.StatusNotFound, "request not found")
	case errors.Is(err, store.ErrServiceRequestNotPending):
		writeError(w, r, http.StatusConflict, "This request has already been decided or withdrawn.")
	case errors.Is(err, store.ErrServiceRequestSelf):
		writeError(w, r, http.StatusForbidden, "you cannot decide your own request")
	default:
		s.fail(w, r, err)
	}
}

func (s *Server) handleWithdrawServiceRequest(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, ok := myRequestID(w, r)
	if !ok {
		return
	}
	out, err := s.db.WithdrawServiceRequest(r.Context(), p.TenantID, id, p.UserID)
	if err != nil {
		s.serviceRequestError(w, r, err)
		return
	}
	s.auditAsServiceRequester(r, p, "service_request.withdraw", id, map[string]any{})
	writeJSON(w, r, http.StatusOK, out)
}

// handleListServiceRequests is the queue: GET /api/v1/service-requests.
// The requester is shown under the reader's people view.
func (s *Server) handleListServiceRequests(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalDecide)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	if status != "" && status != store.ServiceRequestPending && status != store.ServiceRequestApproved &&
		status != store.ServiceRequestDenied && status != store.ServiceRequestWithdrawn {
		writeError(w, r, http.StatusBadRequest, "unknown status")
		return
	}
	rows, err := s.db.ListServiceRequests(r.Context(), p.TenantID, nil, status, queryLimit(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	type row struct {
		store.ServiceRequest
		RequesterPseudonymous bool `json:"requester_pseudonymous,omitempty"`
		// Execution is what the approval carried out (approval_actions.go).
		Execution *store.ApprovalExecution `json:"execution,omitempty"`
	}
	ids := make([]uuid.UUID, len(rows))
	for i, x := range rows {
		ids[i] = x.ID
	}
	execs, err := s.db.ApprovalExecutionsFor(r.Context(), p.TenantID, store.ExecSourceServiceRequest, ids)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]row, len(rows))
	for i, x := range rows {
		out[i] = row{ServiceRequest: x}
		out[i].RequesterEmail, out[i].RequesterPseudonymous = view.User(x.RequesterEmail, false)
		if e, ok := execs[x.ID]; ok {
			out[i].Execution = &e
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"requests": out})
}

type serviceDecisionBody struct {
	Approve bool   `json:"approve"`
	Note    string `json:"note"`
}

func (s *Server) handleDecideServiceRequest(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ApprovalDecide)
	if !ok {
		return
	}
	if p.ServiceAccountTokenID != uuid.Nil {
		writeError(w, r, http.StatusForbidden, "a request is decided by a person signed in, not an API token")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request id")
		return
	}
	var body serviceDecisionBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if utf8.RuneCountInString(body.Note) > 1000 {
		writeError(w, r, http.StatusBadRequest, "the note is limited to 1000 characters")
		return
	}
	out, err := s.db.DecideServiceRequest(r.Context(), p.TenantID, id, p.UserID, body.Approve, strings.TrimSpace(body.Note))
	if err != nil {
		s.serviceRequestError(w, r, err)
		return
	}
	s.auditOn(r, p, "service_request.decide", "service_request", id.String(), map[string]any{
		"status": out.Status, "kind": out.Kind,
	})
	// An approval carries out what was asked: the USB or DLP exception
	// grant, or the catalogue install (approval_actions.go).
	var exec *store.ApprovalExecution
	if out.Status == store.ServiceRequestApproved {
		e := s.carryOutServiceRequest(r.Context(), p.TenantID, out, p.Email)
		exec = &e
	}
	requester := out.RequesterID
	word := "denied"
	if out.Status == store.ServiceRequestApproved {
		word = "approved"
	}
	notice := "Your request for " + serviceKindWords(out.Kind) + " was " + word + "."
	if exec != nil {
		switch {
		case exec.Status == store.ExecDone && exec.ExpiresAt != nil:
			notice += " It is in place until " + exec.ExpiresAt.UTC().Format("2 Jan 15:04 MST") + "."
		case exec.Status == store.ExecDone:
			notice += " It is being put in place."
		default:
			notice += " The security team will finish setting it up."
		}
	}
	s.notify.Emit(r.Context(), p.TenantID, notify.ServiceRequestDecided, notify.Payload{
		Title: "Your request was " + word, Body: notice,
		Link: "/my-requests", Recipient: &requester, SkipRoutes: true,
	})
	writeJSON(w, r, http.StatusOK, struct {
		store.ServiceRequest
		Execution *store.ApprovalExecution `json:"execution,omitempty"`
	}{out, exec})
}

func (s *Server) handleGetSelfServiceSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.remediationReader(w, r)
	if !ok {
		return
	}
	st, err := s.db.GetSelfServiceSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

func (s *Server) handlePutSelfServiceSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var body store.SelfServiceSettings
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if err := s.db.PutSelfServiceSettings(r.Context(), p.TenantID, body, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "self_service.settings", "self_service_settings", p.TenantID.String(), map[string]any{
		"show_own_events": body.ShowOwnEvents,
	})
	writeJSON(w, r, http.StatusOK, body)
}
