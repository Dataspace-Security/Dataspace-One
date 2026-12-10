package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/automation"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Response playbooks and data-at-rest clean-up tasks
// (internal/server/automation), and the owner's no-account link.

func (s *Server) integrationRoutes() {
	s.mux.Handle("GET /api/v1/playbooks", s.authenticated(s.handleListPlaybooks))
	s.mux.Handle("POST /api/v1/playbooks", s.authenticated(s.handleCreatePlaybook))
	s.mux.Handle("PUT /api/v1/playbooks/{id}", s.authenticated(s.handleUpdatePlaybook))
	s.mux.Handle("DELETE /api/v1/playbooks/{id}", s.authenticated(s.handleDeletePlaybook))
	s.mux.Handle("GET /api/v1/playbook-runs", s.authenticated(s.handleListPlaybookRuns))

	s.mux.Handle("GET /api/v1/cleanup-tasks", s.authenticated(s.handleListCleanupTasks))
	s.mux.Handle("POST /api/v1/cleanup-tasks", s.authenticated(s.handleCreateCleanupTasks))
	s.mux.Handle("POST /api/v1/cleanup-tasks/{id}/status", s.authenticated(s.handleSetCleanupStatus))
	s.mux.Handle("POST /api/v1/cleanup-tasks/{id}/notify", s.authenticated(s.handleNotifyCleanupOwner))

	// Unauthenticated: the file owner's link. The token is the credential,
	// posted in a body (the link carries it in the URL fragment, which no
	// browser sends to a server).
	s.mux.HandleFunc("POST /api/v1/cleanup/view", s.handleViewCleanupLink)
	s.mux.HandleFunc("POST /api/v1/cleanup/confirm", s.handleConfirmCleanupLink)
}

// --- Playbooks -------------------------------------------------------------------

type playbookRequest struct {
	Name        string          `json:"name"`
	Enabled     *bool           `json:"enabled,omitempty"`
	Triggers    []string        `json:"triggers"`
	MinSeverity string          `json:"min_severity,omitempty"`
	MinRisk     *int            `json:"min_risk,omitempty"`
	PolicyIDs   []uuid.UUID     `json:"policy_ids,omitempty"`
	Channels    []string        `json:"channels,omitempty"`
	Steps       json.RawMessage `json:"steps"`
	// GC8 conditions (gaps_p9_integrations.go). Left out on an update means
	// "as stored", so a client that predates them does not clear them.
	DeviceGroupIDs *[]uuid.UUID `json:"device_group_ids,omitempty"`
	SLABreached    *bool        `json:"sla_breached,omitempty"`
}

var channelNameRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// validatePlaybook checks a playbook, including that every step names
// something this tenant has -- a rule that pages a deleted Slack channel is
// found out now, not at three in the morning.
func (s *Server) validatePlaybook(r *http.Request, tenantID uuid.UUID, req playbookRequest) (store.Playbook, error) {
	pb := store.Playbook{TenantID: tenantID, Name: strings.TrimSpace(req.Name), Enabled: true}
	if req.Enabled != nil {
		pb.Enabled = *req.Enabled
	}
	if n := utf8.RuneCountInString(pb.Name); n < 1 || n > 100 {
		return pb, errors.New("a playbook needs a name of 1-100 characters")
	}
	for _, t := range req.Triggers {
		if t != store.TriggerOpened && t != store.TriggerEscalated {
			return pb, fmt.Errorf("trigger %q is not one of opened, escalated", t)
		}
		if !slices.Contains(pb.Triggers, t) {
			pb.Triggers = append(pb.Triggers, t)
		}
	}
	if len(pb.Triggers) == 0 {
		return pb, errors.New("choose when the playbook runs: when an incident opens, escalates, or both")
	}
	switch req.MinSeverity {
	case "", "low", "medium", "high", "critical":
		pb.MinSeverity = req.MinSeverity
	default:
		return pb, errors.New("min_severity must be low, medium, high or critical")
	}
	if req.MinRisk != nil {
		if *req.MinRisk < 0 || *req.MinRisk > 100 {
			return pb, errors.New("min_risk must be between 0 and 100")
		}
		pb.MinRisk = req.MinRisk
	}
	if len(req.PolicyIDs) > 50 || len(req.Channels) > 20 {
		return pb, errors.New("too many policies or channels in one playbook")
	}
	pb.PolicyIDs = req.PolicyIDs
	for _, c := range req.Channels {
		c = strings.ToLower(strings.TrimSpace(c))
		if !channelNameRe.MatchString(c) {
			return pb, fmt.Errorf("channel %q is not a channel name", c)
		}
		if !slices.Contains(pb.Channels, c) {
			pb.Channels = append(pb.Channels, c)
		}
	}
	steps, err := automation.ParseSteps(req.Steps)
	if err != nil {
		return pb, err
	}
	ctx := r.Context()
	for i, st := range steps {
		n := i + 1
		switch st.Type {
		case automation.StepNotify:
			if _, err := s.db.GetNotificationRoute(ctx, tenantID, *st.RouteID); err != nil {
				return pb, fmt.Errorf("step %d: no such notification channel", n)
			}
		case automation.StepTicket:
			if _, err := s.db.TicketingDestinationByName(ctx, tenantID, st.Destination); err != nil {
				return pb, fmt.Errorf("step %d: no ticketing destination named %q", n, st.Destination)
			}
		case automation.StepWebhook:
			if _, err := s.db.GetWebhookEndpoint(ctx, tenantID, *st.EndpointID); err != nil {
				return pb, fmt.Errorf("step %d: no such webhook endpoint", n)
			}
		case automation.StepAssign:
			members, err := s.db.ListMembers(ctx, tenantID, false)
			if err != nil {
				return pb, err
			}
			ok := false
			for _, m := range members {
				if m.ID == *st.UserID && !m.Disabled && m.Role != "auditor" {
					ok = true
				}
			}
			if !ok {
				return pb, fmt.Errorf("step %d: assign to a current member who can triage (not an auditor)", n)
			}
		}
	}
	pb.Steps, _ = json.Marshal(steps)
	return pb, nil
}

func (s *Server) handleListPlaybooks(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	pbs, err := s.db.ListPlaybooks(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if pbs == nil {
		pbs = []store.Playbook{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"playbooks": pbs})
}

func (s *Server) savePlaybook(w http.ResponseWriter, r *http.Request, id uuid.UUID) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	// gaps-p8 (GC6): an integration change may need a second person.
	if id == uuid.Nil {
		if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "playbook.create", nil, nil, "add a playbook") {
			return
		}
	} else if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "playbook.update",
		map[string]string{"id": id.String()}, nil, "change a playbook") {
		return
	}
	var req playbookRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	pb, err := s.validatePlaybook(r, p.TenantID, req)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	pb.ID = id
	if err := s.playbookConditions(r, p.TenantID, id, req, &pb); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.db.SavePlaybook(r.Context(), pb, &p.UserID)
	switch {
	case errors.Is(err, store.ErrPlaybookNameTaken):
		writeError(w, r, http.StatusConflict, "a playbook with that name already exists")
		return
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound, "not found")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	action := "playbook.update"
	if id == uuid.Nil {
		action = "playbook.create"
	}
	s.auditOn(r, p, action, "playbook", saved.ID.String(), map[string]any{
		"name": saved.Name, "enabled": saved.Enabled, "triggers": saved.Triggers,
		"min_severity": saved.MinSeverity, "min_risk": saved.MinRisk,
		"policy_ids": saved.PolicyIDs, "channels": saved.Channels, "steps": json.RawMessage(saved.Steps),
		"device_group_ids": saved.DeviceGroupIDs, "sla_breached": saved.SLABreached,
	})
	writeJSON(w, r, http.StatusOK, saved)
}

// handleCreatePlaybook: POST /api/v1/playbooks. Administrators only, and
// audited: a playbook acts unattended on the tenant's behalf.
func (s *Server) handleCreatePlaybook(w http.ResponseWriter, r *http.Request) {
	s.savePlaybook(w, r, uuid.Nil)
}

func (s *Server) handleUpdatePlaybook(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed playbook id")
		return
	}
	s.savePlaybook(w, r, id)
}

func (s *Server) handleDeletePlaybook(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed playbook id")
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "playbook.delete",
		map[string]string{"id": id.String()}, []byte{}, "remove a playbook") {
		return
	}
	name, err := s.db.DeletePlaybook(r.Context(), p.TenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "playbook.delete", "playbook", id.String(), map[string]any{"name": name})
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": id})
}

// handleListPlaybookRuns is the run history: GET /api/v1/playbook-runs,
// optionally ?playbook_id= or ?incident_id=.
func (s *Server) handleListPlaybookRuns(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	var pbID, incID *uuid.UUID
	for name, dst := range map[string]**uuid.UUID{"playbook_id": &pbID, "incident_id": &incID} {
		if raw := r.URL.Query().Get(name); raw != "" {
			id, err := uuid.Parse(raw)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "malformed "+name)
				return
			}
			*dst = &id
		}
	}
	runs, err := s.db.ListPlaybookRuns(r.Context(), tenantID, pbID, incID, queryLimit(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if runs == nil {
		runs = []store.PlaybookRun{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"runs": runs})
}

// --- Clean-up tasks ------------------------------------------------------------------

// cleanupRow is a task as the console shows it: under the caller's people
// view, so with pseudonyms on the owner is a pseudonym, the account name in
// the path is masked, and the owner's address is not shown.
type cleanupRow struct {
	store.CleanupTask
	OwnerPseudonymous bool `json:"owner_pseudonymous,omitempty"`
}

func (s *Server) cleanupRows(r *http.Request, tasks []store.CleanupTask) []cleanupRow {
	view := s.peopleView(r)
	out := make([]cleanupRow, len(tasks))
	for i, t := range tasks {
		row := cleanupRow{CleanupTask: t}
		row.OwnerRef, row.OwnerPseudonymous = view.User(t.OwnerRef, false)
		row.Path = view.Path(t.Path, false)
		if view.Pseudonymous() && row.OwnerEmail != "" {
			row.OwnerEmail = "(hidden)"
		}
		out[i] = row
	}
	return out
}

func (s *Server) handleListCleanupTasks(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	f := store.CleanupFilter{Status: r.URL.Query().Get("status"), Limit: queryLimit(r)}
	switch f.Status {
	case "", store.CleanupOpen, store.CleanupDone, store.CleanupDismissed:
	default:
		writeError(w, r, http.StatusBadRequest, "unknown status filter")
		return
	}
	if raw := r.URL.Query().Get("device_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device id")
			return
		}
		f.DeviceID = &id
	}
	tasks, err := s.db.ListCleanupTasks(r.Context(), tenantID, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	counts, err := s.db.CleanupCounts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"tasks": s.cleanupRows(r, tasks), "counts": counts})
}

type createCleanupRequest struct {
	FindingIDs []uuid.UUID `json:"finding_ids"`
	Action     string      `json:"action"`
	// Notify emails each owner who matched an account.
	Notify bool `json:"notify"`
}

// handleCreateCleanupTasks turns findings into tasks for their owners:
// POST /api/v1/cleanup-tasks. Triage roles: it emails people.
func (s *Server) handleCreateCleanupTasks(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	var req createCleanupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if !store.ValidCleanupAction(req.Action) {
		writeError(w, r, http.StatusBadRequest, "action must be delete, move or encrypt")
		return
	}
	if len(req.FindingIDs) == 0 || len(req.FindingIDs) > 200 {
		writeError(w, r, http.StatusBadRequest, "choose 1-200 files")
		return
	}
	findings, err := s.db.FindingsByID(r.Context(), p.TenantID, req.FindingIDs)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var tasks []store.CleanupTask
	created, notified, unmatched := 0, 0, 0
	var ownerNotices []store.ConnectorAction
	for _, f := range findings {
		// A clean-up task is carried out by an endpoint agent on its own
		// disk. A connector's finding has no device: asking its owner is
		// the connector's notify_owner, to the owner the provider names
		// (resolved to a workspace account when it is a logon name), under
		// the connector's remediate switch.
		if f.Source == "connector" {
			rec := s.notifyConnectorOwner(r, p, f.ID)
			if rec.Status == "done" {
				notified++
			} else {
				unmatched++
			}
			ownerNotices = append(ownerNotices, rec)
			continue
		}
		t, isNew, err := s.automation.CreateCleanupTask(r.Context(), p.TenantID, f, req.Action, &p.UserID, req.Notify)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if isNew {
			created++
			if t.NotifiedAt != nil {
				notified++
			}
			if t.OwnerEmail == "" {
				unmatched++
			}
		}
		tasks = append(tasks, t)
	}
	s.auditOn(r, p, "cleanup.create", "cleanup_task", "", map[string]any{
		"action": req.Action, "requested": len(req.FindingIDs), "created": created,
		"notified": notified, "no_owner": unmatched,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"created": created, "existing": len(findings) - created - len(ownerNotices), "notified": notified,
		"no_owner": unmatched, "missing": len(req.FindingIDs) - len(findings),
		"tasks": s.cleanupRows(r, tasks), "owner_notices": ownerNotices,
	})
}

type cleanupStatusRequest struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

func (s *Server) handleSetCleanupStatus(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed task id")
		return
	}
	var req cleanupStatusRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if utf8.RuneCountInString(req.Note) > 1000 {
		writeError(w, r, http.StatusBadRequest, "the note is limited to 1000 characters")
		return
	}
	t, err := s.db.SetCleanupTaskStatus(r.Context(), p.TenantID, id, req.Status, "console", &p.UserID, strings.TrimSpace(req.Note), false)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound, "not found")
		return
	case err != nil && strings.Contains(err.Error(), "not a clean-up status"):
		writeError(w, r, http.StatusBadRequest, "status must be open, done or dismissed")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "cleanup.status", "cleanup_task", id.String(), map[string]any{"status": t.Status})
	writeJSON(w, r, http.StatusOK, s.cleanupRows(r, []store.CleanupTask{t})[0])
}

// handleNotifyCleanupOwner sends the owner a fresh link (retiring the old).
func (s *Server) handleNotifyCleanupOwner(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.IncidentTriage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed task id")
		return
	}
	t, err := s.db.GetCleanupTask(r.Context(), p.TenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sent, sendErr := s.automation.SendCleanupLink(r.Context(), t)
	s.auditOn(r, p, "cleanup.notify", "cleanup_task", id.String(), map[string]any{"ok": sendErr == nil})
	if sendErr != nil {
		writeJSON(w, r, http.StatusOK, map[string]any{"ok": false, "error": sendErr.Error()})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "task": s.cleanupRows(r, []store.CleanupTask{sent})[0]})
}

// --- The owner's link ----------------------------------------------------------------

type cleanupLinkRequest struct {
	Token string `json:"token"`
	Note  string `json:"note,omitempty"`
}

// ownerView is what the link's page shows: the owner's own file and what to
// do about it. No owner name, no other task, nothing from the file.
type ownerView struct {
	Hostname  string   `json:"hostname"`
	Path      string   `json:"path"`
	DataTypes []string `json:"data_types"`
	Action    string   `json:"action"`
	Status    string   `json:"status"`
}

func (s *Server) readCleanupLink(w http.ResponseWriter, r *http.Request) (store.CleanupTask, cleanupLinkRequest, bool) {
	var req cleanupLinkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return store.CleanupTask{}, req, false
	}
	t, err := s.automation.VerifyLink(r.Context(), req.Token)
	if errors.Is(err, automation.ErrBadLink) {
		writeError(w, r, http.StatusNotFound, err.Error())
		return t, req, false
	}
	if err != nil {
		s.fail(w, r, err)
		return t, req, false
	}
	return t, req, true
}

// handleViewCleanupLink: POST /api/v1/cleanup/view {token}.
func (s *Server) handleViewCleanupLink(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.readCleanupLink(w, r)
	if !ok {
		return
	}
	writeJSON(w, r, http.StatusOK, ownerView{
		Hostname: t.Hostname, Path: t.Path, DataTypes: t.DataTypes, Action: t.Action, Status: t.Status,
	})
}

// handleConfirmCleanupLink: POST /api/v1/cleanup/confirm {token, note}.
// The owner says it is dealt with. Only an open task moves: a task security
// dismissed or already closed is not reopened from an email.
func (s *Server) handleConfirmCleanupLink(w http.ResponseWriter, r *http.Request) {
	t, req, ok := s.readCleanupLink(w, r)
	if !ok {
		return
	}
	note := strings.TrimSpace(req.Note)
	if utf8.RuneCountInString(note) > 1000 {
		writeError(w, r, http.StatusBadRequest, "the note is limited to 1000 characters")
		return
	}
	done, err := s.db.SetCleanupTaskStatus(r.Context(), t.TenantID, t.ID, store.CleanupDone, "owner", nil, note, true)
	if errors.Is(err, store.ErrCleanupNotOpen) {
		writeJSON(w, r, http.StatusOK, ownerView{
			Hostname: t.Hostname, Path: t.Path, DataTypes: t.DataTypes, Action: t.Action, Status: t.Status,
		})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail, _ := json.Marshal(map[string]any{"via": "owner_link", "noted": note != ""})
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: t.TenantID, OccurredAt: time.Now().UTC(), ActorEmail: t.OwnerEmail,
		Action: "cleanup.owner_confirm", TargetType: "cleanup_task", TargetID: t.ID.String(), Detail: detail,
	}); err != nil {
		s.log.Warn("could not audit a clean-up confirmation", "task", t.ID, "err", err)
	}
	writeJSON(w, r, http.StatusOK, ownerView{
		Hostname: done.Hostname, Path: done.Path, DataTypes: done.DataTypes, Action: done.Action, Status: done.Status,
	})
}
