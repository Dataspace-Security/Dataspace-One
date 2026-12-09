package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/remote"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Remote connect: a technician helping a person at a device, with that
// person's consent (internal/server/remote, docs/deploy/remote-connect.md).
//
//	GET  /api/v1/remote/settings                 any signed-in member
//	PUT  /api/v1/remote/settings                 the owner; switching on asks for step-up
//	PUT  /api/v1/devices/{id}/remote-tag         the owner: server, kiosk or none
//	POST /api/v1/remote/sessions                 remote.view, plus remote.<cap> per extra capability;
//	                                             control and shell ask for step-up
//	GET  /api/v1/remote/sessions                 history: everyone's for owner, admin and auditor,
//	                                             your own with remote.view
//	GET  /api/v1/remote/sessions/{id}            the technician, or owner, admin and auditor
//	POST /api/v1/remote/sessions/{id}/end        the technician, or the owner
//	POST /api/v1/remote/sessions/{id}/dispatch   the technician, once a second person approved
//	                                             an unattended session
//	GET  /api/v1/remote/sessions/{id}/signal     the technician holding the grant token
//	POST /api/v1/remote/sessions/{id}/signal     the same
//	GET  /api/v1/remote/sessions/{id}/ice        the same
//
// Every session route but the history needs an interactive console session:
// a service-account token cannot ask a person for anything. And all of them
// refuse while the workspace has remote connect off, whatever the caller's
// permissions -- that switch is what keeps the four remote.* permissions
// inert until an owner decides otherwise.
//
// The grant token travels in the X-Remote-Grant header, never a query
// string: request logs record paths and queries, never this header.

// RemoteGrantHeader carries the session's grant token on the technician's
// signalling requests.
const RemoteGrantHeader = "X-Remote-Grant"

// remoteSignalWait bounds a signal poll; under the console's write timeout.
const remoteSignalWait = 20 * time.Second

func (s *Server) setupRemote(r *remote.Service) {
	s.remote = r
	if s.remote == nil {
		opt := remote.Options{Notify: s.notify, Log: s.log}
		if s.sealer != nil && s.bundles != nil {
			opt.Sealer, opt.Keys = s.sealer, s.bundles
		}
		s.remote = remote.New(s.db, opt)
	}
	if s.commands != nil {
		pending := s.commands.Pending()
		s.remote.SetWake(pending.Notify)
	}
	s.changes.Register(store.ChangeActionRemoteUnattended, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var rp unattendedParams
			if err := json.Unmarshal(raw, &rp); err != nil || rp.SessionID == uuid.Nil {
				return fmt.Errorf("%w: a session id is required", changeapproval.ErrInvalidParams)
			}
			return nil
		},
		Apply: func(ctx context.Context, tx pgx.Tx, approver tenancy.Principal, a store.ChangeApproval) error {
			var rp unattendedParams
			if err := json.Unmarshal(a.Params, &rp); err != nil {
				return err
			}
			sess, err := s.remote.ApproveUnattendedTx(ctx, tx, a.TenantID, rp.SessionID, a.ID)
			if err != nil {
				return err
			}
			return s.txAudit(ctx, tx, approver, "remote.session.approve", "remote_session", sess.ID.String(), map[string]any{
				"device_id": sess.DeviceID.String(), "hostname": sess.Hostname, "technician": sess.TechnicianEmail,
				"change_approval": a.ID.String(), "unattended": true,
			})
		},
	})
}

type unattendedParams struct {
	SessionID uuid.UUID `json:"session_id"`
	DeviceID  uuid.UUID `json:"device_id"`
	Hostname  string    `json:"hostname"`
}

func (s *Server) remoteRoutes() {
	s.mux.Handle("GET /api/v1/remote/settings", s.authenticated(s.handleGetRemoteSettings))
	s.mux.Handle("PUT /api/v1/remote/settings", s.authenticated(s.handlePutRemoteSettings))
	s.mux.Handle("PUT /api/v1/devices/{id}/remote-tag", s.authenticated(s.handlePutRemoteTag))
	s.mux.Handle("GET /api/v1/devices/{id}/remote-tag", s.authenticated(s.handleGetRemoteTag))
	s.mux.Handle("POST /api/v1/remote/sessions", s.authenticated(s.handleCreateRemoteSession))
	s.mux.Handle("GET /api/v1/remote/sessions", s.authenticated(s.handleListRemoteSessions))
	s.mux.Handle("GET /api/v1/remote/sessions/{id}", s.authenticated(s.handleGetRemoteSession))
	s.mux.Handle("POST /api/v1/remote/sessions/{id}/end", s.authenticated(s.handleEndRemoteSession))
	s.mux.Handle("POST /api/v1/remote/sessions/{id}/dispatch", s.authenticated(s.handleDispatchRemoteSession))
	s.mux.Handle("GET /api/v1/remote/sessions/{id}/signal", s.authenticated(s.handlePollRemoteSignal))
	s.mux.Handle("POST /api/v1/remote/sessions/{id}/signal", s.authenticated(s.handlePostRemoteSignal))
	s.mux.Handle("GET /api/v1/remote/sessions/{id}/ice", s.authenticated(s.handleRemoteICE))
}

// remoteActor is the audit actor for a console principal, with the step-up
// and elevation records the service cannot see.
func remoteActor(r *http.Request, p tenancy.Principal) remote.Actor {
	extra := map[string]any{}
	if p.ElevationGrantID != uuid.Nil {
		extra["elevation_grant"] = p.ElevationGrantID.String()
	}
	if stepUp := stepUpAuditDetail(r.Context()); stepUp != nil {
		extra["step_up"] = stepUp
	}
	return remote.Actor{UserID: p.UserID, Email: p.Email, Extra: extra}
}

// remoteFail maps the service's errors to statuses.
func (s *Server) remoteFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, remote.ErrDisabled):
		writeErrorCode(w, r, http.StatusForbidden, "remote_disabled",
			"Remote connect is off for this workspace. An owner can turn it on under Settings, Security controls.", nil)
	case errors.Is(err, remote.ErrNotConfigured):
		writeError(w, r, http.StatusServiceUnavailable, "remote connect is not available on this deployment")
	case errors.Is(err, remote.ErrInvalid), errors.Is(err, changeapproval.ErrInvalidParams):
		writeError(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, remote.ErrUnattended):
		writeError(w, r, http.StatusForbidden,
			"unattended access needs a device tagged server or kiosk, in a workspace that allows it")
	case errors.Is(err, remote.ErrDeviceRetired):
		writeError(w, r, http.StatusConflict, "the device is retired")
	case errors.Is(err, remote.ErrSessionLive):
		writeError(w, r, http.StatusConflict, "this device already has a remote session in progress")
	case errors.Is(err, remote.ErrState):
		writeError(w, r, http.StatusConflict, "the session is not in a state that allows this")
	case errors.Is(err, remote.ErrNotYours):
		writeError(w, r, http.StatusForbidden, "only the technician who started the session can do this")
	case errors.Is(err, remote.ErrSessionNotFound), errors.Is(err, store.ErrDeviceNotFound):
		writeError(w, r, http.StatusNotFound, "not found")
	default:
		s.fail(w, r, err)
	}
}

// remoteEnabled refuses while the workspace has remote connect off: the
// settings switch here, or (checked first, by requireCapability) the Security
// controls capability every device holds in its ops document.
func (s *Server) remoteEnabled(w http.ResponseWriter, r *http.Request, p tenancy.Principal) bool {
	on, err := s.remote.Enabled(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	if !on {
		s.remoteFail(w, r, remote.ErrDisabled)
		return false
	}
	return true
}

// interactive refuses a bearer credential: remote connect asks a person for
// consent on behalf of a person.
func interactive(w http.ResponseWriter, r *http.Request, p tenancy.Principal) bool {
	if p.SessionID == uuid.Nil {
		writeError(w, r, http.StatusForbidden, "remote connect needs a signed-in console session, not an API key")
		return false
	}
	return true
}

func isOwner(p tenancy.Principal) bool { return p.Role == "owner" }

// --- Settings --------------------------------------------------------------------

type remoteSettingsResponse struct {
	store.RemoteSettings
	// Available is false on a deployment that cannot sign grants.
	Available bool `json:"available"`
	// TURN says whether a relay is configured; without one only devices the
	// browser can reach directly (or through STUN) connect.
	TURN bool `json:"turn"`
	// Can is what the caller may ask for -- the capabilities whose
	// permission they hold -- so the console offers only those. Empty while
	// remote connect is off or over an API key. The server checks again.
	Can []string `json:"can"`
	// Owner says the caller may change these settings and tag devices.
	Owner bool `json:"owner"`
}

// remoteCan lists the capabilities the caller may ask for.
func (s *Server) remoteCan(r *http.Request, p tenancy.Principal, settings store.RemoteSettings) []string {
	out := []string{}
	if !settings.Enabled || p.SessionID == uuid.Nil {
		return out
	}
	if on, err := s.capabilityEnabled(r.Context(), p.TenantID, protocol.CapabilityRemoteConnect); err != nil || !on {
		return out
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		return out
	}
	for _, c := range protocol.RemoteCapabilities {
		if set.Has(capabilityPermission(c)) {
			out = append(out, c)
		}
	}
	return out
}

func (s *Server) handleGetRemoteSettings(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	settings, err := s.remote.Settings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, remoteSettingsResponse{RemoteSettings: settings, Available: s.remote.Ready(),
		TURN: s.remote.HasTURN(), Can: s.remoteCan(r, p, settings), Owner: isOwner(p)})
}

func (s *Server) handlePutRemoteSettings(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !isOwner(p) {
		s.auditOn(r, p, "authz.denied", "remote_connect_settings", p.TenantID.String(), map[string]any{"action": "remote.settings.update"})
		writeError(w, r, http.StatusForbidden, "only the workspace owner can change remote connect")
		return
	}
	var body store.RemoteSettings
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	before, err := s.remote.Settings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Turning anything on that lets someone see or reach a screen is asked
	// for again; turning it off never is.
	widens := (body.Enabled && !before.Enabled) ||
		(body.UnattendedEnabled && !before.UnattendedEnabled) ||
		(body.RecordingEnabled && !before.RecordingEnabled)
	if widens && !s.requireStepUp(w, r, p, "remote.settings") {
		return
	}
	out, err := s.remote.SetSettings(r.Context(), p.TenantID, body, remoteActor(r, p))
	if err != nil {
		s.remoteFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, remoteSettingsResponse{RemoteSettings: out, Available: s.remote.Ready(),
		TURN: s.remote.HasTURN(), Can: s.remoteCan(r, p, out), Owner: isOwner(p)})
}

type remoteTagBody struct {
	Tag string `json:"tag"`
}

func (s *Server) handleGetRemoteTag(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	deviceID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	tag, err := s.db.RemoteTagFor(r.Context(), p.TenantID, deviceID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, remoteTagBody{Tag: tag})
}

func (s *Server) handlePutRemoteTag(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !isOwner(p) {
		writeError(w, r, http.StatusForbidden, "only the workspace owner can tag a device for unattended access")
		return
	}
	deviceID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	var body remoteTagBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if err := s.remote.SetTag(r.Context(), p.TenantID, deviceID, body.Tag, remoteActor(r, p)); err != nil {
		s.remoteFail(w, r, err)
		return
	}
	// The tag is a dynamic-group fact (0571): re-place this device now.
	if _, err := s.db.EvaluateDynamicGroups(r.Context(), p.TenantID, &deviceID, time.Now().UTC()); err != nil {
		s.log.Warn("evaluate dynamic groups after a tag change", "err", err)
	}
	writeJSON(w, r, http.StatusOK, body)
}

// --- Sessions ----------------------------------------------------------------------

type createRemoteSessionBody struct {
	DeviceID     uuid.UUID `json:"device_id"`
	Reason       string    `json:"reason"`
	Ticket       string    `json:"ticket"`
	Capabilities []string  `json:"capabilities"`
	Unattended   bool      `json:"unattended"`
}

// remoteSessionJSON is a session as the console reads it.
type remoteSessionJSON struct {
	store.RemoteSession
	// ConsentDeadline is when an unanswered prompt becomes a refusal: what
	// the technician's countdown counts to.
	ConsentDeadline *time.Time `json:"consent_deadline,omitempty"`
	// UserPseudonymous says LocalUser is a pseudonym, not the account the
	// device reported.
	UserPseudonymous bool `json:"user_pseudonymous,omitempty"`
}

// toRemoteSessionJSON is a session as the caller is shown it: the device's
// signed-in account (local_user) follows the pseudonym rule every list
// follows (peopleView).
func toRemoteSessionJSON(view people.View, sess store.RemoteSession) remoteSessionJSON {
	out := remoteSessionJSON{RemoteSession: sess}
	out.LocalUser, out.UserPseudonymous = view.User(sess.LocalUser, false)
	if sess.PromptedAt != nil {
		d := sess.PromptedAt.Add(protocol.RemoteConsentTimeout)
		out.ConsentDeadline = &d
	}
	return out
}

// capabilityPermission is the permission each capability needs.
func capabilityPermission(c string) rbac.Permission {
	switch c {
	case protocol.RemoteCapControl:
		return rbac.RemoteControl
	case protocol.RemoteCapFiles:
		return rbac.RemoteFiles
	case protocol.RemoteCapShell:
		return rbac.RemoteShell
	}
	return rbac.RemoteView
}

func (s *Server) handleCreateRemoteSession(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.requireCapability(w, r, rbac.RemoteView, protocol.CapabilityRemoteConnect)
	if !ok {
		return
	}
	if !interactive(w, r, p) || !s.remoteEnabled(w, r, p) {
		return
	}
	var body createRemoteSessionBody
	if err := decodeJSON(w, r, &body); err != nil || body.DeviceID == uuid.Nil {
		writeError(w, r, http.StatusBadRequest, "a device id is required")
		return
	}
	in := remote.RequestInput{DeviceID: body.DeviceID, Reason: body.Reason, Ticket: body.Ticket,
		Capabilities: body.Capabilities, Unattended: body.Unattended}
	if err := in.Normalise(); err != nil {
		s.remoteFail(w, r, err)
		return
	}
	// Each further capability is its own permission.
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, c := range in.Capabilities {
		if perm := capabilityPermission(c); !set.Has(perm) {
			s.auditOn(r, p, "authz.denied", "permission", string(perm), map[string]any{"permission": string(perm)})
			writeError(w, r, http.StatusForbidden, "insufficient permissions: "+string(perm))
			return
		}
	}
	// Asking to be able to drive someone's machine, or to open a shell on it,
	// is the kind of act step-up exists for.
	if slices.Contains(in.Capabilities, protocol.RemoteCapShell) {
		if !s.requireStepUp(w, r, p, string(rbac.RemoteShell)) {
			return
		}
	} else if slices.Contains(in.Capabilities, protocol.RemoteCapControl) {
		if !s.requireStepUp(w, r, p, string(rbac.RemoteControl)) {
			return
		}
	}

	sess, token, err := s.remote.Request(r.Context(), p.TenantID, in, remoteActor(r, p))
	if err != nil {
		s.remoteFail(w, r, err)
		return
	}
	if in.Unattended {
		// Always a second person: nobody is at the device to say no.
		why := fmt.Sprintf("Unattended remote session on %s: %s", sess.Hostname, firstNonEmpty(sess.Reason, sess.Ticket))
		a, err := s.changes.Request(r.Context(), p, store.ChangeActionRemoteUnattended,
			unattendedParams{SessionID: sess.ID, DeviceID: sess.DeviceID, Hostname: sess.Hostname}, why)
		if err != nil {
			_ = s.remote.Abandon(context.WithoutCancel(r.Context()), p.TenantID, sess.ID, remoteActor(r, p))
			s.remoteFail(w, r, err)
			return
		}
		if err := s.remote.AttachApproval(r.Context(), p.TenantID, sess.ID, a.ID); err != nil {
			s.fail(w, r, err)
			return
		}
		sess.ApprovalID = &a.ID
		writeJSON(w, r, http.StatusAccepted, map[string]any{
			"session": toRemoteSessionJSON(s.peopleView(r), sess), "pending_approval": a.ID.String(),
		})
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"session": toRemoteSessionJSON(s.peopleView(r), sess), "grant_token": token,
	})
}

// remoteReader is who may read every session: the people who read the audit
// log.
func remoteReader(p tenancy.Principal) bool { return p.IsAdmin() || p.Role == "auditor" }

func (s *Server) handleListRemoteSessions(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	f := store.RemoteSessionFilter{}
	if !remoteReader(p) {
		set, _, err := s.effectivePermissions(r.Context(), p)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !set.Has(rbac.RemoteView) {
			writeError(w, r, http.StatusForbidden, "insufficient permissions")
			return
		}
		f.TechnicianID = p.UserID
	}
	if raw := r.URL.Query().Get("device_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device id")
			return
		}
		f.DeviceID = id
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			f.Limit = n
		}
	}
	list, err := s.remote.List(r.Context(), p.TenantID, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := s.peopleView(r)
	out := make([]remoteSessionJSON, 0, len(list))
	for _, sess := range list {
		out = append(out, toRemoteSessionJSON(view, sess))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"sessions": out})
}

// remoteSession reads the session named in the path for a caller allowed to
// see it: its technician, or a reader. Anyone else is told it does not exist.
func (s *Server) remoteSession(w http.ResponseWriter, r *http.Request, p tenancy.Principal) (store.RemoteSession, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed session id")
		return store.RemoteSession{}, false
	}
	sess, err := s.remote.Get(r.Context(), p.TenantID, id)
	if err != nil {
		s.remoteFail(w, r, err)
		return store.RemoteSession{}, false
	}
	if !technicianOf(sess, p) && !remoteReader(p) {
		writeError(w, r, http.StatusNotFound, "not found")
		return store.RemoteSession{}, false
	}
	return sess, true
}

func technicianOf(sess store.RemoteSession, p tenancy.Principal) bool {
	return sess.TechnicianID != nil && *sess.TechnicianID == p.UserID
}

func (s *Server) handleGetRemoteSession(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	sess, ok := s.remoteSession(w, r, p)
	if !ok {
		return
	}
	writeJSON(w, r, http.StatusOK, toRemoteSessionJSON(s.peopleView(r), sess))
}

func (s *Server) handleEndRemoteSession(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	sess, ok := s.remoteSession(w, r, p)
	if !ok {
		return
	}
	// Ending is always allowed to the technician, and to the owner: stopping
	// a session never needs remote connect to be on.
	if !technicianOf(sess, p) && !isOwner(p) {
		writeError(w, r, http.StatusForbidden, "only the technician or the workspace owner can end this session")
		return
	}
	out, err := s.remote.End(r.Context(), p.TenantID, sess.ID, remoteActor(r, p))
	if err != nil {
		s.remoteFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, toRemoteSessionJSON(s.peopleView(r), out))
}

func (s *Server) handleDispatchRemoteSession(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.requireCapability(w, r, rbac.RemoteView, protocol.CapabilityRemoteConnect)
	if !ok {
		return
	}
	if !interactive(w, r, p) || !s.remoteEnabled(w, r, p) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed session id")
		return
	}
	sess, token, err := s.remote.Dispatch(r.Context(), p.TenantID, id, remoteActor(r, p))
	if err != nil {
		s.remoteFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"session": toRemoteSessionJSON(s.peopleView(r), sess), "grant_token": token})
}

// remoteTechnicianSession is the gate on the signalling routes: an
// interactive session, remote connect on, the session's own technician, and
// the grant token that was handed to them.
func (s *Server) remoteTechnicianSession(w http.ResponseWriter, r *http.Request) (store.RemoteSession, bool) {
	p, _, ok := s.requireCapability(w, r, rbac.RemoteView, protocol.CapabilityRemoteConnect)
	if !ok {
		return store.RemoteSession{}, false
	}
	if !interactive(w, r, p) || !s.remoteEnabled(w, r, p) {
		return store.RemoteSession{}, false
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed session id")
		return store.RemoteSession{}, false
	}
	sess, err := s.remote.Get(r.Context(), p.TenantID, id)
	if err != nil {
		s.remoteFail(w, r, err)
		return store.RemoteSession{}, false
	}
	if !technicianOf(sess, p) {
		writeError(w, r, http.StatusNotFound, "not found")
		return store.RemoteSession{}, false
	}
	if !remote.Live(sess.State) {
		// The token is gone with the session; say so plainly.
		writeJSON(w, r, http.StatusGone, protocol.RemoteSignalBatch{Signals: []protocol.RemoteSignal{}, State: sess.State})
		return store.RemoteSession{}, false
	}
	if err := remote.CheckToken(sess, r.Header.Get(RemoteGrantHeader)); err != nil {
		writeError(w, r, http.StatusForbidden, "the grant token does not match this session")
		return store.RemoteSession{}, false
	}
	return sess, true
}

func (s *Server) handlePollRemoteSignal(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.remoteTechnicianSession(w, r)
	if !ok {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	batch, err := s.remote.PollSignals(r.Context(), sess.TenantID, sess.ID, remote.SideTechnician, after, remoteSignalWait)
	if err != nil {
		s.remoteFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, batch)
}

type remoteSignalBody struct {
	Kind string `json:"kind"`
	Body string `json:"body"`
}

func (s *Server) handlePostRemoteSignal(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.remoteTechnicianSession(w, r)
	if !ok {
		return
	}
	var body remoteSignalBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 80<<10)).Decode(&body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if err := s.remote.PostSignal(r.Context(), sess, remote.SideTechnician, body.Kind, body.Body); err != nil {
		s.remoteFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRemoteICE(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.remoteTechnicianSession(w, r)
	if !ok {
		return
	}
	cfg, err := s.remote.ICE(sess, remote.SideTechnician)
	if err != nil {
		s.remoteFail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusOK, cfg)
}
