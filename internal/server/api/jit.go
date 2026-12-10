package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/breakglass"
	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Just-in-time access (PRD 16).
//
//	POST /api/v1/jit/requests          ask for a role's permissions or one permission, for N minutes, with a reason
//	GET  /api/v1/jit                   my live grants and open requests; ?scope=all for the workspace (admins, auditors)
//	POST /api/v1/jit/grants/{id}/revoke  end a grant now (its holder, or an owner or admin)
//
// A request always needs a second person: it is filed as change approval
// 'access.jit' (fileJITApproval, the one place this feature touches the
// approval engine) and the grant is written in the deciding transaction.
// Nothing is granted until then, and a denied or expired request grants
// nothing.
//
// What a grant adds is decided by rbac: a role's set or one permission,
// never the governance acts (rbac.JITGrantable). It is read on every
// request through the same elevation hook break-glass uses (jitElevation,
// installed by New), and its expiry is a SQL comparison, so a stopped sweeper
// cannot keep a grant alive; the sweep only writes the "ended" audit row.
//
// Like break-glass, a grant widens the permission-guarded acts
// (Server.require); the handful of handlers that check a role by name
// (requireAdmin) still see the person's own role.

// JIT window bounds. The schema's ceiling (0532) is 8 hours.
const (
	jitMinMinutes     = 15
	jitMaxMinutes     = 480
	jitDefaultMinutes = 60
	jitSweepInterval  = time.Minute
)

// jitParams is what an approved access.jit applies, decided by the
// requester when they asked.
type jitParams struct {
	Kind    string `json:"kind"`
	Target  string `json:"target"`
	Minutes int    `json:"minutes"`
}

// jitRoleRank orders the built-in roles for "is this an elevation at all".
func jitRoleRank(role string) int {
	switch role {
	case "owner":
		return 4
	case "admin":
		return 3
	case "analyst":
		return 2
	case "auditor":
		return 1
	}
	return 0
}

// validateJIT checks a request's shape: the kind, the target and the window.
func validateJIT(pp jitParams) error {
	switch pp.Kind {
	case store.JITKindRole:
		if pp.Target != "admin" && pp.Target != "analyst" && pp.Target != "auditor" {
			return errors.New("a role grant names admin, analyst or auditor (never owner)")
		}
	case store.JITKindPermission:
		if !rbac.JITGrantable(rbac.Permission(pp.Target)) {
			return fmt.Errorf("%q is not a permission a just-in-time grant may add", pp.Target)
		}
	default:
		return errors.New("kind must be role or permission")
	}
	if pp.Minutes < jitMinMinutes || pp.Minutes > jitMaxMinutes {
		return fmt.Errorf("minutes must be between %d and %d", jitMinMinutes, jitMaxMinutes)
	}
	return nil
}

// jitPermissions is what one grant adds.
func jitPermissions(g store.JITGrant) []rbac.Permission {
	if g.Kind == store.JITKindRole {
		return rbac.JITRolePermissions(g.Target)
	}
	return []rbac.Permission{rbac.Permission(g.Target)}
}

// --- The elevation hook -----------------------------------------------------

// elevations is the elevation hook New installs: break-glass and JIT,
// asked together on every request. It implements both ElevationChecker
// (for anything that only wants "is there a grant") and PermissionElevator.
type elevations struct {
	breakglass *breakglass.Service
	db         *store.DB
	log        *slog.Logger
	now        func() time.Time
}

func (e elevations) ActiveGrant(ctx context.Context, tenantID, userID uuid.UUID) (uuid.UUID, bool) {
	el, ok := e.ActiveElevation(ctx, tenantID, userID)
	return el.GrantID, ok
}

// ActiveElevation is the caller's live break-glass grant (Admin) and live
// JIT grants (Permissions). A read error is "no grant": elevation only ever
// adds permission, so failing to find one fails towards less access.
func (e elevations) ActiveElevation(ctx context.Context, tenantID, userID uuid.UUID) (Elevation, bool) {
	var el Elevation
	if e.breakglass != nil {
		if id, ok := e.breakglass.ActiveGrant(ctx, tenantID, userID); ok {
			el.GrantID, el.Admin = id, true
		}
	}
	grants, err := e.db.ActiveJITGrants(ctx, tenantID, userID, e.now())
	if err != nil {
		e.log.Warn("jit lookup failed; treating as no grant", "err", err)
	}
	for _, g := range grants {
		el.Permissions = append(el.Permissions, jitPermissions(g)...)
		if !el.Admin {
			el.GrantID = g.ID // ordered by expiry: the last one wins
		}
	}
	return el, el.Admin || len(el.Permissions) > 0
}

// --- The approval seam ------------------------------------------------------

// fileJITApproval is the one call this feature makes into the approval
// engine to ask: everything else it needs from approvals is the executor
// registered below. The change approval opens an approval-engine request of
// type administrative_privilege (approvalflow.ChangeRequestType), so the
// workspace's policy for that type -- its stages, approvers and SLA --
// decides it, and the grant is written only when the last stage approves.
func (s *Server) fileJITApproval(ctx context.Context, p tenancy.Principal, pp jitParams, reason string) (store.ChangeApproval, error) {
	return s.changes.Request(ctx, p, store.ChangeActionJITAccess, pp, reason)
}

// registerJITExecutor installs what an approved access.jit does. Called
// from New.
func (s *Server) registerJITExecutor() {
	s.changes.Register(store.ChangeActionJITAccess, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var pp jitParams
			if err := json.Unmarshal(raw, &pp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			if err := validateJIT(pp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			return nil
		},
		Apply: func(ctx context.Context, tx pgx.Tx, approver tenancy.Principal, a store.ChangeApproval) error {
			var pp jitParams
			if err := json.Unmarshal(a.Params, &pp); err != nil {
				return err
			}
			if err := validateJIT(pp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			// The requester must still be someone who may hold it: an
			// active, non-auditor person.
			var role string
			var disabled bool
			if err := tx.QueryRow(ctx, `select role, disabled from users where id = $1`, a.RequestedBy).
				Scan(&role, &disabled); err != nil {
				return fmt.Errorf("%w: the requester no longer exists", changeapproval.ErrInvalidParams)
			}
			if disabled || role == "auditor" {
				return fmt.Errorf("%w: the requester can no longer hold elevated access", changeapproval.ErrInvalidParams)
			}
			now := time.Now()
			aid, by := a.ID, approver.UserID
			g := store.JITGrant{
				TenantID: a.TenantID, ID: store.NewID(), UserID: a.RequestedBy, Kind: pp.Kind,
				Target: pp.Target, Reason: a.Reason, ApprovalID: &aid, ApprovedBy: &by,
				StartsAt: now, ExpiresAt: now.Add(time.Duration(pp.Minutes) * time.Minute),
			}
			if err := s.db.InsertJITGrantTx(ctx, tx, g); err != nil {
				return err
			}
			// The grant's own row, as the requester's: who holds it, what,
			// until when, who agreed.
			detail, _ := json.Marshal(map[string]any{
				"kind": pp.Kind, "target": pp.Target, "minutes": pp.Minutes, "reason": a.Reason,
				"expires_at": g.ExpiresAt, "approved_by": approver.Email, "change_approval": a.ID.String(),
			})
			if _, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
				TenantID: a.TenantID, ActorID: &a.RequestedBy, ActorEmail: a.RequestedByEmail,
				Action: "jit.grant", TargetType: "jit_grant", TargetID: g.ID.String(), Detail: detail,
			}); err != nil {
				return err
			}
			return nil
		},
	})
}

// --- HTTP --------------------------------------------------------------------

type jitRequestBody struct {
	Kind    string `json:"kind"`
	Target  string `json:"target"`
	Minutes int    `json:"minutes"`
	Reason  string `json:"reason"`
}

func (s *Server) handleRequestJIT(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	// A person signed in, never a token: a token is a credential its
	// minter holds, not a person who can be held to a reason.
	if p.ServiceAccountTokenID != uuid.Nil {
		writeError(w, r, http.StatusForbidden, "just-in-time access is asked for by a person signed in to the console")
		return
	}
	if p.Role == "auditor" || p.Role == "owner" {
		// An auditor's independence is the point of the role, as with
		// break-glass; an owner already holds everything.
		writeError(w, r, http.StatusForbidden, "an "+p.Role+" does not ask for just-in-time access")
		return
	}
	var body jitRequestBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	pp := jitParams{Kind: strings.TrimSpace(body.Kind), Target: strings.TrimSpace(body.Target), Minutes: body.Minutes}
	if pp.Minutes == 0 {
		pp.Minutes = jitDefaultMinutes
	}
	if err := validateJIT(pp); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if len(reason) < breakglass.MinReasonLen {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("a reason of at least %d characters is required", breakglass.MinReasonLen))
		return
	}
	// Asking for what one already holds is refused: a grant that adds
	// nothing is noise in the approvals queue and the audit log.
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	switch pp.Kind {
	case store.JITKindRole:
		if jitRoleRank(pp.Target) <= jitRoleRank(p.Role) {
			writeError(w, r, http.StatusBadRequest, "that role is not above your own")
			return
		}
	case store.JITKindPermission:
		if set.Has(rbac.Permission(pp.Target)) {
			writeError(w, r, http.StatusBadRequest, "you already hold that permission")
			return
		}
	}
	a, err := s.fileJITApproval(r.Context(), p, pp, reason)
	if err != nil {
		s.changeError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusAccepted, map[string]any{
		"queued": true, "change_approval": a,
		"message": "Asked. Nothing changes until another owner or administrator approves it under Requests.",
	})
}

// jitGrantView is a grant with how long it has left.
type jitGrantView struct {
	store.JITGrant
	Live             bool     `json:"live"`
	RemainingSeconds int      `json:"remaining_seconds"`
	Permissions      []string `json:"permissions"`
}

func viewJIT(g store.JITGrant, now time.Time) jitGrantView {
	v := jitGrantView{JITGrant: g, Live: g.RevokedAt == nil && g.ExpiresAt.After(now)}
	if v.Live {
		v.RemainingSeconds = int(g.ExpiresAt.Sub(now).Seconds())
	}
	for _, p := range jitPermissions(g) {
		v.Permissions = append(v.Permissions, string(p))
	}
	return v
}

func (s *Server) handleListJIT(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	var who *uuid.UUID
	if r.URL.Query().Get("scope") == "all" {
		if !p.IsAdmin() && p.Role != "auditor" {
			writeError(w, r, http.StatusForbidden, "insufficient permissions")
			return
		}
	} else {
		id := p.UserID
		who = &id
	}
	now := time.Now()
	grants, err := s.db.ListJITGrants(r.Context(), p.TenantID, who, r.URL.Query().Get("live") == "1", now, 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pending, err := s.db.PendingJITRequests(r.Context(), p.TenantID, who, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]jitGrantView, 0, len(grants))
	for _, g := range grants {
		out = append(out, viewJIT(g, now))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"grants": out, "pending": pending,
		"min_minutes": jitMinMinutes, "max_minutes": jitMaxMinutes,
		"grantable": jitGrantableCatalogue(),
	})
}

// jitGrantableCatalogue is the permissions the request form offers.
func jitGrantableCatalogue() []map[string]string {
	var out []map[string]string
	for _, info := range rbac.Catalogue() {
		if rbac.JITGrantable(info.Name) {
			out = append(out, map[string]string{"permission": string(info.Name), "description": info.Description})
		}
	}
	return out
}

func (s *Server) handleRevokeJIT(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed grant id")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSON(w, r, &body)
	var g store.JITGrant
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var holder uuid.UUID
		if err := tx.QueryRow(ctx, `select user_id from jit_grants where id = $1`, id).Scan(&holder); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return store.ErrJITNotFound
			}
			return err
		}
		if holder != p.UserID && !p.IsAdmin() {
			return errJITNotYours
		}
		var err error
		g, err = s.db.RevokeJITGrantTx(ctx, tx, id, p.UserID, strings.TrimSpace(body.Reason), time.Now())
		if err != nil {
			return err
		}
		return s.txAudit(ctx, tx, p, "jit.revoke", "jit_grant", id.String(), map[string]any{
			"holder": holder.String(), "kind": g.Kind, "target": g.Target, "reason": strings.TrimSpace(body.Reason),
		})
	})
	switch {
	case errors.Is(err, store.ErrJITNotFound):
		writeError(w, r, http.StatusNotFound, "no such live grant")
	case errors.Is(err, errJITNotYours):
		writeError(w, r, http.StatusForbidden, "only the holder, an owner or an administrator can end a grant")
	case err != nil:
		s.fail(w, r, err)
	default:
		writeJSON(w, r, http.StatusOK, viewJIT(g, time.Now()))
	}
}

var errJITNotYours = errors.New("jit: not your grant")

// jitExpiryPass writes the "ended" audit row for every grant that ran out
// since the last pass. Expiry itself was already in force: ActiveJITGrants
// compares against the clock on every request.
func (s *Server) jitExpiryPass(ctx context.Context, now time.Time) {
	for {
		ended, err := s.db.ExpiredJITGrants(ctx, now, 200)
		if err != nil {
			s.log.Warn("jit expiry sweep", "err", err)
			return
		}
		for _, g := range ended {
			uid := g.UserID
			detail, _ := json.Marshal(map[string]any{"kind": g.Kind, "target": g.Target, "expired_at": g.ExpiresAt})
			if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
				TenantID: g.TenantID, ActorID: &uid, Action: "jit.expire", TargetType: "jit_grant",
				TargetID: g.ID.String(), Detail: detail,
			}); err != nil {
				s.log.Warn("jit expiry audit", "err", err, "grant", g.ID)
			}
		}
		if len(ended) < 200 {
			return
		}
	}
}
