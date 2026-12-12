package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Workspaces: every tenant the signed-in person belongs to, and the switch
// between them.
//
// There is no cross-tenant principal. A person who administers Acme India
// and audits Acme Europe is two users, one per tenant, that share an email
// (0001_core.sql makes email unique per tenant, deliberately). "My
// workspaces" is therefore the one place the console asks a question by
// email across tenants, and switching is not a change of tenant on an
// existing session but a brand-new session for the other user, with the old
// one ended. Nothing about the first tenant's session survives into the
// second; the second tenant's RLS sees a session issued inside it, like any
// other.

type workspaceSeats struct {
	Used int `json:"used"`
	// Max is null when nothing caps the fleet: the multi-tenant service and
	// every development build. The console then shows a count, not a bar.
	Max *int `json:"max"`
}

type workspaceRow struct {
	ID     string `json:"id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	Region string `json:"region"`
	Plan   string `json:"plan"`
	// Role is the caller's role in that tenant, which need not be the role
	// they hold here.
	Role             string         `json:"role"`
	Seats            workspaceSeats `json:"seats"`
	Reporting        int            `json:"reporting"`
	OpenIncidents    int            `json:"open_incidents"`
	OverdueIncidents int            `json:"overdue_incidents"`
	// Enforcement is the fleet mode: "enforce", "monitor" or "off" (no live
	// devices), from the same fleet counts handleEnforcementCapability
	// reports. It says what devices are set to do, not whether the
	// emergency stop is holding them back -- that is EmergencyStop.
	Enforcement string `json:"enforcement"`
	// EmergencyStop is the tenant's kill switch: true while blocking is
	// switched off for the whole fleet (PUT /api/v1/enforcement).
	EmergencyStop bool `json:"emergency_stop"`
	Current       bool `json:"current"`
	// TestData is the workspace's "test data only" label, and LastOpenedAt
	// the last activity of the caller's own sessions there (GC12).
	TestData     bool       `json:"test_data"`
	LastOpenedAt *time.Time `json:"last_opened_at"`
}

// handleListWorkspaces lists the caller's workspaces with each one's
// headline numbers.
//
// Any role: the list is about the person, not the tenant, and an auditor in
// one workspace may be an owner of another. Membership is resolved by email
// across tenants (store.ListMemberships, system-scoped); every count is then
// computed inside the tenant it describes, under that tenant's RLS, so a
// workspace's row shows exactly what the caller would see after switching
// to it and nothing a non-member could not.
func (s *Server) handleListWorkspaces(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}

	// Only a verified person resolves to other tenants. An unverified one
	// (an identity-provider-created account, or a development principal)
	// sees this workspace alone, with the reason, rather than a list built
	// from an email nobody has proven they can read.
	verified, err := s.verifiedPerson(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	memberships, err := s.db.ListMemberships(r.Context(), strings.ToLower(p.Email))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !verified {
		own := memberships[:0]
		for _, m := range memberships {
			if m.TenantID == p.TenantID {
				own = append(own, m)
			}
		}
		memberships = own
	}

	// The licence is a fact about the deployment, not a tenant: one cap,
	// shared. On the multi-tenant service it is absent and max stays null.
	var seatMax *int
	if state, err := s.licensing.State(r.Context()); err == nil && state.Licensed && state.SeatsMax > 0 {
		max := state.SeatsMax
		seatMax = &max
	}

	now := time.Now()
	rows := make([]workspaceRow, 0, len(memberships))
	for _, m := range memberships {
		counts, err := s.db.WorkspaceCounts(r.Context(), m.TenantID, now)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		capability, err := s.db.EnforcementState(r.Context(), m.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		// A tenant whose switch cannot be read is shown as not stopped,
		// the same way the rollout page tolerates it; it is the list of
		// workspaces, not the incident page.
		stopped := false
		if state, err := s.db.Enforcement(r.Context(), m.TenantID); err == nil {
			stopped = state.Disabled
		}
		rows = append(rows, workspaceRow{
			ID: m.TenantID.String(), Slug: m.Slug, Name: m.Name,
			Region: m.Region, Plan: m.Plan, Role: m.Role,
			Seats:            workspaceSeats{Used: counts.Devices, Max: seatMax},
			Reporting:        counts.Reporting,
			OpenIncidents:    counts.OpenIncidents,
			OverdueIncidents: counts.OverdueIncidents,
			Enforcement:      enforcementMode(capability.InEnforce, capability.Monitoring),
			EmergencyStop:    stopped,
			Current:          m.TenantID == p.TenantID,
			TestData:         m.TestData,
			LastOpenedAt:     m.LastOpenedAt,
		})
	}

	writeJSON(w, r, http.StatusOK, map[string]any{"workspaces": rows, "identity_verified": verified})
}

// enforcementMode collapses the fleet's capability counts to the one word a
// list has room for. A fleet with any device set to enforce is enforcing --
// whether it is *able* to is the capability endpoint's own, longer answer;
// a fleet with devices only in monitor mode is monitoring; a fleet with no
// live devices at all is neither.
func enforcementMode(inEnforce, monitoring int) string {
	switch {
	case inEnforce > 0:
		return "enforce"
	case monitoring > 0:
		return "monitor"
	default:
		return "off"
	}
}

// handleSwitchWorkspace moves the caller to another of their workspaces.
//
// The slug names the destination; who arrives there is decided by the
// caller's email, nothing in the request. A session is issued for the user
// the email resolves to in that tenant (store.CreateSession, exactly as OTP
// verification does), the cookie is replaced, and the session this request
// came in on is revoked -- a switch is a sign-out from one tenant and a
// sign-in to another, and both halves are audited where they happened: the
// departure in the tenant being left, the arrival in the tenant joined.
//
// 404 when the caller's email has no enabled user in that tenant, which
// reads the same whether the tenant exists or not: the slug of a tenant one
// does not belong to is not a fact this endpoint confirms.
func (s *Server) handleSwitchWorkspace(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}

	slug := strings.TrimSpace(r.PathValue("slug"))
	if slug == "" {
		writeError(w, r, http.StatusBadRequest, "workspace is required")
		return
	}

	// Membership is resolved by email, so the email must be one this person
	// has proven they own: a code typed from the mailbox. A service account's
	// email is a label its creator chose, and a just-in-time account from a
	// tenant's own identity provider is vouched for by that tenant, not by
	// this platform. Neither may open another tenant's door.
	if p.ServiceAccountTokenID != uuid.Nil {
		writeError(w, r, http.StatusForbidden, "API keys belong to one workspace and cannot switch")
		return
	}
	verified, err := s.verifiedPerson(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !verified {
		writeError(w, r, http.StatusForbidden,
			"sign in once with an email code to confirm you own this address; switching workspaces is available after that")
		return
	}

	target, err := s.db.FindMembership(r.Context(), slug, strings.ToLower(p.Email))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "workspace not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	// A workspace that refuses this role at sign-in refuses a switch too;
	// otherwise the old session is gone and the new one answers 403 to all.
	if msg, refused := s.signInRefused(r.Context(), target.TenantID, target.Role); refused {
		writeError(w, r, http.StatusForbidden, msg)
		return
	}

	from, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	now := time.Now()
	session, token, err := s.db.CreateSession(r.Context(), target.TenantID, target.UserID,
		r.UserAgent(), clientIP(r), now)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// The departure, recorded as the principal that is leaving.
	s.auditOn(r, p, "session.switch", "tenant", target.TenantID.String(), map[string]any{
		"direction": "leave", "from": from.Slug, "to": target.Slug,
	})
	// The arrival, recorded as the principal that has just been issued. The
	// audit chain is per tenant, so this row is the first trace of the switch
	// anyone reading the destination's log can see.
	arrived := tenancy.Principal{
		UserID: target.UserID, TenantID: target.TenantID,
		Email: p.Email, Role: target.Role, MayViewEvidence: target.MayViewEvidence,
		SessionID: session.ID,
	}
	s.auditOn(r, arrived, "session.switch", "tenant", p.TenantID.String(), map[string]any{
		"direction": "arrive", "from": from.Slug, "to": target.Slug,
	})

	// Only a cookie session has something to revoke. A bearer credential is
	// not a session and goes on working; it just also gets a cookie now.
	if p.SessionID != uuid.Nil {
		if err := s.db.RevokeSession(r.Context(), p.TenantID, p.SessionID, now); err != nil {
			s.log.Warn("could not revoke the session being switched away from", "err", err)
		}
	}

	s.log.Info("switched workspace", "email", p.Email, "from", from.Slug, "to", target.Slug, "role", target.Role)

	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite are set; Secure follows the request scheme (requestIsHTTPS) so local development over plain HTTP still signs in
		Name:     SessionCookie,
		Value:    token,
		Path:     "/",
		Expires:  session.ExpiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsHTTPS(r),
	})

	writeJSON(w, r, http.StatusOK, sessionResponse{
		UserID: target.UserID.String(), TenantID: target.TenantID.String(),
		Email: p.Email, Role: target.Role,
		MayViewEvidence: target.MayViewEvidence, ExpiresAt: session.ExpiresAt,
	})
}

// verifiedPerson is whether the caller is a human whose email this platform
// has verified (store.EmailVerified). Service-account tokens are never
// people; a development principal has no users row to be verified.
func (s *Server) verifiedPerson(ctx context.Context, p tenancy.Principal) (bool, error) {
	if p.ServiceAccountTokenID != uuid.Nil {
		return false, nil
	}
	return s.db.EmailVerified(ctx, p.TenantID, p.UserID)
}
