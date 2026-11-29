package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Invitations: the way a console gets its second administrator when no
// identity provider is provisioning accounts. An invitation names an address
// and a role; the email-code sign-in path (otp.go) treats an open invitation
// as eligible, and the first verified code creates the account.

// maxInvitationsPerRequest bounds one POST. A team is invited a handful at a
// time; a thousand addresses in one body is a paste gone wrong, not a plan.
const maxInvitationsPerRequest = 50

type invitationRow struct {
	ID             string    `json:"id"`
	Email          string    `json:"email"`
	Role           string    `json:"role"`
	InvitedBy      string    `json:"invited_by"`
	InvitedByEmail string    `json:"invited_by_email,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	Expired        bool      `json:"expired"`
}

func toInvitationRow(inv store.Invitation, now time.Time) invitationRow {
	return invitationRow{
		ID: inv.ID.String(), Email: inv.Email, Role: inv.Role,
		InvitedBy: inv.InvitedBy.String(), InvitedByEmail: inv.InvitedByEmail,
		CreatedAt: inv.CreatedAt, ExpiresAt: inv.ExpiresAt, Expired: !inv.Open(now),
	}
}

type createInvitationsRequest struct {
	Emails []string `json:"emails"`
	Role   string   `json:"role"`
}

// validRole reports whether a role is one of the four this product has.
func validRole(role string) bool {
	switch role {
	case "owner", "admin", "analyst", "auditor":
		return true
	}
	return false
}

// handleCreateInvitations invites one or more addresses at one role.
//
// POST /api/v1/invitations  {"emails": ["a@x", "b@x"], "role": "analyst"}
//
// Addresses that already have an account are skipped and named in the
// response, not refused: "invite the whole team" should do the right thing
// for the three people who are already here. Only an owner may invite an
// owner -- the same rule handleChangeRole applies to granting the role, for
// the same reason: an admin who could mint an owner could become one.
func (s *Server) handleCreateInvitations(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req createInvitationsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !validMemberRole(req.Role) {
		writeError(w, r, http.StatusBadRequest, "unknown role")
		return
	}
	if req.Role == "owner" && p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can invite an owner")
		return
	}
	if len(req.Emails) == 0 {
		writeError(w, r, http.StatusBadRequest, "at least one email is required")
		return
	}
	if len(req.Emails) > maxInvitationsPerRequest {
		writeError(w, r, http.StatusBadRequest,
			fmt.Sprintf("at most %d invitations per request", maxInvitationsPerRequest))
		return
	}
	// gaps-p8 (GC6): inviting an Owner or Admin may need a second person,
	// the same as making someone one.
	if req.Role == "owner" || req.Role == "admin" {
		body, _ := json.Marshal(req)
		invitees := make([]string, 0, len(req.Emails))
		for _, e := range req.Emails {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
				invitees = append(invitees, e)
			}
		}
		if s.p8GateReplayParams(w, r, p, store.ChangeActionRoleGrantAdmin, replayParams{
			Route:    "invitation.create",
			Summary:  fmt.Sprintf("invite %s as %s", plural(len(req.Emails), "person", "people"), roleTitle(req.Role)),
			Role:     req.Role,
			Invitees: invitees,
		}, body) {
			return
		}
	}

	emails := make([]string, 0, len(req.Emails))
	seen := map[string]bool{}
	for _, raw := range req.Emails {
		addr, err := mail.ParseAddress(strings.TrimSpace(raw))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, fmt.Sprintf("invalid email %q", strings.TrimSpace(raw)))
			return
		}
		email := strings.ToLower(addr.Address)
		if seen[email] {
			continue
		}
		seen[email] = true
		emails = append(emails, email)
	}

	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	now := time.Now()
	created := make([]invitationRow, 0, len(emails))
	skipped := make([]string, 0)
	mailStatus := "sent"
	if s.mailer == nil {
		mailStatus = "not configured"
	}
	for _, email := range emails {
		// A removed account (users.removed_at set) does not count as having
		// one: it is exactly the person an administrator might bring back,
		// and AcceptInvitation reinstates that row rather than failing on
		// the email's uniqueness.
		if m, err := s.db.MemberByEmail(r.Context(), p.TenantID, email); err == nil &&
			(m.RemovedAt == nil || m.IsServiceAccount) {
			skipped = append(skipped, email)
			continue
		}

		inv, err := s.db.CreateInvitation(r.Context(), p.TenantID, email, req.Role, p.UserID, now)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.auditOn(r, p, "invitation.create", "invitation", inv.ID.String(), map[string]any{
			"email": inv.Email, "role": inv.Role, "expires_at": inv.ExpiresAt.Format(time.RFC3339),
		})
		s.sendInvitation(r, tenant, p.Email, inv)
		created = append(created, toInvitationRow(inv, now))
	}

	writeJSON(w, r, http.StatusCreated, map[string]any{
		"invitations": created, "skipped": skipped, "mail": mailStatus,
	})
}

// sendInvitation emails one invitee. Plain text, the same shape the OTP
// mail takes. A nil mailer is not an error: the rows exist, the response
// says mail is not configured, and the administrator can pass the sign-in
// instructions on by hand.
//
// The sign-in page asks for the organisation first, so the mail names it --
// the slug, which is what the field takes, not the display name -- and links
// to a sign-in page with it already filled in. Without that, an invitee's
// first step was a field they had no way to answer.
func (s *Server) sendInvitation(r *http.Request, tenant store.Tenant, inviterEmail string, inv store.Invitation) {
	if s.mailer == nil {
		return
	}
	link := s.consoleURL(r) + "?org=" + url.QueryEscape(tenant.Slug)
	body := fmt.Sprintf(
		"%s invited you to %s on DSS ONE as %s.\n\n"+
			"To accept, open %s and sign in with your email address. "+
			"A one-time code will be sent to %s; there is no password to set.\n\n"+
			"Organisation: %s\n\n"+
			"This invitation expires in %d days. If you were not expecting it, you can ignore this email.",
		inviterEmail, tenant.Name, roleArticle(inv.Role), link, inv.Email, tenant.Slug,
		int(store.InvitationLifetime.Hours()/24))
	subject := fmt.Sprintf("You're invited to %s on DSS ONE", tenant.Name)
	if err := s.mailer.Send(r.Context(), inv.Email, subject, body); err != nil {
		s.log.Warn("could not send an invitation", "err", err, "tenant", inv.TenantID)
	}
}

// roleArticle: "an owner", "an admin", "an analyst", "an auditor". All four
// take "an"; written as a function so a fifth role would not read oddly.
func roleArticle(role string) string {
	switch role[0] {
	case 'a', 'e', 'i', 'o', 'u':
		return "an " + role
	}
	return "a " + role
}

// consoleURL is the address an invitee is told to open: this request's own
// origin, honouring the proxy's forwarded scheme. The server has no
// configured public URL of its own for the console (the OIDC service keeps
// one privately for its redirect URI), and the administrator sending the
// invite is, by definition, looking at the right address.
func (s *Server) consoleURL(r *http.Request) string {
	if s.consoleBase != "" {
		return strings.TrimRight(s.consoleBase, "/") + "/"
	}
	scheme := "http"
	if requestIsHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/"
}

// handleListInvitations lists the open invitations, expired ones included
// and marked.
//
// GET /api/v1/invitations
func (s *Server) handleListInvitations(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	invs, err := s.db.ListOpenInvitations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := time.Now()
	rows := make([]invitationRow, 0, len(invs))
	for _, inv := range invs {
		rows = append(rows, toInvitationRow(inv, now))
	}
	// Owner or Admin invitations still waiting for a second person: not
	// invitations yet, but the page shows them so nobody files them again.
	pending, err := s.db.PendingInvitations(r.Context(), p.TenantID)
	if err != nil {
		s.log.Warn("invitations: could not read waiting invitations", "err", err)
		pending = []store.PendingInvitation{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"invitations": rows, "pending": pending})
}

// handleResendInvitation gives an open invitation a fresh seven days and
// emails it again.
//
// POST /api/v1/invitations/{id}/resend
func (s *Server) handleResendInvitation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed invitation id")
		return
	}
	inv, err := s.db.GetInvitation(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !mayManageInvitation(p, inv) {
		writeError(w, r, http.StatusForbidden, "only an owner can resend an owner's invitation")
		return
	}
	now := time.Now()
	if err := s.db.ResendInvitation(r.Context(), p.TenantID, id, now); err != nil {
		s.fail(w, r, err)
		return
	}
	inv, err = s.db.GetInvitation(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "invitation.resend", "invitation", id.String(), map[string]any{
		"email": inv.Email, "role": inv.Role, "expires_at": inv.ExpiresAt.Format(time.RFC3339),
	})
	s.sendInvitation(r, tenant, p.Email, inv)

	mailStatus := "sent"
	if s.mailer == nil {
		mailStatus = "not configured"
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"invitation": toInvitationRow(inv, now), "mail": mailStatus,
	})
}

// handleRevokeInvitation withdraws an open invitation. A code already
// emailed against it stops working with it: every invitation query on the
// sign-in path requires revoked_at to be null.
//
// DELETE /api/v1/invitations/{id}
func (s *Server) handleRevokeInvitation(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed invitation id")
		return
	}
	inv, err := s.db.GetInvitation(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !mayManageInvitation(p, inv) {
		writeError(w, r, http.StatusForbidden, "only an owner can revoke an owner's invitation")
		return
	}
	if err := s.db.RevokeInvitation(r.Context(), p.TenantID, id, time.Now()); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusConflict, "invitation is no longer open")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "invitation.revoke", "invitation", id.String(), map[string]any{
		"email": inv.Email, "role": inv.Role,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true})
}

// mayManageInvitation is the owner rule handleCreateInvitations applies,
// carried through to the invitation's whole life: an admin who may not
// invite an owner may not extend an owner's invitation another seven days
// either, nor withdraw the one an owner sent. Every other invitation is any
// administrator's to manage.
func mayManageInvitation(p tenancy.Principal, inv store.Invitation) bool {
	return inv.Role != "owner" || p.Role == "owner"
}

// acceptInvitation is the sign-in side: called by handleVerifyOTP once a
// code issued against an invitation has verified. The account that results
// is the actor on its own acceptance audit row -- there is no other
// principal in the request, and "this person joined" is the fact the log
// should carry under their own id.
func (s *Server) acceptInvitation(r *http.Request, inv store.Invitation, now time.Time) (store.User, error) {
	user, err := s.db.AcceptInvitation(r.Context(), inv.TenantID, inv.ID, now)
	if err != nil {
		return store.User{}, err
	}
	s.auditOn(r, tenancy.Principal{
		UserID: user.ID, TenantID: user.TenantID, Email: user.Email, Role: user.Role,
	}, "invitation.accept", "invitation", inv.ID.String(), map[string]any{
		"email": user.Email, "role": user.Role, "invited_by": inv.InvitedBy.String(),
	})
	s.notifyMemberJoined(r.Context(), user)
	return user, nil
}
