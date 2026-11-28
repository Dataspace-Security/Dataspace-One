package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Workspace extras (GC12).
//
//	GET  /api/v1/workspace/profile   any member: the workspace's name, address, region, test-data label
//	PUT  /api/v1/workspace/profile   owner: {name, test_data}
//	POST /api/v1/workspaces          create a workspace from the console
//
// Creating from the console is the public sign-up, run for a signed-in
// person: the same gate (-signup), the same request budget, the same checks
// and signups row, the same emailed code (the console then calls
// POST /api/v1/signup/verify, which makes the workspace and signs the
// person into it). What the console adds is the copy of this workspace's
// policies -- switched off, never published -- and the test-data label.

type workspaceProfileBody struct {
	Name     *string `json:"name"`
	TestData *bool   `json:"test_data"`
}

func (s *Server) handleGetWorkspaceProfile(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	prof, err := s.db.GetTenantProfile(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, prof)
}

func (s *Server) handlePutWorkspaceProfile(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	if p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can change the workspace profile")
		return
	}
	var body workspaceProfileBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	cur, err := s.db.GetTenantProfile(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	name, testData := cur.Name, cur.TestData
	if body.Name != nil {
		name = strings.TrimSpace(*body.Name)
		if name == "" || utf8.RuneCountInString(name) > 200 {
			writeError(w, r, http.StatusBadRequest, "the name must be 1-200 characters")
			return
		}
	}
	if body.TestData != nil {
		testData = *body.TestData
	}
	if name == cur.Name && testData == cur.TestData {
		writeJSON(w, r, http.StatusOK, cur)
		return
	}
	before, err := s.db.SetTenantProfile(r.Context(), p.TenantID, name, testData)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "tenant.profile_update", "tenant", p.TenantID.String(), map[string]any{
		"before": map[string]any{"name": before.Name, "test_data": before.TestData},
		"after":  map[string]any{"name": name, "test_data": testData},
	})
	cur.Name, cur.TestData = name, testData
	writeJSON(w, r, http.StatusOK, cur)
}

type createWorkspaceBody struct {
	OrgName      string `json:"org_name"`
	Slug         string `json:"slug"`
	Region       string `json:"region"`
	Plan         string `json:"plan"`
	CopyPolicies bool   `json:"copy_policies"`
	TestData     bool   `json:"test_data"`
}

func (s *Server) handleCreateWorkspace(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	if !s.signupEnabled(w, r) {
		return
	}
	if s.mailer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "sign-up needs email configured")
		return
	}
	if p.ServiceAccountTokenID != uuid.Nil {
		writeError(w, r, http.StatusForbidden, "API keys belong to one workspace and cannot create another")
		return
	}
	// The new workspace is owned by this email, and the person will move
	// into it by it; the same proof switching asks for.
	verified, err := s.verifiedPerson(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !verified {
		writeError(w, r, http.StatusForbidden,
			"sign in with an emailed code first: a new workspace is owned by an email you have proven you can read")
		return
	}
	if !s.checkOTPRateLimit(w, r, "signup-request:", signupRequestRateLimitWindow, signupRequestRateLimitMax) {
		return
	}
	var body createWorkspaceBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	extras := store.Signup{TestData: body.TestData}
	if body.CopyPolicies {
		// Policy definitions leave this workspace only at the hands of
		// someone who may already change them here.
		if !p.IsAdmin() {
			writeError(w, r, http.StatusForbidden, "only an owner or admin can copy this workspace's policies")
			return
		}
		from, by := p.TenantID, p.UserID
		extras.CopyPoliciesFrom, extras.CopyRequestedBy = &from, &by
	}
	plan := strings.TrimSpace(body.Plan)
	if plan == "" {
		plan = "starter"
	}
	name := p.Email
	if m, err := s.db.GetMember(r.Context(), p.TenantID, p.UserID); err == nil && strings.TrimSpace(m.DisplayName) != "" {
		name = m.DisplayName
	}
	s.beginSignup(w, r, signupBody{
		Name: name, Email: p.Email, OrgName: body.OrgName, Slug: body.Slug,
		Region: body.Region, Plan: plan, BillingCycle: "monthly",
	}, extras)
}

// afterSignupExtras runs what a console-made sign-up asked for once its
// workspace exists: the copy of policies, re-checked now against the
// requester's role in the source workspace (it may have changed while the
// code was in the mailbox). Failures are logged and audited, never fatal:
// the workspace and the person's session already exist.
func (s *Server) afterSignupExtras(r *http.Request, owner tenancy.Principal, result store.SignupResult) {
	sg := result.Signup
	if sg.TestData {
		s.auditOn(r, owner, "tenant.profile_update", "tenant", result.Tenant.ID.String(), map[string]any{
			"after": map[string]any{"test_data": true}, "source": "create",
		})
	}
	if sg.CopyPoliciesFrom == nil || sg.CopyRequestedBy == nil {
		return
	}
	from, by := *sg.CopyPoliciesFrom, *sg.CopyRequestedBy
	role, err := s.db.ActiveMemberRole(r.Context(), from, by)
	if err != nil || (role != "owner" && role != "admin") {
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			s.log.Warn("could not check the policy-copy requester", "err", err)
		}
		s.auditOn(r, owner, "policy.copy_refused", "tenant", from.String(), map[string]any{
			"reason": "the requester is no longer an owner or admin of the source workspace",
		})
		return
	}
	copied, err := s.db.CopyPoliciesAsDrafts(r.Context(), from, result.Tenant.ID, &owner.UserID)
	if err != nil {
		s.log.Warn("could not copy policies into a new workspace", "err", err, "tenant", result.Tenant.ID)
		s.auditOn(r, owner, "policy.copy_failed", "tenant", from.String(), nil)
		return
	}
	names := make([]string, len(copied))
	for i, c := range copied {
		names[i] = c.Name
	}
	// Recorded in both workspaces: here what arrived, there what left.
	s.auditOn(r, owner, "policy.copy_in", "tenant", from.String(), map[string]any{
		"from": from.String(), "count": len(copied), "policies": names, "enabled": false, "published": false,
	})
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: from, ActorID: &by, ActorEmail: owner.Email,
		Action: "policy.copy_out", TargetType: "tenant", TargetID: result.Tenant.ID.String(),
		Detail: p9JSON(map[string]any{"to": result.Tenant.Slug, "count": len(copied), "policies": names}),
	}); err != nil {
		s.log.Warn("could not audit a policy copy in the source workspace", "err", err)
	}
}

// p9JSON marshals an audit detail map; such a map always marshals.
func p9JSON(v map[string]any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}
