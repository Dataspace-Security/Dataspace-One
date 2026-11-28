package api

import "net/http"

// The owner recovery (break-glass) code as a workspace sign-in setting.
//
// It used to exist only as a side effect of saving OIDC, so a workspace
// that signs in with SAML -- or with email codes and an IP allow-list --
// had no way back in of its own if the IdP or the list went wrong: only the
// platform operator's clear. Saving either SSO configuration still mints
// one; these routes let an owner see whether one is waiting and mint a new
// one (after using it, or when the person holding it leaves) without
// re-saving an identity provider.

// handleGetRecoveryCode: GET /api/v1/security/recovery-code, administrators.
// Whether an unspent code exists and when it was minted; never the code.
func (s *Server) handleGetRecoveryCode(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	st, err := s.db.SignInRecoveryCodeStatus(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

// handleMintRecoveryCode: POST /api/v1/security/recovery-code, owners only.
// Replaces any earlier code and returns the new one this once. Owners only
// because only an owner can redeem one, and minting a new code voids the
// one an owner may already have stored away.
//
// Behind step-up, the same as the SSO saves that mint one: the code signs its
// holder in as the owner past the identity provider and the IP allow-list,
// so handing a fresh one out is as weighty as anything else step-up guards.
// The break-glass session is exempt for the reason signingSaveStepUp gives --
// it is the owner back in after spending the last code, and minting the next
// one is part of getting out of that state. An owner-role service-account
// token never passes (requireStepUp): it has no second factor to give.
func (s *Server) handleMintRecoveryCode(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	if !s.signingSaveStepUp(w, r, p, "signin.recovery_code_mint") {
		return
	}
	code, err := mintRecoveryCode()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.SetSignInRecoveryCode(r.Context(), p.TenantID, p.UserID, hashRecoveryCode(code)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "signin.recovery_code_rotated", "tenant", p.TenantID.String(), nil)
	st, err := s.db.SignInRecoveryCodeStatus(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"recovery_code": code, "set": st.Set, "created_at": st.CreatedAt,
	})
}
