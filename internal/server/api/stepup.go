package api

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Step-up: a fresh second factor and a typed reason for the console actions
// that can do the most harm in the fewest clicks -- the emergency stop,
// turning tamper protection off, rotating secrets, revealing an uninstall
// code, break-glass, deleting a policy, granting an exception for longer
// than a day, and removing or resetting a second factor.
//
// One helper, requireStepUp, that a handler calls after its own role check
// (so a caller without the permission is told that, not asked for a code).
// The factor is proven separately -- POST /api/v1/me/mfa/verify, or the
// passkey pair -- which stamps the session's mfa_at; within five minutes of
// that, a request carrying X-Step-Up-Reason passes. The reason travels with
// each request rather than being stored with the factor, so one proof does
// not pass a stale reason to the next action. The audit row the handler
// writes then carries both (auditOn reads stepUpRecord off the context).
//
// Only an interactive console session is asked. A non-interactive credential
// (an enrollment, dev-token or API key) has no second factor to give, is
// scoped, and every action it takes is audited under its own identity. A
// service-account token is the same: it is not refused step-up-gated actions
// by pretending the check passed -- an owner-role key's owner rights are what
// make that impossible -- but those rights reach no step-up-gated act,
// because the only principals who can pass the check are the ones the step-up
// exists to re-ask a person who is: console sessions that carry a fresh
// second factor. A service-account token has none, and the person who minted
// it uses their own session for step-up-gated acts.
//
// Three acts are stricter for a token, not looser: the emergency stop,
// switching tamper protection off and revealing an uninstall code take
// protection off the fleet. requireProtectionStepUp refuses them to every
// service-account token except an owner-role one minted carrying
// protection:disable -- an admin-role token included, which requireStepUp
// alone would let through.

const (
	// StepUpReasonHeader carries the typed reason, percent-encoded so any
	// language survives a header.
	StepUpReasonHeader = "X-Step-Up-Reason"
	// stepUpWindow is how long a proven factor counts as fresh.
	stepUpWindow       = 5 * time.Minute
	stepUpReasonMinLen = 10
	stepUpReasonMaxLen = 500
)

// stepUpRecord is what requireStepUp established for this request, for the
// audit row. A pointer parked on the context by authenticate, so a handler
// does not have to thread a new request through to auditOn.
type stepUpRecord struct {
	Action     string
	Reason     string
	Method     string
	VerifiedAt time.Time
}

type stepUpKey struct{}

func withStepUpSlot(ctx context.Context) context.Context {
	return context.WithValue(ctx, stepUpKey{}, &stepUpRecord{})
}

func stepUpFrom(ctx context.Context) *stepUpRecord {
	rec, _ := ctx.Value(stepUpKey{}).(*stepUpRecord)
	return rec
}

// stepUpReason reads the reason header: percent-decoded, trimmed, and with
// control characters refused rather than stored in the audit log.
func stepUpReason(r *http.Request) string {
	raw := r.Header.Get(StepUpReasonHeader)
	if raw == "" {
		return ""
	}
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		decoded = raw
	}
	decoded = strings.TrimSpace(decoded)
	for _, c := range decoded {
		if c < 0x20 && c != '\t' || c == 0x7f {
			return ""
		}
	}
	return decoded
}

// stepUpFresh reports whether the session proved a second factor within
// the window.
func stepUpFresh(p tenancy.Principal, now time.Time) bool {
	if p.MFAAt == nil {
		return false
	}
	age := now.Sub(*p.MFAAt)
	return age >= -time.Minute && age <= stepUpWindow
}

// stepUpUntil is when the session's factor stops counting, if it still does.
func stepUpUntil(p tenancy.Principal, now time.Time) *time.Time {
	if !stepUpFresh(p, now) {
		return nil
	}
	until := p.MFAAt.Add(stepUpWindow)
	return &until
}

// requireStepUp is the opt-in check. It writes the refusal itself and
// returns false, or records the step-up for the audit row and returns true.
func (s *Server) requireStepUp(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action string) bool {
	if p.SessionID == uuid.Nil && !(p.Role == "owner" && p.ServiceAccountTokenID != uuid.Nil) {
		return true
	}
	now := time.Now()
	reason := stepUpReason(r)
	fresh := stepUpFresh(p, now)
	if utf8.RuneCountInString(reason) > stepUpReasonMaxLen {
		writeError(w, r, http.StatusBadRequest, "the reason is too long")
		return false
	}
	if !fresh || utf8.RuneCountInString(reason) < stepUpReasonMinLen {
		enrolled := true
		if !fresh {
			factors, err := s.db.FactorsFor(r.Context(), p.TenantID, p.UserID)
			if err != nil {
				s.fail(w, r, err)
				return false
			}
			enrolled = factors.Any()
		}
		msg := "Confirm it's you with your authenticator app or passkey, and say why."
		if fresh {
			msg = "Say why you are doing this; the reason goes in the audit log."
		} else if !enrolled {
			msg = "This action needs a second factor. Add an authenticator app or passkey under Settings, Sign-in & SSO, first."
		}
		writeErrorCode(w, r, http.StatusForbidden, "step_up_required", msg, map[string]any{
			"action": action, "factor_fresh": fresh, "enrolled": enrolled,
			"reason_min_length": stepUpReasonMinLen,
		})
		return false
	}
	if rec := stepUpFrom(r.Context()); rec != nil {
		*rec = stepUpRecord{Action: action, Reason: reason, Method: p.MFAMethod, VerifiedAt: *p.MFAAt}
	}
	// Its own row as well as the act's: some acts are audited by their own
	// service (break-glass) or in their own transaction, and the step-up
	// must be on the record whichever way the act is.
	s.auditOn(r, p, "stepup.authorise", "action", action, nil)
	return true
}

// requireProtectionStepUp is requireStepUp for the acts that take protection
// off the fleet: the emergency stop, tamper protection off and the uninstall
// code reveal. A console session is asked exactly what requireStepUp asks.
// A service-account token has no second factor, so it stands in for one only
// as an explicit grant: an owner-role token minted carrying
// scopeProtectionDisable, which only the owner can mint and only behind
// step-up. Any other token -- admin-role, or owner-role without the scope,
// including a legacy unscoped one -- is refused and the refusal audited. The
// token still owes the typed reason, so the record says why either way.
func (s *Server) requireProtectionStepUp(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action string) bool {
	if p.ServiceAccountTokenID == uuid.Nil {
		return s.requireStepUp(w, r, p, action)
	}
	if p.Role != "owner" || !slices.Contains(p.Scopes, scopeProtectionDisable) {
		s.auditOn(r, p, "authz.denied", "action", action, map[string]any{
			"credential": "service_account_token", "token_id": p.ServiceAccountTokenID.String(),
			"role": p.Role, "required_scope": scopeProtectionDisable,
		})
		writeErrorCode(w, r, http.StatusForbidden, "token_scope_required",
			"Only an owner-role token carrying the "+scopeProtectionDisable+" scope can do this; sign in to the console to do it with step-up.",
			map[string]any{"action": action, "scope": scopeProtectionDisable})
		return false
	}
	reason := stepUpReason(r)
	if n := utf8.RuneCountInString(reason); n < stepUpReasonMinLen || n > stepUpReasonMaxLen {
		writeErrorCode(w, r, http.StatusForbidden, "step_up_required",
			"Say why you are doing this in the "+StepUpReasonHeader+" header; the reason goes in the audit log.",
			map[string]any{"action": action, "reason_min_length": stepUpReasonMinLen})
		return false
	}
	s.auditOn(r, p, "stepup.authorise", "action", action, map[string]any{
		"method": "token_scope", "scope": scopeProtectionDisable,
		"token_id": p.ServiceAccountTokenID.String(), "reason": reason,
	})
	return true
}

// stepUpAuditDetail is what auditOn adds to a row written under step-up.
func stepUpAuditDetail(ctx context.Context) map[string]any {
	rec := stepUpFrom(ctx)
	if rec == nil || rec.Action == "" {
		return nil
	}
	out := map[string]any{
		"action": rec.Action, "reason": rec.Reason, "method": rec.Method,
		"verified_at": rec.VerifiedAt.UTC().Format(time.RFC3339),
	}
	// On a replayed change the step-up is the approver's, while the row may
	// be attributed to the requester whose authority it applied with: name
	// who proved it (D3).
	if by := replayApprover(ctx); by != "" {
		out["by"] = by
	}
	return out
}
