package api

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/totp"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"rsc.io/qr"
)

// Second factors for console users: an authenticator app (TOTP) and
// passkeys (WebAuthn). Either satisfies a workspace's MFA requirement and
// either proves a step-up. A passkey is also a way to sign in on its own:
// with user verification it is possession and a PIN or biometric, which is
// two factors in one gesture.
//
//	GET    /api/v1/me/mfa                          what this person has
//	POST   /api/v1/me/mfa/totp/enroll              a new secret (pending)
//	POST   /api/v1/me/mfa/totp/confirm  {code}     confirms it
//	DELETE /api/v1/me/mfa/totp                     step-up
//	POST   /api/v1/me/mfa/verify        {code}     proves the factor on this session
//	POST   /api/v1/me/mfa/passkey/begin|finish     the same with a passkey
//	POST   /api/v1/me/passkeys/register/begin|finish
//	DELETE /api/v1/me/passkeys/{id}                step-up
//	POST   /api/v1/auth/passkey/begin|finish       sign in with a passkey
//
// The enrolment endpoints are reachable while a session still owes a second
// factor (mfaExempt) -- that is how a person is walked through enrolment at
// sign-in -- but only for someone who has no factor yet: anyone who has one
// must prove it before adding another, or a stolen password would be enough
// to plant an attacker's authenticator.

const (
	totpIssuer = "DSS ONE"
	// ceremonyLifetime bounds a WebAuthn exchange: long enough to find a
	// security key, short enough that a challenge left lying about is not
	// a standing one.
	ceremonyLifetime = 5 * time.Minute
	// The per-person budget on guessing a code, beside the per-source one:
	// a six-digit code with a one-step skew is three guesses in a million,
	// and ten tries in fifteen minutes keeps it there.
	mfaVerifyWindow = 15 * time.Minute
	mfaVerifyMax    = 10
	// The per-source budget on passkey sign-in.
	passkeySignInWindow = 5 * time.Minute
	passkeySignInMax    = 30
)

// newWebAuthn builds the relying party from the console's public address:
// its host is the RP ID and its origin the only origin accepted. Without a
// configured address there is no RP ID to bind credentials to, and passkeys
// are reported unavailable rather than bound to a guess.
func newWebAuthn(consoleURL string) *webauthn.WebAuthn {
	u, err := url.Parse(strings.TrimSpace(consoleURL))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Hostname() != "localhost") {
		return nil
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: "DSS ONE",
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
	})
	if err != nil {
		return nil
	}
	return wa
}

// webauthnUser adapts a console user and their passkeys to the library.
type webauthnUser struct {
	user  store.User
	keys  []store.Passkey
	creds []webauthn.Credential
}

func (u *webauthnUser) WebAuthnID() []byte {
	id := u.user.ID
	return id[:]
}
func (u *webauthnUser) WebAuthnName() string { return u.user.Email }
func (u *webauthnUser) WebAuthnDisplayName() string {
	return firstNonEmptyString(u.user.DisplayName, u.user.Email)
}
func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func (s *Server) loadWebAuthnUser(r *http.Request, tenantID, userID uuid.UUID) (*webauthnUser, error) {
	user, err := s.db.FindUserByID(r.Context(), tenantID, userID)
	if err != nil {
		return nil, err
	}
	keys, err := s.db.PasskeysFor(r.Context(), tenantID, userID)
	if err != nil {
		return nil, err
	}
	u := &webauthnUser{user: user, keys: keys}
	for _, k := range keys {
		var c webauthn.Credential
		if err := json.Unmarshal(k.Credential, &c); err != nil {
			return nil, err
		}
		u.creds = append(u.creds, c)
	}
	return u, nil
}

// sessionPrincipal is the principal for the /me/mfa and passkey endpoints,
// which are about a console session and mean nothing to an API key.
func sessionPrincipal(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return tenancy.Principal{}, false
	}
	if p.SessionID == uuid.Nil {
		writeError(w, r, http.StatusForbidden, "second factors belong to console sessions, not API keys")
		return tenancy.Principal{}, false
	}
	return p, true
}

// mayEnrol refuses adding a factor on a session that owes one when the
// person already has one: prove the existing factor first.
func (s *Server) mayEnrol(w http.ResponseWriter, r *http.Request, p tenancy.Principal) bool {
	if p.MFASatisfied() {
		return true
	}
	factors, err := s.db.FactorsFor(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	if factors.Any() {
		writeErrorCode(w, r, http.StatusForbidden, "mfa_required",
			"Confirm your existing second factor before adding another.", nil)
		return false
	}
	return true
}

// markMFA stamps the session with a proven factor and answers the time it
// counts for step-up until.
func (s *Server) markMFA(r *http.Request, p tenancy.Principal, method string) (time.Time, error) {
	now := time.Now()
	if err := s.db.MarkSessionMFA(r.Context(), p.TenantID, p.SessionID, method, now); err != nil {
		return time.Time{}, err
	}
	// "MFA used" on the sign-in history row of the sign-in this completes
	// (0531). Best effort, like the row itself.
	if err := s.db.MarkSignInMFA(r.Context(), p.TenantID, p.SessionID, method, now); err != nil {
		s.log.Warn("could not stamp the sign-in's second factor", "err", err)
	}
	return now.Add(stepUpWindow), nil
}

// --- GET /api/v1/me/mfa ----------------------------------------------------------

type passkeyView struct {
	store.Passkey
	Transports []string `json:"transports"`
}

func passkeyViewOf(k store.Passkey) passkeyView {
	v := passkeyView{Passkey: k, Transports: []string{}}
	var c webauthn.Credential
	if json.Unmarshal(k.Credential, &c) == nil {
		for _, t := range c.Transport {
			v.Transports = append(v.Transports, string(t))
		}
	}
	return v
}

func (s *Server) handleGetMyMFA(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok {
		return
	}
	totpOut := map[string]any{"enrolled": false}
	if e, err := s.db.TOTPFor(r.Context(), p.TenantID, p.UserID); err == nil && e.ConfirmedAt != nil {
		totpOut = map[string]any{"enrolled": true, "confirmed_at": e.ConfirmedAt}
	} else if err != nil && !errors.Is(err, store.ErrNoTOTP) {
		s.fail(w, r, err)
		return
	}
	keys, err := s.db.PasskeysFor(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	views := make([]passkeyView, len(keys))
	for i, k := range keys {
		views[i] = passkeyViewOf(k)
	}
	st, err := s.mfaStateFor(r.Context(), p.TenantID, p.UserID, p.Role, p.MFAAt, p.MFAMethod)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	codes, err := s.db.RecoveryCodeStateFor(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"totp": totpOut, "passkeys": views, "policy": st.Policy, "recovery_codes": codes,
		"required": st.Required, "satisfied": st.Satisfied,
		"step_up_until": stepUpUntil(p, time.Now()), "webauthn": s.webauthn != nil,
	})
}

// --- TOTP ------------------------------------------------------------------------

func (s *Server) handleEnrollTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok || !s.mayEnrol(w, r, p) {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "no key encryption key is configured")
		return
	}
	secret, err := totp.NewSecret()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), secret)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.PutPendingTOTP(r.Context(), p.TenantID, p.UserID, sealed); err != nil {
		if errors.Is(err, store.ErrTOTPConfirmed) {
			writeError(w, r, http.StatusConflict, "an authenticator app is already set up; remove it first to replace it")
			return
		}
		s.fail(w, r, err)
		return
	}
	encoded := totp.EncodeSecret(secret)
	uri := totp.URI(totpIssuer, p.Email, encoded)
	out := map[string]any{"secret": encoded, "otpauth_url": uri}
	if code, err := qr.Encode(uri, qr.M); err == nil {
		out["qr_data_url"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
	}
	writeJSON(w, r, http.StatusOK, out)
}

type codeRequest struct {
	Code string `json:"code"`
}

// checkTOTP verifies a code against the user's enrolment, confirmed or
// (when pending is true) not yet, and spends its time step. The answer is
// the HTTP status to refuse with, or 0.
func (s *Server) checkTOTP(r *http.Request, p tenancy.Principal, code string, pending bool) (int, string, error) {
	e, err := s.db.TOTPFor(r.Context(), p.TenantID, p.UserID)
	if errors.Is(err, store.ErrNoTOTP) || (err == nil && (e.ConfirmedAt == nil) != pending) {
		if pending {
			return http.StatusConflict, "start setting up an authenticator app first", nil
		}
		return http.StatusBadRequest, "no authenticator app is set up", nil
	}
	if err != nil {
		return 0, "", err
	}
	if s.sealer == nil {
		return http.StatusServiceUnavailable, "no key encryption key is configured", nil
	}
	secret, err := s.sealer.Open(r.Context(), e.Secret)
	if err != nil {
		return 0, "", err
	}
	now := time.Now()
	step, ok := totp.Verify(secret, code, now, e.LastStep)
	if !ok {
		if off, skewed := totp.ClockOffset(secret, code, now, e.LastStep); skewed {
			return http.StatusUnauthorized, clockCodeMessage(off), nil
		}
		return http.StatusUnauthorized, "invalid code", nil
	}
	if err := s.db.UseTOTPStep(r.Context(), p.TenantID, p.UserID, step, now); err != nil {
		if errors.Is(err, store.ErrTOTPStepUsed) {
			return http.StatusUnauthorized, "invalid code", nil
		}
		return 0, "", err
	}
	return 0, "", nil
}

func clockCodeMessage(off time.Duration) string {
	dir := "ahead of"
	if off < 0 {
		dir = "behind"
		off = -off
	}
	off = off.Round(time.Minute)
	if off < time.Minute {
		off = time.Minute
	}
	h := int(off / time.Hour)
	m := int((off % time.Hour) / time.Minute)
	how := fmt.Sprintf("%d min", m)
	if h > 0 && m > 0 {
		how = fmt.Sprintf("%d h %d min", h, m)
	} else if h > 0 {
		how = fmt.Sprintf("%d h", h)
	}
	return "that code is for a different time. The authenticator's clock is about " + how + " " + dir +
		" this server. Set the phone's time to automatic and enter the new code."
}

func (s *Server) handleConfirmTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok || !s.mayEnrol(w, r, p) {
		return
	}
	if !s.checkAttemptBudget(w, r, "mfa-verify:"+p.UserID.String(), mfaVerifyWindow, mfaVerifyMax) {
		return
	}
	var req codeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	status, msg, err := s.checkTOTP(r, p, req.Code, true)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if status != 0 {
		writeError(w, r, status, msg)
		return
	}
	until, err := s.markMFA(r, p, store.MFAMethodTOTP)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mfa.totp_enrol", "user", p.UserID.String(), nil)
	body := map[string]any{"enrolled": true, "step_up_until": until}
	if codes, err := s.db.CreateRecoveryCodes(r.Context(), p.TenantID, p.UserID, userRecoveryBatch); err != nil {
		s.log.Warn("could not mint recovery codes after authenticator enrolment", "err", err)
	} else {
		body["recovery_codes"] = codes
	}
	writeJSON(w, r, http.StatusOK, body)
}

// userRecoveryBatch is the set shown once when an authenticator is confirmed
// and again when the person asks for a new set. One code signs in when the
// authenticator is unavailable; the rest stay until they are used or replaced.
const userRecoveryBatch = 10

// handleMintUserRecoveryCodes replaces the unused per-user codes and returns
// the new set this once. Step-up, because the codes are a way past the
// authenticator.
func (s *Server) handleMintUserRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok || !s.requireStepUp(w, r, p, "mfa.recovery_codes") {
		return
	}
	codes, err := s.db.CreateRecoveryCodes(r.Context(), p.TenantID, p.UserID, userRecoveryBatch)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mfa.recovery_codes_minted", "user", p.UserID.String(), map[string]any{"count": len(codes)})
	writeJSON(w, r, http.StatusOK, map[string]any{"recovery_codes": codes})
}

// noteMFALock records a bad authenticator code and, once the growing lock
// starts, tells the tenant. Further guesses while the lock holds are refused
// before this runs, so the alert is one per new lock window.
func (s *Server) noteMFALock(r *http.Request, p tenancy.Principal) {
	lock, err := s.db.RecordFailedMFA(r.Context(), p.TenantID, p.UserID)
	if err != nil || lock == nil || lock.FailedCount < 5 || s.notify == nil {
		return
	}
	s.notify.Emit(r.Context(), p.TenantID, notify.PatchSignInFlood, notify.Payload{
		Title: "Repeated authenticator failures locked an account",
		Body:  "Account " + p.Email + " is locked after failed authenticator codes.",
		Link:  "/members",
	})
}

// handleVerifyMFA proves the authenticator app on this session: the second
// step of a sign-in that owes one, or a step-up. Failures are audited -- a
// run of wrong codes against someone's account is worth seeing.
func (s *Server) handleVerifyMFA(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok {
		return
	}
	if locked, _, err := s.db.IsMFALocked(r.Context(), p.TenantID, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	} else if locked {
		writeError(w, r, http.StatusTooManyRequests, "authenticator attempts are locked; try again later or use a recovery code")
		return
	}
	if !s.checkAttemptBudget(w, r, "mfa-verify:"+p.UserID.String(), mfaVerifyWindow, mfaVerifyMax) {
		return
	}
	var req codeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	status, msg, err := s.checkTOTP(r, p, req.Code, false)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if status != 0 {
		if status == http.StatusUnauthorized {
			s.auditOn(r, p, "mfa.verify_failed", "user", p.UserID.String(), map[string]any{
				"method": store.MFAMethodTOTP, "ip": clientIP(r),
			})
			s.noteMFALock(r, p)
		}
		writeError(w, r, status, msg)
		return
	}
	_ = s.db.ClearMFALockout(r.Context(), p.TenantID, p.UserID)
	until, err := s.markMFA(r, p, store.MFAMethodTOTP)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mfa.verify", "user", p.UserID.String(), map[string]any{"method": store.MFAMethodTOTP})
	writeJSON(w, r, http.StatusOK, map[string]any{"verified": true, "step_up_until": until})
}

// refuseLastFactor answers 409 when removing a factor would leave a person
// the workspace requires one of with none.
func (s *Server) refuseLastFactor(w http.ResponseWriter, r *http.Request, p tenancy.Principal, after store.Factors) bool {
	if after.Any() {
		return false
	}
	settings, err := s.db.IdentitySettingsFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if !store.MFARequiredFor(settings.MFARequired, p.Role) {
		return false
	}
	writeErrorCode(w, r, http.StatusConflict, "mfa_last_factor",
		"This workspace requires a second factor for your role. Add another before removing this one.", nil)
	return true
}

func (s *Server) handleDeleteTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok || !s.requireStepUp(w, r, p, "mfa.remove") {
		return
	}
	factors, err := s.db.FactorsFor(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !factors.TOTP {
		writeError(w, r, http.StatusNotFound, "no authenticator app is set up")
		return
	}
	factors.TOTP = false
	if s.refuseLastFactor(w, r, p, factors) {
		return
	}
	if _, err := s.db.DeleteTOTP(r.Context(), p.TenantID, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mfa.totp_remove", "user", p.UserID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"removed": true})
}

// --- Passkeys ---------------------------------------------------------------------

func newCeremonyID() string {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (s *Server) requireWebAuthn(w http.ResponseWriter, r *http.Request) bool {
	if s.webauthn == nil {
		writeError(w, r, http.StatusServiceUnavailable,
			"passkeys need the console's public address (-base-url) to be configured")
		return false
	}
	return true
}

type ceremonyStart struct {
	Ceremony string `json:"ceremony"`
	Options  any    `json:"options"`
}

// putWebAuthnCeremony stores the library's session data for the second leg.
func (s *Server) putWebAuthnCeremony(r *http.Request, tenantID uuid.UUID, kind string, userID, sessionID uuid.UUID, sd *webauthn.SessionData) (string, error) {
	data, err := json.Marshal(sd)
	if err != nil {
		return "", err
	}
	id := newCeremonyID()
	return id, s.db.PutCeremony(r.Context(), tenantID, store.Ceremony{
		ID: id, Kind: kind, UserID: userID, SessionID: sessionID, Data: data,
		ExpiresAt: time.Now().Add(ceremonyLifetime),
	})
}

func (s *Server) takeWebAuthnCeremony(r *http.Request, tenantID uuid.UUID, id, kind string, sessionID uuid.UUID) (store.Ceremony, webauthn.SessionData, error) {
	c, err := s.db.TakeCeremony(r.Context(), tenantID, id, kind, sessionID, time.Now())
	if err != nil {
		return store.Ceremony{}, webauthn.SessionData{}, err
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal(c.Data, &sd); err != nil {
		return store.Ceremony{}, webauthn.SessionData{}, err
	}
	return c, sd, nil
}

func (s *Server) handleBeginPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok || !s.mayEnrol(w, r, p) || !s.requireWebAuthn(w, r) {
		return
	}
	u, err := s.loadWebAuthnUser(r, p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	creation, sd, err := s.webauthn.BeginRegistration(u,
		webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		}),
	)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := s.putWebAuthnCeremony(r, p.TenantID, store.CeremonyPasskeyRegister, p.UserID, p.SessionID, sd)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, ceremonyStart{Ceremony: id, Options: creation})
}

type ceremonyFinish struct {
	Tenant     string          `json:"tenant,omitempty"`
	Ceremony   string          `json:"ceremony"`
	Name       string          `json:"name,omitempty"`
	Credential json.RawMessage `json:"credential"`
}

func (s *Server) handleFinishPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok || !s.mayEnrol(w, r, p) || !s.requireWebAuthn(w, r) {
		return
	}
	var req ceremonyFinish
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	_, sd, err := s.takeWebAuthnCeremony(r, p.TenantID, req.Ceremony, store.CeremonyPasskeyRegister, p.SessionID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "that passkey request has expired; start again")
		return
	}
	u, err := s.loadWebAuthnUser(r, p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "the passkey response could not be read")
		return
	}
	cred, err := s.webauthn.CreateCredential(u, sd, parsed)
	if err != nil {
		s.log.Info("passkey registration refused", "err", err, "user", p.UserID)
		writeError(w, r, http.StatusBadRequest, "the passkey could not be verified")
		return
	}
	body, err := json.Marshal(cred)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Passkey"
	}
	if len([]rune(name)) > 80 {
		name = string([]rune(name)[:80])
	}
	k, err := s.db.AddPasskey(r.Context(), p.TenantID, store.Passkey{
		UserID: p.UserID, CredentialID: cred.ID, Credential: body, Name: name,
		BackedUp: cred.Flags.BackupState,
	})
	if err != nil {
		if errors.Is(err, store.ErrPasskeyRegistered) {
			writeError(w, r, http.StatusConflict, "that passkey is already registered")
			return
		}
		s.fail(w, r, err)
		return
	}
	// The person just proved the authenticator with user verification, so
	// the session has proven a factor: that is what satisfies a session
	// that owed one, and what keeps this one working now that the person
	// has a factor it would otherwise be asked for.
	if _, err := s.markMFA(r, p, store.MFAMethodPasskey); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mfa.passkey_add", "passkey", k.ID.String(), map[string]any{"name": k.Name})
	writeJSON(w, r, http.StatusCreated, passkeyViewOf(k))
}

func (s *Server) handleDeletePasskey(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed passkey id")
		return
	}
	if !s.requireStepUp(w, r, p, "mfa.remove") {
		return
	}
	factors, err := s.db.FactorsFor(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	factors.Passkeys--
	if s.refuseLastFactor(w, r, p, factors) {
		return
	}
	k, err := s.db.DeletePasskey(r.Context(), p.TenantID, p.UserID, id)
	if err != nil {
		if errors.Is(err, store.ErrPasskeyNotFound) {
			writeError(w, r, http.StatusNotFound, "passkey not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mfa.passkey_remove", "passkey", k.ID.String(), map[string]any{"name": k.Name})
	writeJSON(w, r, http.StatusOK, map[string]any{"removed": true})
}

// --- Passkey as the second factor ---------------------------------------------------

func (s *Server) handleBeginPasskeyVerify(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok || !s.requireWebAuthn(w, r) {
		return
	}
	u, err := s.loadWebAuthnUser(r, p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(u.creds) == 0 {
		writeError(w, r, http.StatusBadRequest, "no passkey is registered")
		return
	}
	assertion, sd, err := s.webauthn.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := s.putWebAuthnCeremony(r, p.TenantID, store.CeremonyPasskeyVerify, p.UserID, p.SessionID, sd)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, ceremonyStart{Ceremony: id, Options: assertion})
}

func (s *Server) handleFinishPasskeyVerify(w http.ResponseWriter, r *http.Request) {
	p, ok := sessionPrincipal(w, r)
	if !ok || !s.requireWebAuthn(w, r) {
		return
	}
	if !s.checkAttemptBudget(w, r, "mfa-verify:"+p.UserID.String(), mfaVerifyWindow, mfaVerifyMax) {
		return
	}
	var req ceremonyFinish
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	_, sd, err := s.takeWebAuthnCeremony(r, p.TenantID, req.Ceremony, store.CeremonyPasskeyVerify, p.SessionID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "that passkey request has expired; start again")
		return
	}
	u, err := s.loadWebAuthnUser(r, p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "the passkey response could not be read")
		return
	}
	cred, err := s.webauthn.ValidateLogin(u, sd, parsed)
	if err != nil {
		s.auditOn(r, p, "mfa.verify_failed", "user", p.UserID.String(), map[string]any{
			"method": store.MFAMethodPasskey, "ip": clientIP(r),
		})
		writeError(w, r, http.StatusUnauthorized, "the passkey could not be verified")
		return
	}
	if s.cloneSuspected(r, p.TenantID, p.UserID, p.Email, cred) {
		writeError(w, r, http.StatusUnauthorized, "the passkey could not be verified")
		return
	}
	if err := s.touchPasskey(r, p.TenantID, u, cred); err != nil {
		s.fail(w, r, err)
		return
	}
	until, err := s.markMFA(r, p, store.MFAMethodPasskey)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mfa.verify", "user", p.UserID.String(), map[string]any{"method": store.MFAMethodPasskey})
	writeJSON(w, r, http.StatusOK, map[string]any{"verified": true, "step_up_until": until})
}

// cloneSuspected refuses an assertion whose signature counter did not go
// up: the library flags it (CloneWarning) and leaves the decision to the
// relying party. A counter that stands still or goes backwards is what a
// copied authenticator looks like, so it is refused and audited.
// Authenticators that never count (both counters zero) are not flagged.
func (s *Server) cloneSuspected(r *http.Request, tenantID, userID uuid.UUID, email string, cred *webauthn.Credential) bool {
	if !cred.Authenticator.CloneWarning {
		return false
	}
	s.auditOn(r, tenancy.Principal{UserID: userID, TenantID: tenantID, Email: email},
		"mfa.passkey_clone_suspected", "user", userID.String(), map[string]any{
			"sign_count": cred.Authenticator.SignCount, "ip": clientIP(r),
		})
	return true
}

// touchPasskey stores the credential as the assertion left it: the sign
// counter the library checked (a cloned authenticator shows up as one that
// goes backwards) and when it was used.
func (s *Server) touchPasskey(r *http.Request, tenantID uuid.UUID, u *webauthnUser, cred *webauthn.Credential) error {
	for _, k := range u.keys {
		if bytes.Equal(k.CredentialID, cred.ID) {
			body, err := json.Marshal(cred)
			if err != nil {
				return err
			}
			return s.db.TouchPasskey(r.Context(), tenantID, k.ID, body, time.Now())
		}
	}
	return errors.New("passkey vanished between lookup and use")
}

// --- Sign in with a passkey -----------------------------------------------------------

type passkeySignInStart struct {
	Tenant string `json:"tenant"`
}

func (s *Server) handleBeginPasskeySignIn(w http.ResponseWriter, r *http.Request) {
	if !s.checkOTPRateLimit(w, r, "passkey-begin:", passkeySignInWindow, passkeySignInMax) {
		return
	}
	if !s.requireWebAuthn(w, r) {
		return
	}
	var req passkeySignInStart
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	// User verification required: a passkey that signs someone in alone
	// must be possession and a PIN or biometric, or it is one factor.
	assertion, sd, err := s.webauthn.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id := newCeremonyID()
	// An organisation that does not exist gets options all the same and a
	// ceremony that is never stored, so the answer says nothing about
	// which names are real workspaces.
	slug := s.signInSlug(r.Context(), req.Tenant)
	if tenantID, _, err := s.db.IdentitySettingsBySlug(r.Context(), slug); err == nil {
		id, err = s.putWebAuthnCeremony(r, tenantID, store.CeremonyPasskeyLogin, uuid.Nil, uuid.Nil, sd)
		if err != nil {
			s.fail(w, r, err)
			return
		}
	}
	writeJSON(w, r, http.StatusOK, ceremonyStart{Ceremony: id, Options: assertion})
}

func (s *Server) handleFinishPasskeySignIn(w http.ResponseWriter, r *http.Request) {
	if !s.checkOTPRateLimit(w, r, "passkey-finish:", passkeySignInWindow, passkeySignInMax) {
		return
	}
	if !s.requireWebAuthn(w, r) {
		return
	}
	var req ceremonyFinish
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	refuse := func(why string, err error) {
		s.log.Info("passkey sign-in refused", "why", why, "err", err,
			"request_id", RequestIDFrom(r.Context()))
		writeError(w, r, http.StatusUnauthorized, "passkey sign-in failed")
	}
	tenantID, _, err := s.db.IdentitySettingsBySlug(r.Context(), s.signInSlug(r.Context(), req.Tenant))
	if err != nil {
		refuse("unknown organisation", err)
		return
	}
	_, sd, err := s.takeWebAuthnCeremony(r, tenantID, req.Ceremony, store.CeremonyPasskeyLogin, uuid.Nil)
	if err != nil {
		refuse("ceremony", err)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		refuse("unreadable response", err)
		return
	}
	var found *webauthnUser
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		k, err := s.db.PasskeyByCredentialID(r.Context(), tenantID, rawID)
		if err != nil {
			return nil, err
		}
		// The user handle the authenticator returns must be the account
		// the credential was registered to.
		if !bytes.Equal(userHandle, k.UserID[:]) {
			return nil, errors.New("user handle does not match the credential's account")
		}
		u, err := s.loadWebAuthnUser(r, tenantID, k.UserID)
		if err != nil {
			return nil, err
		}
		found = u
		return u, nil
	}
	_, cred, err := s.webauthn.ValidatePasskeyLogin(handler, sd, parsed)
	if err != nil || found == nil {
		refuse("assertion", err)
		return
	}
	if found.user.Disabled {
		refuse("disabled account", nil)
		return
	}
	if s.cloneSuspected(r, tenantID, found.user.ID, found.user.Email, cred) {
		refuse("sign counter went backwards", nil)
		return
	}
	if err := s.touchPasskey(r, tenantID, found, cred); err != nil {
		s.fail(w, r, err)
		return
	}
	session, ok := s.issueSession(w, r, found.user, store.SessionOptions{
		AuthMethod: store.AuthMethodPasskey, MFAMethod: store.MFAMethodPasskey,
	}, false)
	if !ok {
		return
	}
	s.log.Info("signed in with a passkey", "email", found.user.Email, "tenant", tenantID)
	s.writeSignedIn(w, r, found.user, session, http.StatusCreated)
}
