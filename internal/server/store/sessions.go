package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SessionLifetime is how long a console session lasts before re-authentication.
//
// A day: a console session lasts at most this long whatever the idle
// timeout, so a sign-in never outlives the day it was made. The workspace's
// idle timeout (Sign-in settings) ends it earlier when nobody uses it.
const SessionLifetime = 24 * time.Hour

var ErrSessionInvalid = errors.New("store: session is not valid")

// Session is an authenticated console session.
type Session struct {
	ID         uuid.UUID
	TenantID   uuid.UUID
	UserID     uuid.UUID
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastSeenAt time.Time
	// UserAgent and IP are recorded at login for the session list, never for
	// authorisation -- the same reasoning clientIP's own doc comment gives.
	// Only ListSessions populates them; CreateSession's own return value
	// leaves them zero, since the caller already has what it just sent.
	UserAgent string
	IP        string
	// AuthMethod is how the session was signed in; empty for one issued
	// before 0109 recorded it. Email is filled by ListTenantSessions, the
	// owner's view of every session in a workspace.
	AuthMethod string
	Email      string
	// MFAAt and MFAMethod are set on CreateSession's own return when the
	// sign-in itself carried a second factor.
	MFAAt     *time.Time
	MFAMethod string
}

// SessionOptions is what a sign-in path knows about how the person proved
// who they are: the method, and whether a second factor was part of it (a
// passkey sign-in with user verification, or an identity provider that
// asserted MFA). A session with an MFAMethod is born having satisfied it.
type SessionOptions struct {
	AuthMethod string
	MFAMethod  string
}

// The auth_method values. "token" is the development verifier and any
// other bearer exchanged at POST /api/v1/session.
const (
	AuthMethodOIDC     = "oidc"
	AuthMethodSAML     = "saml"
	AuthMethodOTP      = "otp"
	AuthMethodPasskey  = "passkey"
	AuthMethodToken    = "token"
	AuthMethodRecovery = "recovery"
	AuthMethodLocal    = "local"
)

// The mfa_method values.
const (
	MFAMethodTOTP    = "totp"
	MFAMethodPasskey = "passkey"
	MFAMethodIdP     = "idp"
)

// NewSessionToken returns a cookie value and the hash to store.
func NewSessionToken() (token string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("store: generate session token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, HashSessionToken(token), nil
}

func HashSessionToken(token string) []byte {
	sum := sha256.Sum256([]byte("dlp-session:" + token))
	return sum[:]
}

// CreateSession issues a session for an authenticated user.
func (db *DB) CreateSession(ctx context.Context, tenantID, userID uuid.UUID, userAgent, ip string, now time.Time) (Session, string, error) {
	return db.createSession(ctx, tenantID, userID, userAgent, ip, now, SessionLifetime, SessionOptions{})
}

// CreateSessionWith is CreateSession recording how the person signed in,
// and -- when the sign-in itself carried a second factor -- that it did.
func (db *DB) CreateSessionWith(ctx context.Context, tenantID, userID uuid.UUID, userAgent, ip string, now time.Time, opt SessionOptions) (Session, string, error) {
	return db.createSession(ctx, tenantID, userID, userAgent, ip, now, SessionLifetime, opt)
}

// createSession is CreateSession with the lifetime chosen by the caller.
func (db *DB) createSession(ctx context.Context, tenantID, userID uuid.UUID, userAgent, ip string, now time.Time, lifetime time.Duration, opt SessionOptions) (Session, string, error) {
	token, hash, err := NewSessionToken()
	if err != nil {
		return Session{}, "", err
	}

	s := Session{
		ID: NewID(), TenantID: tenantID, UserID: userID,
		ExpiresAt: now.Add(lifetime), AuthMethod: opt.AuthMethod,
	}
	var mfaAt *time.Time
	if opt.MFAMethod != "" {
		mfaAt = &now
		s.MFAAt, s.MFAMethod = mfaAt, opt.MFAMethod
	}

	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into sessions (id, tenant_id, user_id, token_hash, expires_at, user_agent, ip,
			                      auth_method, mfa_method, mfa_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			returning created_at, last_seen_at`,
			s.ID, s.TenantID, s.UserID, hash, s.ExpiresAt,
			nullableTruncated(userAgent, 512), nullableTruncated(ip, 64),
			nullableTruncated(opt.AuthMethod, 32), nullableTruncated(opt.MFAMethod, 16), mfaAt,
		).Scan(&s.CreatedAt, &s.LastSeenAt)
	})
	if err != nil {
		return Session{}, "", fmt.Errorf("store: create session: %w", err)
	}
	return s, token, nil
}

// SessionPrincipal is what a valid session resolves to.
type SessionPrincipal struct {
	SessionID       uuid.UUID
	TenantID        uuid.UUID
	UserID          uuid.UUID
	Email           string
	Role            string
	MayViewEvidence bool
	ExpiresAt       time.Time
	// BreakGlass marks a session issued through the SSO recovery code --
	// see CreateBreakGlassSession.
	BreakGlass bool
	// Partner marks a partner user's session (0411): a partner's staff
	// member acting inside this customer.
	Partner bool

	// AuthMethod is how the session was signed in ("" before 0109).
	AuthMethod string
	// MFAMethod and MFAAt are the last second factor proven on this
	// session; MFAAt nil means none has been. Step-up measures freshness
	// against MFAAt.
	MFAMethod string
	MFAAt     *time.Time
	// HasFactor is whether the user has a confirmed TOTP or any passkey: a
	// person who enrolled one is asked for it at sign-in whatever the
	// workspace policy says.
	HasFactor bool
	// The workspace's identity settings, read in the same query (defaults
	// when the tenant never saved any): see IdentitySettings.
	MFAPolicy   string
	IdleTimeout time.Duration
	IPAllowlist []string
}

// LookupSession resolves a cookie value to a principal.
//
// System-scoped: a session cookie does not say which tenant it belongs to --
// that is what looking it up establishes. This is the console's equivalent of
// resolving a device certificate to a tenant, and like that path it is the only
// cross-tenant read on the way in.
//
// The user's current role is read here rather than being copied into the
// session at login, so revoking someone's admin rights takes effect on their
// next request instead of whenever their session happens to expire.
//
// The idle timeout is enforced here too, on active_at (the last request a
// person made, not a poll -- see TouchSession): a session idle for longer
// than the workspace allows is no longer valid, whatever its expires_at
// says, so an abandoned unlocked browser stops being a way in without
// anyone having to notice it.
//
// A session of the workspace's platform-support user is valid only while
// the workspace's support access grant is live (0127): it ends when the
// owner revokes the grant, when the grant expires, or at its own
// expires_at, whichever comes first.
func (db *DB) LookupSession(ctx context.Context, token string, now time.Time) (SessionPrincipal, error) {
	var p SessionPrincipal
	var authMethod, mfaMethod *string
	var idleMinutes int

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select s.id, s.tenant_id, s.user_id, u.email, u.role, u.may_view_evidence, s.expires_at,
			       s.break_glass, u.partner_tenant_id is not null, s.auth_method, s.mfa_method, s.mfa_at,
			       exists (select 1 from user_totp f
			               where f.tenant_id = s.tenant_id and f.user_id = s.user_id
			                 and f.confirmed_at is not null)
			       or exists (select 1 from user_passkeys k
			                  where k.tenant_id = s.tenant_id and k.user_id = s.user_id),
			       coalesce(i.mfa_required, case when t.edition = 'private' then 'all' else 'off' end),
			       coalesce(i.idle_timeout_minutes, $3),
			       coalesce(i.ip_allowlist, '{}')
			from sessions s
			join users u on u.tenant_id = s.tenant_id and u.id = s.user_id
			join tenants t on t.id = s.tenant_id
			left join tenant_identity_settings i on i.tenant_id = s.tenant_id
			where s.token_hash = $1
			  and s.revoked_at is null
			  and s.expires_at > $2
			  and s.active_at > $2 - make_interval(mins => coalesce(i.idle_timeout_minutes, $3))
			  and not u.disabled
			  and t.deleted_at is null
			  and (u.email <> $4 or exists (
			       select 1 from tenant_support_access g
			       where g.tenant_id = s.tenant_id and g.granted_at is not null
			         and g.revoked_at is null and g.expires_at > $2))
			  -- A partner user (0411) is valid only while the customer's link
			  -- to the partner is live and the staff member still reaches this
			  -- customer: either side's revocation ends the session here.
			  and (u.partner_tenant_id is null or exists (
			       select 1 from partner_customers l
			       join tenants pt on pt.id = l.partner_tenant_id and pt.partner and pt.deleted_at is null
			       join partner_staff ps on ps.partner_tenant_id = l.partner_tenant_id and ps.user_id = u.partner_staff_id
			       join users su on su.tenant_id = ps.partner_tenant_id and su.id = ps.user_id
			            and not su.disabled and su.removed_at is null
			       where l.partner_tenant_id = u.partner_tenant_id and l.customer_tenant_id = s.tenant_id
			         and l.revoked_at is null
			         and (ps.all_customers or exists (
			              select 1 from partner_staff_customers sc
			              where sc.partner_tenant_id = ps.partner_tenant_id and sc.user_id = ps.user_id
			                and sc.customer_tenant_id = s.tenant_id))))`,
			HashSessionToken(token), now, DefaultIdleTimeoutMinutes, SupportUserEmail,
		).Scan(&p.SessionID, &p.TenantID, &p.UserID, &p.Email, &p.Role,
			&p.MayViewEvidence, &p.ExpiresAt, &p.BreakGlass, &p.Partner, &authMethod, &mfaMethod, &p.MFAAt,
			&p.HasFactor, &p.MFAPolicy, &idleMinutes, &p.IPAllowlist)
	})
	if authMethod != nil {
		p.AuthMethod = *authMethod
	}
	if mfaMethod != nil {
		p.MFAMethod = *mfaMethod
	}
	p.IdleTimeout = time.Duration(idleMinutes) * time.Minute
	if errors.Is(err, pgx.ErrNoRows) {
		return SessionPrincipal{}, ErrSessionInvalid
	}
	if err != nil {
		return SessionPrincipal{}, fmt.Errorf("store: lookup session: %w", err)
	}
	return p, nil
}

// TouchSession records activity by a person: last_seen_at for the session
// list, and active_at, which the idle timeout slides on. Best-effort: a
// failure here must not fail the request it was attached to; the caller
// logs the error it returns.
func (db *DB) TouchSession(ctx context.Context, tenantID, sessionID uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`update sessions set last_seen_at = $2, active_at = greatest(active_at, $2) where id = $1`,
			sessionID, now)
		return err
	})
}

// TouchSessionSeen is TouchSession for a request the console marked as
// background -- a poll while nobody is at the keyboard: the session list
// still shows it was seen, and the idle clock keeps running.
func (db *DB) TouchSessionSeen(ctx context.Context, tenantID, sessionID uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`update sessions set last_seen_at = $2 where id = $1`, sessionID, now)
		return err
	})
}

// MarkSessionMFA records a second factor proven on a session just now --
// at sign-in, on enrolment, or for step-up.
func (db *DB) MarkSessionMFA(ctx context.Context, tenantID, sessionID uuid.UUID, method string, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update sessions set mfa_method = $2, mfa_at = $3
			where id = $1 and revoked_at is null`, sessionID, method, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrSessionInvalid
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrSessionInvalid) {
		return fmt.Errorf("store: mark session mfa: %w", err)
	}
	return err
}

// RevokeSession ends one session.
func (db *DB) RevokeSession(ctx context.Context, tenantID, sessionID uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`update sessions set revoked_at = $2 where id = $1 and revoked_at is null`,
			sessionID, now)
		return err
	})
}

// ListSessions returns one user's own still-valid sessions, most recently
// created first -- what sessions_user_idx (tenant_id, user_id, created_at
// desc) exists for. "You are also signed in on Chrome/Windows from
// 10.1.2.3, last active 2 hours ago" is the fact this answers, and the one
// a user notices something is wrong from.
func (db *DB) ListSessions(ctx context.Context, tenantID, userID uuid.UUID, now time.Time) ([]Session, error) {
	var out []Session
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, user_id, created_at, expires_at, last_seen_at,
			       coalesce(user_agent, ''), coalesce(ip, '')
			from sessions
			where tenant_id = $1 and user_id = $2 and revoked_at is null and expires_at > $3
			order by created_at desc`, tenantID, userID, now)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var s Session
			if err := rows.Scan(&s.ID, &s.TenantID, &s.UserID, &s.CreatedAt,
				&s.ExpiresAt, &s.LastSeenAt, &s.UserAgent, &s.IP); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list sessions: %w", err)
	}
	return out, nil
}

// RevokeUserSession ends one of a user's own sessions.
//
// Scoped by user_id as well as tenant_id, unlike RevokeSession -- that one
// is the sign-out path for a session's own owner acting on itself
// (handleDeleteSession, given p.SessionID) and never takes an id from the
// request body, so the extra scoping was never needed there. This one does
// take a session id the caller chose, from a list of sessions that could
// belong to any user in the tenant if the check were missing: without
// user_id in the WHERE, one user could end a colleague's session by id
// alone. ErrSessionInvalid covers "no such session," "already ended," and
// "somebody else's session" identically, the same account-enumeration-safe
// shape ErrApprovalNotFound already gives a forged or repeated approval id.
func (db *DB) RevokeUserSession(ctx context.Context, tenantID, userID, sessionID uuid.UUID, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`update sessions set revoked_at = $4
			 where id = $1 and tenant_id = $2 and user_id = $3 and revoked_at is null`,
			sessionID, tenantID, userID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrSessionInvalid
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrSessionInvalid) {
		return fmt.Errorf("store: revoke user session: %w", err)
	}
	return err
}

// DeleteExpiredSessions is the retention sweep. Cross-tenant, like the
// quarantine sweep, and safe to run on every replica.
//
// Expired sign-in ceremonies and SAML replay records go with it: neither
// can be used once past its expiry, which is when the record stops being
// needed.
func (db *DB) DeleteExpiredSessions(ctx context.Context, before time.Time) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from sessions where expires_at < $1`, before)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		if _, err := tx.Exec(ctx, `delete from auth_ceremonies where expires_at < $1`, before); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `delete from saml_assertions where expires_at < $1`, before)
		return err
	})
	return n, err
}

// ListTenantSessions is ListSessions for every user in the workspace -- the
// owner's and admin's view, with the person each belongs to.
func (db *DB) ListTenantSessions(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]Session, error) {
	var out []Session
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select s.id, s.tenant_id, s.user_id, s.created_at, s.expires_at, s.last_seen_at,
			       coalesce(s.user_agent, ''), coalesce(s.ip, ''), coalesce(s.auth_method, ''), u.email
			from sessions s
			join users u on u.tenant_id = s.tenant_id and u.id = s.user_id
			where s.tenant_id = $1 and s.revoked_at is null and s.expires_at > $2
			order by s.last_seen_at desc
			limit 1000`, tenantID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s Session
			if err := rows.Scan(&s.ID, &s.TenantID, &s.UserID, &s.CreatedAt, &s.ExpiresAt,
				&s.LastSeenAt, &s.UserAgent, &s.IP, &s.AuthMethod, &s.Email); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list tenant sessions: %w", err)
	}
	return out, nil
}

// ErrOwnerSession refuses an admin ending an owner's session: the same rule
// members.go applies to suspending, removing or signing out an owner.
var ErrOwnerSession = errors.New("store: only an owner can end an owner's session")

// RevokeTenantSession ends any one session in the workspace -- the owner's
// and admin's revoke -- and says whose it was, for the audit row. An
// owner's session is ended only when the actor is an owner too.
// ErrSessionInvalid covers "no such session" and "already ended" alike.
func (db *DB) RevokeTenantSession(ctx context.Context, tenantID, sessionID uuid.UUID, actorIsOwner bool, now time.Time) (uuid.UUID, string, error) {
	var userID uuid.UUID
	var email, role string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select s.user_id, u.email, u.role
			from sessions s join users u on u.tenant_id = s.tenant_id and u.id = s.user_id
			where s.id = $1 and s.tenant_id = $2 and s.revoked_at is null and s.expires_at > $3
			for update of s`, sessionID, tenantID, now).Scan(&userID, &email, &role)
		if err != nil {
			return err
		}
		if role == "owner" && !actorIsOwner {
			return ErrOwnerSession
		}
		_, err = tx.Exec(ctx, `update sessions set revoked_at = $2 where id = $1`, sessionID, now)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, "", ErrSessionInvalid
	}
	if errors.Is(err, ErrOwnerSession) {
		return uuid.Nil, "", err
	}
	if err != nil {
		return uuid.Nil, "", fmt.Errorf("store: revoke tenant session: %w", err)
	}
	return userID, email, nil
}

func nullableTruncated(s string, n int) any {
	if s == "" {
		return nil
	}
	if len(s) > n {
		s = s[:n]
	}
	return s
}
