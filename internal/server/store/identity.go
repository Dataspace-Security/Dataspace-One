package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Identity and console security (0109): the workspace's sign-in rules, the
// second factors people enrol, and the short-lived ceremonies between the
// two legs of a WebAuthn or SAML exchange.

// DefaultIdleTimeoutMinutes is the idle timeout a workspace has before it
// chooses one: a day, so a console left open is not signed out mid-shift. A
// workspace whose questionnaire asks for less (half an hour is common at
// banks) sets it under Sign-in, down to MinIdleTimeoutMinutes.
const DefaultIdleTimeoutMinutes = 24 * 60

// MinIdleTimeoutMinutes and MaxIdleTimeoutMinutes bound the setting; the
// table's check constraint (migration 0635) holds the same range.
const (
	MinIdleTimeoutMinutes = 5
	MaxIdleTimeoutMinutes = 24 * 60
)

// The mfa_required values: nobody, owners and admins, or every role.
const (
	MFAPolicyOff    = "off"
	MFAPolicyAdmins = "admins"
	MFAPolicyAll    = "all"
)

// IdentitySettings is one workspace's sign-in rules.
type IdentitySettings struct {
	MFARequired        string   `json:"mfa_required"`
	AcceptIdPMFA       bool     `json:"accept_idp_mfa"`
	IdleTimeoutMinutes int      `json:"idle_timeout_minutes"`
	IPAllowlist        []string `json:"ip_allowlist"`
	// SSORequired, when set, refuses the emailed one-time code as a sign-in
	// for the workspace's members: the identity provider is the only regular
	// way in. The escape hatches stay open on purpose -- the owner recovery
	// code and a break-glass fallback window are exactly the ways back in
	// when SSO itself fails.
	SSORequired bool `json:"sso_required"`
	// BreakglassTwoPerson, when set by an owner, makes a break-glass
	// activation wait for a second, different, step-up-proven approver
	// before it takes effect (0131). Default: off, the behaviour existing
	// tenants have had.
	BreakglassTwoPerson bool `json:"breakglass_two_person"`
	// BreakglassMaxMinutes is the break-glass time-box: the longest a grant
	// in this workspace may last, capping both the direct and the
	// two-person path. The schema ceiling stays 0084's 120.
	BreakglassMaxMinutes int        `json:"breakglass_max_minutes"`
	UpdatedBy            *uuid.UUID `json:"updated_by,omitempty"`
	UpdatedAt            *time.Time `json:"updated_at,omitempty"`
}

// DefaultIdentitySettings is what a workspace that never saved any has.
// SSORequired defaults to false: an upgrade must not close a sign-in path a
// tenant is using, only the owner turning the setting on may.
func DefaultIdentitySettings() IdentitySettings {
	return IdentitySettings{
		MFARequired: MFAPolicyOff, AcceptIdPMFA: true,
		IdleTimeoutMinutes:   DefaultIdleTimeoutMinutes,
		IPAllowlist:          []string{},
		BreakglassMaxMinutes: 120,
	}
}

// MFARequiredFor reports whether the policy asks a role for a second factor.
func MFARequiredFor(policy, role string) bool {
	switch policy {
	case MFAPolicyAll:
		return true
	case MFAPolicyAdmins:
		return role == "owner" || role == "admin"
	}
	return false
}

// IdentitySettingsFor reads a workspace's rules, or the defaults.
func (db *DB) IdentitySettingsFor(ctx context.Context, tenantID uuid.UUID) (IdentitySettings, error) {
	out := DefaultIdentitySettings()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var by uuid.UUID
		var at time.Time
		err := tx.QueryRow(ctx, `
			select mfa_required, accept_idp_mfa, idle_timeout_minutes, ip_allowlist,
			       sso_required, breakglass_two_person, breakglass_max_minutes,
			       coalesce(updated_by, '00000000-0000-0000-0000-000000000000'::uuid), updated_at
			from tenant_identity_settings where tenant_id = $1`, tenantID,
		).Scan(&out.MFARequired, &out.AcceptIdPMFA, &out.IdleTimeoutMinutes, &out.IPAllowlist,
			&out.SSORequired, &out.BreakglassTwoPerson, &out.BreakglassMaxMinutes, &by, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if by != uuid.Nil {
			out.UpdatedBy = &by
		}
		out.UpdatedAt = &at
		return nil
	})
	if err != nil {
		return IdentitySettings{}, fmt.Errorf("store: identity settings: %w", err)
	}
	if out.IPAllowlist == nil {
		out.IPAllowlist = []string{}
	}
	// A private install that has never saved sign-in rules is MFA-mandatory.
	// A hosted tenant keeps the historical default (off) so an upgrade does
	// not start refusing sessions that were valid yesterday. A saved row,
	// including an explicit "off", is left as the owner wrote it.
	if out.UpdatedAt == nil {
		if t, err := db.GetTenant(ctx, tenantID); err == nil && t.Edition == "private" {
			out.MFARequired = MFAPolicyAll
		}
	}
	return out, nil
}

// PutIdentitySettings replaces a workspace's rules. The caller validates.
func (db *DB) PutIdentitySettings(ctx context.Context, tenantID, by uuid.UUID, s IdentitySettings) error {
	if s.IPAllowlist == nil {
		s.IPAllowlist = []string{}
	}
	// Zero means "unset" on the caller side (a partial IdentitySettings, as
	// the identity tests' literals are): the table's CHECK (0131) will not
	// hold a value outside 30..120, so an unset time-box stores its schema
	// default, 120, rather than violating it.
	if s.BreakglassMaxMinutes == 0 {
		s.BreakglassMaxMinutes = 120
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_identity_settings
			    (tenant_id, mfa_required, accept_idp_mfa, idle_timeout_minutes, ip_allowlist,
			     sso_required, breakglass_two_person, breakglass_max_minutes, updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
			on conflict (tenant_id) do update
			set mfa_required = excluded.mfa_required,
			    accept_idp_mfa = excluded.accept_idp_mfa,
			    idle_timeout_minutes = excluded.idle_timeout_minutes,
			    ip_allowlist = excluded.ip_allowlist,
			    sso_required = excluded.sso_required,
			    breakglass_two_person = excluded.breakglass_two_person,
			    breakglass_max_minutes = excluded.breakglass_max_minutes,
			    updated_by = excluded.updated_by,
			    updated_at = now()`,
			tenantID, s.MFARequired, s.AcceptIdPMFA, s.IdleTimeoutMinutes, s.IPAllowlist,
			s.SSORequired, s.BreakglassTwoPerson, s.BreakglassMaxMinutes, by)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: put identity settings: %w", err)
	}
	return nil
}

// IdentitySettingsBySlug is IdentitySettingsFor for a sign-in endpoint that
// knows only the organisation typed on the sign-in page. System-scoped for
// the reason OIDCConfigBySlug is: it runs before anyone is authenticated.
func (db *DB) IdentitySettingsBySlug(ctx context.Context, slug string) (uuid.UUID, IdentitySettings, error) {
	out := DefaultIdentitySettings()
	var tenantID uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var mfa *string
		var accept *bool
		var idle *int
		var allow []string
		var sso *bool
		var bg2p *bool
		var bgMax *int
		err := tx.QueryRow(ctx, `
			select t.id, i.mfa_required, i.accept_idp_mfa, i.idle_timeout_minutes, i.ip_allowlist,
			       i.sso_required, i.breakglass_two_person, i.breakglass_max_minutes
			from tenants t left join tenant_identity_settings i on i.tenant_id = t.id
			where t.slug = $1 and t.deleted_at is null`, slug,
		).Scan(&tenantID, &mfa, &accept, &idle, &allow, &sso, &bg2p, &bgMax)
		if err != nil {
			return err
		}
		if mfa != nil {
			out.MFARequired, out.AcceptIdPMFA, out.IdleTimeoutMinutes = *mfa, *accept, *idle
			out.IPAllowlist = allow
			// i.sso_required is null only for a tenant with no settings row
			// at all, and that reads as false -- DefaultIdentitySettings.
			if sso != nil {
				out.SSORequired = *sso
			}
		}
		if bg2p != nil {
			out.BreakglassTwoPerson = *bg2p
		}
		if bgMax != nil {
			out.BreakglassMaxMinutes = *bgMax
		}
		return nil
	})
	if err != nil {
		return uuid.Nil, IdentitySettings{}, err
	}
	return tenantID, out, nil
}

// ClearIPAllowlist empties a workspace's allow-list: the platform operator's
// break-glass for an owner locked out by their own list. System-scoped
// because the caller is the platform, not a member of the tenant.
func (db *DB) ClearIPAllowlist(ctx context.Context, slug string) (uuid.UUID, error) {
	var tenantID uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`select id from tenants where slug = $1 and deleted_at is null`, slug).Scan(&tenantID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			update tenant_identity_settings set ip_allowlist = '{}', updated_by = null, updated_at = now()
			where tenant_id = $1`, tenantID)
		return err
	})
	if err != nil {
		// pgx.ErrNoRows survives the wrap: an unknown workspace is a 404.
		return uuid.Nil, fmt.Errorf("store: clear ip allow-list: %w", err)
	}
	return tenantID, nil
}

// --- TOTP --------------------------------------------------------------------

var (
	// ErrTOTPConfirmed refuses restarting an enrolment over a working one.
	ErrTOTPConfirmed = errors.New("store: an authenticator app is already enrolled")
	// ErrPasskeyRegistered refuses a credential already registered here.
	ErrPasskeyRegistered = errors.New("store: that passkey is already registered")
	// ErrNoTOTP is "this user has no authenticator app enrolled" (or only
	// an unconfirmed one, for the reads that ask for a confirmed one).
	ErrNoTOTP = errors.New("store: no authenticator app enrolled")
	// ErrTOTPStepUsed is a code from a time step already accepted once.
	ErrTOTPStepUsed = errors.New("store: that code has already been used")
)

// TOTPEnrolment is a user's authenticator app. Secret is sealed.
type TOTPEnrolment struct {
	Secret      []byte
	ConfirmedAt *time.Time
	LastStep    int64
}

// PutPendingTOTP starts (or restarts) an enrolment. A confirmed one is
// never overwritten here: replacing a working authenticator is "remove,
// then add", and the remove is a step-up action.
func (db *DB) PutPendingTOTP(ctx context.Context, tenantID, userID uuid.UUID, sealed []byte) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into user_totp (tenant_id, user_id, secret)
			values ($1, $2, $3)
			on conflict (tenant_id, user_id) do update
			set secret = excluded.secret, last_step = 0, created_at = now()
			where user_totp.confirmed_at is null`, tenantID, userID, sealed)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrTOTPConfirmed
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrTOTPConfirmed) {
		return fmt.Errorf("store: put pending totp: %w", err)
	}
	return err
}

// TOTPFor reads a user's enrolment, confirmed or not.
func (db *DB) TOTPFor(ctx context.Context, tenantID, userID uuid.UUID) (TOTPEnrolment, error) {
	var e TOTPEnrolment
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select secret, confirmed_at, last_step from user_totp
			where tenant_id = $1 and user_id = $2`, tenantID, userID,
		).Scan(&e.Secret, &e.ConfirmedAt, &e.LastStep)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return TOTPEnrolment{}, ErrNoTOTP
	}
	if err != nil {
		return TOTPEnrolment{}, fmt.Errorf("store: read totp: %w", err)
	}
	return e, nil
}

// UseTOTPStep records that the code for step was accepted, and confirms a
// pending enrolment in the same statement. It fails with ErrTOTPStepUsed
// when that step (or a later one) was already accepted, so a code read
// over someone's shoulder cannot be replayed within its 30 seconds -- and
// two racing requests with the same code cannot both succeed.
func (db *DB) UseTOTPStep(ctx context.Context, tenantID, userID uuid.UUID, step int64, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update user_totp
			set last_step = $3, confirmed_at = coalesce(confirmed_at, $4)
			where tenant_id = $1 and user_id = $2 and last_step < $3`,
			tenantID, userID, step, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrTOTPStepUsed
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrTOTPStepUsed) {
		return fmt.Errorf("store: use totp step: %w", err)
	}
	return err
}

// DeleteTOTP removes a user's authenticator app; false when there was none.
func (db *DB) DeleteTOTP(ctx context.Context, tenantID, userID uuid.UUID) (bool, error) {
	var removed bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`delete from user_totp where tenant_id = $1 and user_id = $2`, tenantID, userID)
		removed = tag.RowsAffected() > 0
		return err
	})
	if err != nil {
		return false, fmt.Errorf("store: delete totp: %w", err)
	}
	return removed, nil
}

// --- Passkeys ------------------------------------------------------------------

// ErrPasskeyNotFound covers "no such passkey" and "somebody else's".
var ErrPasskeyNotFound = errors.New("store: passkey not found")

// Passkey is one registered WebAuthn credential. Credential is the
// library's own JSON for it (public key, flags, counter, transports).
type Passkey struct {
	ID           uuid.UUID  `json:"id"`
	UserID       uuid.UUID  `json:"-"`
	CredentialID []byte     `json:"-"`
	Credential   []byte     `json:"-"`
	Name         string     `json:"name"`
	BackedUp     bool       `json:"backed_up"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
}

// AddPasskey stores a newly registered credential. A credential id already
// registered in the workspace is refused (ErrPasskeyRegistered): one authenticator
// key is one person's.
func (db *DB) AddPasskey(ctx context.Context, tenantID uuid.UUID, p Passkey) (Passkey, error) {
	p.ID = NewID()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into user_passkeys (id, tenant_id, user_id, credential_id, credential, name, backed_up)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, credential_id) do nothing
			returning created_at`,
			p.ID, tenantID, p.UserID, p.CredentialID, p.Credential, p.Name, p.BackedUp,
		).Scan(&p.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Passkey{}, ErrPasskeyRegistered
	}
	if err != nil {
		return Passkey{}, fmt.Errorf("store: add passkey: %w", err)
	}
	return p, nil
}

// PasskeysFor lists one user's passkeys, oldest first.
func (db *DB) PasskeysFor(ctx context.Context, tenantID, userID uuid.UUID) ([]Passkey, error) {
	var out []Passkey
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, user_id, credential_id, credential, name, backed_up, created_at, last_used_at
			from user_passkeys where tenant_id = $1 and user_id = $2
			order by created_at`, tenantID, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Passkey
			if err := rows.Scan(&p.ID, &p.UserID, &p.CredentialID, &p.Credential, &p.Name,
				&p.BackedUp, &p.CreatedAt, &p.LastUsedAt); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list passkeys: %w", err)
	}
	return out, nil
}

// PasskeyByCredentialID finds the passkey a discoverable sign-in presented,
// within the workspace the sign-in was started for.
func (db *DB) PasskeyByCredentialID(ctx context.Context, tenantID uuid.UUID, credentialID []byte) (Passkey, error) {
	var p Passkey
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, user_id, credential_id, credential, name, backed_up, created_at, last_used_at
			from user_passkeys where tenant_id = $1 and credential_id = $2`, tenantID, credentialID,
		).Scan(&p.ID, &p.UserID, &p.CredentialID, &p.Credential, &p.Name, &p.BackedUp,
			&p.CreatedAt, &p.LastUsedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Passkey{}, ErrPasskeyNotFound
	}
	if err != nil {
		return Passkey{}, fmt.Errorf("store: read passkey: %w", err)
	}
	return p, nil
}

// TouchPasskey stores the credential as updated by a successful assertion
// (its sign counter and flags) and when it was used.
func (db *DB) TouchPasskey(ctx context.Context, tenantID, id uuid.UUID, credential []byte, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update user_passkeys set credential = $3, last_used_at = $4
			where tenant_id = $1 and id = $2`, tenantID, id, credential, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: touch passkey: %w", err)
	}
	return nil
}

// DeletePasskey removes one of a user's own passkeys.
func (db *DB) DeletePasskey(ctx context.Context, tenantID, userID, id uuid.UUID) (Passkey, error) {
	var p Passkey
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			delete from user_passkeys where tenant_id = $1 and user_id = $2 and id = $3
			returning id, name, created_at`, tenantID, userID, id,
		).Scan(&p.ID, &p.Name, &p.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Passkey{}, ErrPasskeyNotFound
	}
	if err != nil {
		return Passkey{}, fmt.Errorf("store: delete passkey: %w", err)
	}
	return p, nil
}

// --- Factors, coverage and reset --------------------------------------------

// Factors is what second factors one user holds.
type Factors struct {
	TOTP     bool
	Passkeys int
}

// Any reports whether the user has at least one usable factor.
func (f Factors) Any() bool { return f.TOTP || f.Passkeys > 0 }

// FactorsFor counts a user's confirmed factors.
func (db *DB) FactorsFor(ctx context.Context, tenantID, userID uuid.UUID) (Factors, error) {
	var f Factors
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select exists (select 1 from user_totp where tenant_id = $1 and user_id = $2
			               and confirmed_at is not null),
			       (select count(*) from user_passkeys where tenant_id = $1 and user_id = $2)`,
			tenantID, userID).Scan(&f.TOTP, &f.Passkeys)
	})
	if err != nil {
		return Factors{}, fmt.Errorf("store: factors: %w", err)
	}
	return f, nil
}

// MFACoverageRow is one member and the factors they hold.
type MFACoverageRow struct {
	UserID   uuid.UUID `json:"user_id"`
	Email    string    `json:"email"`
	Role     string    `json:"role"`
	TOTP     bool      `json:"totp"`
	Passkeys int       `json:"passkeys"`
}

// MFACoverage lists every enabled member and their factors: "which of your
// administrators have MFA" answered from the data, not from memory. API-key
// service accounts are not people and cannot enrol a factor, so they are left
// out (they made "0 of 5 members" read for a workspace of 4 people).
func (db *DB) MFACoverage(ctx context.Context, tenantID uuid.UUID) ([]MFACoverageRow, error) {
	out := []MFACoverageRow{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select u.id, u.email, u.role,
			       exists (select 1 from user_totp t where t.tenant_id = u.tenant_id
			               and t.user_id = u.id and t.confirmed_at is not null),
			       (select count(*) from user_passkeys k where k.tenant_id = u.tenant_id and k.user_id = u.id)
			from users u
			where u.tenant_id = $1 and not u.disabled and not u.is_service_account
			order by case u.role when 'owner' then 0 when 'admin' then 1 else 2 end, lower(u.email)
			limit 5000`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r MFACoverageRow
			if err := rows.Scan(&r.UserID, &r.Email, &r.Role, &r.TOTP, &r.Passkeys); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: mfa coverage: %w", err)
	}
	return out, nil
}

// ResetUserMFA removes every factor a user holds and ends their sessions, in
// one transaction: the next sign-in walks them through enrolling again. It
// returns how many sessions were ended.
func (db *DB) ResetUserMFA(ctx context.Context, tenantID, userID uuid.UUID, now time.Time) (int64, error) {
	var ended int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from user_totp where tenant_id = $1 and user_id = $2`, tenantID, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from user_passkeys where tenant_id = $1 and user_id = $2`, tenantID, userID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			update sessions set revoked_at = $3
			where tenant_id = $1 and user_id = $2 and revoked_at is null and expires_at > $3`,
			tenantID, userID, now)
		ended = tag.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: reset mfa: %w", err)
	}
	return ended, nil
}

// --- Ceremonies ----------------------------------------------------------------

// ErrCeremonyInvalid is a ceremony that is unknown, expired, already used,
// of another kind, or started by someone else -- one answer for all.
var ErrCeremonyInvalid = errors.New("store: sign-in ceremony is not valid")

// Ceremony is a WebAuthn challenge or a SAML request between its two legs.
type Ceremony struct {
	ID        string
	Kind      string
	UserID    uuid.UUID
	SessionID uuid.UUID
	Data      []byte
	ExpiresAt time.Time
}

// The ceremony kinds.
const (
	CeremonyPasskeyRegister = "passkey_register"
	CeremonyPasskeyLogin    = "passkey_login"
	CeremonyPasskeyVerify   = "passkey_verify"
	CeremonySAMLRequest     = "saml_request"
)

// PutCeremony records the first leg.
func (db *DB) PutCeremony(ctx context.Context, tenantID uuid.UUID, c Ceremony) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into auth_ceremonies (tenant_id, id, kind, user_id, session_id, data, expires_at)
			values ($1, $2, $3, $4, $5, $6, $7)`,
			tenantID, c.ID, c.Kind, nullUUID(c.UserID), nullUUID(c.SessionID), c.Data, c.ExpiresAt)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: put ceremony: %w", err)
	}
	return nil
}

// TakeCeremony consumes the first leg: deleted as it is read, so a second
// attempt with the same challenge or request id finds nothing. A ceremony
// bound to a session (sessionID non-nil) is only found by that session.
func (db *DB) TakeCeremony(ctx context.Context, tenantID uuid.UUID, id, kind string, sessionID uuid.UUID, now time.Time) (Ceremony, error) {
	c := Ceremony{ID: id, Kind: kind}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var user, sess *uuid.UUID
		err := tx.QueryRow(ctx, `
			delete from auth_ceremonies
			where tenant_id = $1 and id = $2 and kind = $3
			  and session_id is not distinct from $4
			returning user_id, session_id, data, expires_at`,
			tenantID, id, kind, nullUUID(sessionID),
		).Scan(&user, &sess, &c.Data, &c.ExpiresAt)
		if err != nil {
			return err
		}
		if user != nil {
			c.UserID = *user
		}
		if sess != nil {
			c.SessionID = *sess
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Ceremony{}, ErrCeremonyInvalid
	}
	if err != nil {
		return Ceremony{}, fmt.Errorf("store: take ceremony: %w", err)
	}
	if !now.Before(c.ExpiresAt) {
		return Ceremony{}, ErrCeremonyInvalid
	}
	return c, nil
}

func nullUUID(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}
