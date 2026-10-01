package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// InvitationLifetime bounds how long an invitation can be accepted. Seven
// days: long enough to survive a weekend and an inbox backlog, short enough
// that an invitation sent to a mistyped address is not a standing way in.
const InvitationLifetime = 7 * 24 * time.Hour

// ErrInvitationNotOpen covers every reason an invitation cannot be acted on:
// unknown id, already accepted, revoked, or expired. Not distinguished for
// the same reason ErrOTPInvalid is not.
var ErrInvitationNotOpen = errors.New("store: invitation is not open")

// Invitation is a standing offer of a console account at a given role to an
// address that does not yet have one. See 0047_invitations.sql.
type Invitation struct {
	ID        uuid.UUID
	TenantID  uuid.UUID
	Email     string
	Role      string
	InvitedBy uuid.UUID
	// InvitedByEmail is resolved from invited_by by the list query only --
	// a raw id answers nothing on its own, the same reasoning
	// Device.RetiredByEmail already gives.
	InvitedByEmail string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	AcceptedAt     *time.Time
	RevokedAt      *time.Time
}

// Open reports whether the invitation can still be accepted right now.
func (i Invitation) Open(now time.Time) bool {
	return i.AcceptedAt == nil && i.RevokedAt == nil && now.Before(i.ExpiresAt)
}

// CreateInvitation records an invitation, or refreshes the open one for the
// same address: a second invite for a person who has not yet accepted the
// first takes the new role, inviter and expiry rather than racing it as a
// second row -- see the partial unique index the insert conflicts against.
// The id is stable across that refresh, so a link or an audit row that
// named the first invitation still names this one.
func (db *DB) CreateInvitation(ctx context.Context, tenantID uuid.UUID, email, role string, invitedBy uuid.UUID, now time.Time) (Invitation, error) {
	inv := Invitation{
		ID: NewID(), TenantID: tenantID, Email: strings.ToLower(strings.TrimSpace(email)),
		Role: role, InvitedBy: invitedBy, CreatedAt: now, ExpiresAt: now.Add(InvitationLifetime),
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into invitations (id, tenant_id, email, role, invited_by, created_at, expires_at)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, lower(email)) where accepted_at is null and revoked_at is null
			do update set role = excluded.role, invited_by = excluded.invited_by,
			              created_at = excluded.created_at, expires_at = excluded.expires_at,
			              code_hash = null, code_expires_at = null,
			              code_consumed_at = null, code_attempts = 0
			returning id`,
			inv.ID, inv.TenantID, inv.Email, inv.Role, inv.InvitedBy, inv.CreatedAt, inv.ExpiresAt,
		).Scan(&inv.ID)
	})
	if err != nil {
		return Invitation{}, fmt.Errorf("store: create invitation: %w", err)
	}
	return inv, nil
}

const invitationColumns = `
	i.id, i.tenant_id, i.email, i.role, i.invited_by, coalesce(u.email, ''),
	i.created_at, i.expires_at, i.accepted_at, i.revoked_at`

func scanInvitation(row pgx.Row) (Invitation, error) {
	var inv Invitation
	err := row.Scan(&inv.ID, &inv.TenantID, &inv.Email, &inv.Role, &inv.InvitedBy,
		&inv.InvitedByEmail, &inv.CreatedAt, &inv.ExpiresAt, &inv.AcceptedAt, &inv.RevokedAt)
	return inv, err
}

// ListOpenInvitations lists the tenant's invitations that have been neither
// accepted nor revoked, newest first. Expired ones are included -- an
// administrator deciding whether to resend needs to see them -- and the
// caller tells them apart with Invitation.Open.
func (db *DB) ListOpenInvitations(ctx context.Context, tenantID uuid.UUID) ([]Invitation, error) {
	var out []Invitation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+invitationColumns+`
			from invitations i
			left join users u on u.tenant_id = i.tenant_id and u.id = i.invited_by
			where i.accepted_at is null and i.revoked_at is null
			order by i.created_at desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			inv, err := scanInvitation(rows)
			if err != nil {
				return err
			}
			out = append(out, inv)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list invitations: %w", err)
	}
	return out, nil
}

// GetInvitation reads one invitation within a tenant, open or not;
// pgx.ErrNoRows for an unknown or another tenant's id.
func (db *DB) GetInvitation(ctx context.Context, tenantID, id uuid.UUID) (Invitation, error) {
	var inv Invitation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		inv, err = scanInvitation(tx.QueryRow(ctx, `
			select `+invitationColumns+`
			from invitations i
			left join users u on u.tenant_id = i.tenant_id and u.id = i.invited_by
			where i.id = $1`, id))
		return err
	})
	return inv, err
}

// ResendInvitation extends an open invitation's expiry by a fresh
// InvitationLifetime from now. The caller emails it again. pgx.ErrNoRows
// when the invitation is not open -- accepted or revoked ones stay as they
// are, since reviving either would be a different, audited decision.
func (db *DB) ResendInvitation(ctx context.Context, tenantID, id uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update invitations set expires_at = $3
			where id = $1 and tenant_id = $2 and accepted_at is null and revoked_at is null`,
			id, tenantID, now.Add(InvitationLifetime))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RevokeInvitation withdraws an open invitation. pgx.ErrNoRows when it is
// not open.
func (db *DB) RevokeInvitation(ctx context.Context, tenantID, id uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update invitations set revoked_at = $3
			where id = $1 and tenant_id = $2 and accepted_at is null and revoked_at is null`,
			id, tenantID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// FindOpenInvitation resolves a tenant slug and address to its open,
// unexpired invitation.
//
// System-scoped for exactly the reason FindUser is: it runs on the sign-in
// path before anyone is authenticated, so there is no tenant to bind to yet.
// Like FindUser it matches an exact slug and one address and returns one
// row; every later step is bound to the tenant it returned.
func (db *DB) FindOpenInvitation(ctx context.Context, tenantSlug, email string, now time.Time) (Invitation, error) {
	var inv Invitation
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		inv, err = scanInvitation(tx.QueryRow(ctx, `
			select `+invitationColumns+`
			from invitations i
			join tenants t on t.id = i.tenant_id
			left join users u on u.tenant_id = i.tenant_id and u.id = i.invited_by
			where t.slug = $1 and lower(i.email) = lower($2) and t.deleted_at is null
			  and i.accepted_at is null and i.revoked_at is null and i.expires_at > $3`,
			tenantSlug, email, now))
		return err
	})
	if err != nil {
		return Invitation{}, err
	}
	return inv, nil
}

// CreateInvitationOTP issues a sign-in code against an open invitation,
// replacing whatever was outstanding -- CreateOTP's contract, on the
// invitation row instead of login_otps, because there is no user row for
// login_otps to key on yet. Only the hash is stored.
func (db *DB) CreateInvitationOTP(ctx context.Context, tenantID, invitationID uuid.UUID, codeHash []byte, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update invitations
			set code_hash = $3, code_expires_at = $4, code_consumed_at = null, code_attempts = 0
			where id = $1 and tenant_id = $2
			  and accepted_at is null and revoked_at is null and expires_at > $5`,
			invitationID, tenantID, codeHash, now.Add(OTPLifetime), now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrInvitationNotOpen
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrInvitationNotOpen) {
		return fmt.Errorf("store: create invitation otp: %w", err)
	}
	return err
}

// VerifyInvitationOTP is VerifyOTP against an invitation's own code columns:
// the row is locked for the check, a wrong guess is counted and survives the
// rollback-on-error shape (the verdict is carried out in a variable, see
// VerifyOTP), and a code is spent on success or on the attempt that reaches
// MaxOTPAttempts. ErrOTPInvalid for every way it can fail.
func (db *DB) VerifyInvitationOTP(ctx context.Context, tenantID, invitationID uuid.UUID, codeHash []byte, now time.Time) error {
	valid := false
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var (
			storedHash []byte
			expiresAt  *time.Time
			consumedAt *time.Time
			attempts   int
		)
		err := tx.QueryRow(ctx, `
			select code_hash, code_expires_at, code_consumed_at, code_attempts
			from invitations
			where id = $1 and tenant_id = $2
			  and accepted_at is null and revoked_at is null and expires_at > $3
			for update`, invitationID, tenantID, now,
		).Scan(&storedHash, &expiresAt, &consumedAt, &attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if storedHash == nil || expiresAt == nil || consumedAt != nil ||
			now.After(*expiresAt) || attempts >= MaxOTPAttempts {
			return nil
		}

		match := subtle.ConstantTimeCompare(storedHash, codeHash) == 1
		spend := match || attempts+1 >= MaxOTPAttempts
		var consumedArg any
		if spend {
			consumedArg = now
		}
		if _, err := tx.Exec(ctx, `
			update invitations set code_attempts = code_attempts + 1, code_consumed_at = $3
			where id = $1 and tenant_id = $2`, invitationID, tenantID, consumedArg); err != nil {
			return err
		}
		valid = match
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: verify invitation otp: %w", err)
	}
	if !valid {
		return ErrOTPInvalid
	}
	return nil
}

// AcceptInvitation turns an open invitation into an account: the users row
// is created at the invitation's role with no display name, and the
// invitation is marked accepted, in one transaction so a crash between the
// two cannot leave an account with an invitation still open to a second
// acceptance. ErrInvitationNotOpen if it was accepted, revoked or expired
// in the meantime.
//
// An address whose previous account was removed (users.removed_at set)
// gets that row back rather than a second one -- users.email is unique per
// tenant, and the audit rows that still point at the old id are the reason
// removal kept it. Reinstating it here is the same outcome a fresh row would
// have had: the invitation's role, enabled, nothing else restored.
func (db *DB) AcceptInvitation(ctx context.Context, tenantID, invitationID uuid.UUID, now time.Time) (User, error) {
	var u User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var inv Invitation
		err := tx.QueryRow(ctx, `
			select id, email, role from invitations
			where id = $1 and tenant_id = $2
			  and accepted_at is null and revoked_at is null and expires_at > $3
			for update`, invitationID, tenantID, now,
		).Scan(&inv.ID, &inv.Email, &inv.Role)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvitationNotOpen
		}
		if err != nil {
			return err
		}

		u = User{TenantID: tenantID, Email: inv.Email, Role: inv.Role}
		err = tx.QueryRow(ctx, `
			update users set disabled = false, removed_at = null, role = $2,
			                 display_name = '', may_view_evidence = false,
			                 email_verified_at = coalesce(email_verified_at, $4)
			where tenant_id = $1 and lower(email) = lower($3) and removed_at is not null
			returning id`, tenantID, inv.Role, inv.Email, now).Scan(&u.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			// Accepting means a code sent to this address was typed back,
			// so the address is verified (migration 0059).
			u.ID = NewID()
			_, err = tx.Exec(ctx, `
				insert into users (id, tenant_id, email, display_name, role, may_view_evidence, email_verified_at)
				values ($1, $2, $3, '', $4, false, $5)`, u.ID, tenantID, inv.Email, inv.Role, now)
		}
		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			update invitations set accepted_at = $3 where id = $1 and tenant_id = $2`,
			invitationID, tenantID, now)
		return err
	})
	if errors.Is(err, ErrInvitationNotOpen) {
		return User{}, err
	}
	if err != nil {
		return User{}, fmt.Errorf("store: accept invitation: %w", err)
	}
	return u, nil
}
