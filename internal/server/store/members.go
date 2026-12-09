package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Member is a human console account as the Members page sees it: the User
// plus the two facts that page exists to show and ListUsers never carried --
// when the account was removed, and when it was last active.
type Member struct {
	User
	RemovedAt *time.Time
	// LastSeenAt is the most recent sessions.last_seen_at for this user,
	// nil for an account that has never signed in. Revoked and expired
	// sessions count: the question is when the person was last here, not
	// whether they still are.
	LastSeenAt *time.Time
	// Partner marks a partner user (0411): a partner's staff member acting
	// inside this workspace, shown with a badge on the Members page.
	Partner bool
}

const memberColumns = `
	u.id, u.tenant_id, u.email, coalesce(u.display_name, ''), u.role,
	u.may_view_evidence, u.disabled, u.is_service_account, u.removed_at,
	(select max(s.last_seen_at) from sessions s where s.tenant_id = u.tenant_id and s.user_id = u.id),
	u.partner_tenant_id is not null`

func scanMember(row pgx.Row) (Member, error) {
	var m Member
	err := row.Scan(&m.ID, &m.TenantID, &m.Email, &m.DisplayName, &m.Role,
		&m.MayViewEvidence, &m.Disabled, &m.IsServiceAccount, &m.RemovedAt, &m.LastSeenAt, &m.Partner)
	return m, err
}

// ListMembers lists a tenant's human accounts for the Members page.
//
// A separate query from ListUsers rather than more columns on it: ListUsers
// feeds the compliance probes (internal/server/compliance/probes.go), whose
// questions about the admin population it must keep answering the same way,
// and a correlated max over sessions is a cost those callers never asked to
// pay. Removed accounts are left out unless asked for -- they are kept in
// the table for the audit log's sake, not as members.
func (db *DB) ListMembers(ctx context.Context, tenantID uuid.UUID, includeRemoved bool) ([]Member, error) {
	var out []Member
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+memberColumns+`
			from users u
			where not u.is_service_account and ($1 or u.removed_at is null)
			order by u.email`, includeRemoved)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanMember(rows)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list members: %w", err)
	}
	return out, nil
}

// GetMember reads one human account that has not been removed, or
// pgx.ErrNoRows -- including when the id names a service account or a
// removed account, which must read as "no such member" rather than letting
// the member-management handlers act on either. Service accounts have their
// own page and their own disable; removed accounts are not members.
func (db *DB) GetMember(ctx context.Context, tenantID, userID uuid.UUID) (Member, error) {
	var m Member
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		m, err = scanMember(tx.QueryRow(ctx, `
			select `+memberColumns+`
			from users u
			where u.id = $1 and not u.is_service_account and u.removed_at is null`, userID))
		return err
	})
	return m, err
}

// UserAuthority is what an account may still do, for an approved change that
// applies with its requester's authority: its address, its role, and whether
// it is still active (not removed, not disabled). A service account counts:
// a request a token filed is its account's. ok is false when there is no
// such account.
func (db *DB) UserAuthority(ctx context.Context, tenantID, userID uuid.UUID) (email, role string, active, ok bool, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select email, role, removed_at is null and not disabled from users where id = $1`, userID).
			Scan(&email, &role, &active)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, false, nil
	}
	if err != nil {
		return "", "", false, false, fmt.Errorf("store: user authority: %w", err)
	}
	return email, role, active, true, nil
}

// MemberByEmail reads the account holding an address, whatever its state --
// removed, suspended or a service account included -- or pgx.ErrNoRows.
// handleCreateInvitations asks this before inviting: a current member or a
// service account is skipped, a removed one is invited back.
func (db *DB) MemberByEmail(ctx context.Context, tenantID uuid.UUID, email string) (Member, error) {
	var m Member
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		m, err = scanMember(tx.QueryRow(ctx, `
			select `+memberColumns+`
			from users u
			where lower(u.email) = lower($1)`, email))
		return err
	})
	return m, err
}

// CountOwners counts the tenant's owners who can still sign in -- the
// number that must never reach zero, which handleChangeRole, handleSuspendUser
// and handleRemoveUser all check before acting on an owner.
func (db *DB) CountOwners(ctx context.Context, tenantID uuid.UUID) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from users
			where role = 'owner' and not disabled and removed_at is null and not is_service_account`,
		).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("store: count owners: %w", err)
	}
	return n, nil
}

// SetUserRole changes a human account's role. Takes effect on the person's
// next request: LookupSession reads the role from users on every request
// rather than caching it in the session, by design. pgx.ErrNoRows when the
// id is not a current human member.
func (db *DB) SetUserRole(ctx context.Context, tenantID, userID uuid.UUID, role string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update users set role = $2
			where id = $1 and not is_service_account and removed_at is null`, userID, role)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// SetMayViewEvidence grants or withdraws a human member's right to read the
// masked evidence fragments behind an event. LookupSession reads the column on
// every request, so a withdrawal takes effect on their next one.
// pgx.ErrNoRows when the id is not a current human member.
func (db *DB) SetMayViewEvidence(ctx context.Context, tenantID, userID uuid.UUID, allowed bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update users set may_view_evidence = $2
			where id = $1 and not is_service_account and removed_at is null`, userID, allowed)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// SetUserDisabled suspends (true) or reinstates (false) a human account.
// Suspension alone does not end live sessions -- the handler revokes them
// with RevokeUserSessions, so that a suspended person is out now rather
// than at their next request. pgx.ErrNoRows when the id is not a current
// human member.
func (db *DB) SetUserDisabled(ctx context.Context, tenantID, userID uuid.UUID, disabled bool) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update users set disabled = $2
			where id = $1 and not is_service_account and removed_at is null`, userID, disabled)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RemoveUser takes a human account out of the workspace for good: disabled,
// so it can never sign in again, and removed_at set, so it leaves the member
// list. The row itself stays -- see 0047_invitations.sql for why the audit
// log needs it to. pgx.ErrNoRows when the id is not a current human member.
func (db *DB) RemoveUser(ctx context.Context, tenantID, userID uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update users set disabled = true, removed_at = $2
			where id = $1 and not is_service_account and removed_at is null`, userID, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// RevokeOtherSessions ends every live session the user holds except keep --
// "sign out everywhere else" -- and returns how many it ended. A zero keep
// (the caller is not on a session, e.g. an API token) keeps none.
func (db *DB) RevokeOtherSessions(ctx context.Context, tenantID, userID, keep uuid.UUID, now time.Time) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update sessions set revoked_at = $3
			where tenant_id = $1 and user_id = $2 and revoked_at is null and expires_at > $3
			  and id <> $4`,
			tenantID, userID, now, keep)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: revoke other sessions: %w", err)
	}
	return n, nil
}

// RevokeUserSessions ends every live session one user holds, returning how
// many it ended. Unlike RevokeUserSession this is an administrator acting on
// someone else's account, so it takes no session id: "end all of them" is
// the only question an admin suspending or removing a colleague is asking.
// Zero sessions is not an error -- a never-signed-in invitee has none.
func (db *DB) RevokeUserSessions(ctx context.Context, tenantID, userID uuid.UUID, now time.Time) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update sessions set revoked_at = $3
			where tenant_id = $1 and user_id = $2 and revoked_at is null and expires_at > $3`,
			tenantID, userID, now)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: revoke user sessions: %w", err)
	}
	return n, nil
}
