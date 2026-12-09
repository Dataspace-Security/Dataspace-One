package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// SignInWorkspace is a workspace an address can sign in to.
type SignInWorkspace struct {
	Slug string
	Name string
}

// SignInWorkspacesForEmail lists the workspaces an address has an enabled
// account in, or an open invitation to, for email-first sign-in where the
// domain is not verified to a workspace. Never shown to the caller: the
// sign-in endpoint emails the code or the links to the address itself, so
// it answers the same whether or not the address has an account. At most
// ten; ordered by name.
func (db *DB) SignInWorkspacesForEmail(ctx context.Context, email string, now time.Time) ([]SignInWorkspace, error) {
	var out []SignInWorkspace
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select t.slug, t.name from (
			    select u.tenant_id from users u where u.email = $1 and not u.disabled
			    union
			    select i.tenant_id from invitations i
			    where lower(i.email) = lower($1) and i.accepted_at is null and i.revoked_at is null and i.expires_at > $2
			) m
			join tenants t on t.id = m.tenant_id and t.deleted_at is null
			order by t.name
			limit 10`, email, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var w SignInWorkspace
			if err := rows.Scan(&w.Slug, &w.Name); err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}

// ErrNoPendingCode: no unexpired, unused sign-in code for the address.
var ErrNoPendingCode = errors.New("store: no pending sign-in code")

// PendingCodeWorkspace is the workspace of the newest unexpired, unused
// sign-in code issued to an address (to a user, or to an invitee), so a code
// requested without naming a workspace can be checked without naming one.
func (db *DB) PendingCodeWorkspace(ctx context.Context, email string, now time.Time) (string, error) {
	var slug string
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select slug from (
			    select t.slug, o.expires_at as at
			    from users u
			    join login_otps o on o.tenant_id = u.tenant_id and o.user_id = u.id
			    join tenants t on t.id = u.tenant_id and t.deleted_at is null
			    where u.email = $1 and o.consumed_at is null and o.expires_at > $2
			    union all
			    select t.slug, i.code_expires_at as at
			    from invitations i
			    join tenants t on t.id = i.tenant_id and t.deleted_at is null
			    where lower(i.email) = lower($1) and i.accepted_at is null and i.revoked_at is null
			      and i.code_hash is not null and i.code_consumed_at is null and i.code_expires_at > $2
			) c
			order by at desc
			limit 1`, email, now).Scan(&slug)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNoPendingCode
	}
	return slug, err
}
