package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrUserExists is a provisioning request for an address that already has a
// current (not removed) account: SCIM's uniqueness conflict.
var ErrUserExists = errors.New("store: a current account already has this address")

// ProvisionUser creates an account for an identity provider's new user, or
// brings back a removed one -- users.email is unique per tenant, and the
// audit rows that still point at the old id are why removal kept the row
// (the same reasoning AcceptInvitation follows). The address is taken as
// verified: the identity provider vouches for it. ErrUserExists when a
// current account already holds the address.
func (db *DB) ProvisionUser(ctx context.Context, tenantID uuid.UUID, email, displayName, role string, now time.Time) (User, error) {
	u := User{TenantID: tenantID, Email: email, DisplayName: displayName, Role: role}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var current bool
		err := tx.QueryRow(ctx, `
			select removed_at is null from users where lower(email) = lower($1)`, email).Scan(&current)
		switch {
		case err == nil && current:
			return ErrUserExists
		case err == nil:
			return tx.QueryRow(ctx, `
				update users set disabled = false, removed_at = null, role = $2,
				                 display_name = $3, may_view_evidence = false,
				                 email_verified_at = coalesce(email_verified_at, $4)
				where lower(email) = lower($1)
				returning id`, email, role, displayName, now).Scan(&u.ID)
		case errors.Is(err, pgx.ErrNoRows):
			u.ID = NewID()
			_, err = tx.Exec(ctx, `
				insert into users (id, tenant_id, email, display_name, role, may_view_evidence, email_verified_at)
				values ($1, $2, $3, $4, $5, false, $6)`, u.ID, tenantID, email, displayName, role, now)
			return err
		default:
			return err
		}
	})
	if errors.Is(err, ErrUserExists) {
		return User{}, err
	}
	if err != nil {
		return User{}, fmt.Errorf("store: provision user: %w", err)
	}
	return u, nil
}

// SetUserDisplayName changes a human account's display name; pgx.ErrNoRows
// when the id is not a current member.
func (db *DB) SetUserDisplayName(ctx context.Context, tenantID, userID uuid.UUID, name string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update users set display_name = $2
			where id = $1 and not is_service_account and removed_at is null`, userID, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}
