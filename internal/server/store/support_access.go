package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Vendor support access (0127): whether a platform operator may enter this
// workspace as its "Dataspace support" user, and until when. Off unless an
// owner grants it; a grant lasts at most MaxSupportGrant and can be revoked
// at any time. The entry check (api.handlePlatformEnterTenant) refuses
// without a live grant, and LookupSession refuses a support session once
// the grant has expired or been revoked, so a session ends with its grant
// rather than at its own expiry.

// MaxSupportGrant is the longest grant an owner can give; the table's check
// constraint says the same.
const MaxSupportGrant = 72 * time.Hour

// SupportAccess is a workspace's support access grant as the console shows
// it. The zero value is "never granted".
type SupportAccess struct {
	GrantedAt      *time.Time `json:"granted_at"`
	GrantedByEmail string     `json:"granted_by_email,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at"`
	Reason         string     `json:"reason"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	RevokedByEmail string     `json:"revoked_by_email,omitempty"`
	// NoticePending: the owner has not yet granted access or dismissed "support
	// access is now off until you grant it" since the upgrade that turned it off.
	NoticePending bool `json:"notice_pending"`
}

// ActiveAt reports whether the grant lets support in at now.
func (a SupportAccess) ActiveAt(now time.Time) bool {
	return a.GrantedAt != nil && a.ExpiresAt != nil && a.RevokedAt == nil && a.ExpiresAt.After(now)
}

// GetSupportAccess reads the workspace's grant; the zero value when it has
// never had a row.
func (db *DB) GetSupportAccess(ctx context.Context, tenantID uuid.UUID) (SupportAccess, error) {
	var out SupportAccess
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return readSupportAccess(ctx, tx, tenantID, &out)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SupportAccess{}, nil
	}
	if err != nil {
		return SupportAccess{}, fmt.Errorf("store: read support access: %w", err)
	}
	return out, nil
}

func readSupportAccess(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, out *SupportAccess) error {
	return tx.QueryRow(ctx, `
		select a.granted_at, coalesce(g.email, ''), a.expires_at, a.reason,
		       a.revoked_at, coalesce(r.email, ''), a.notice_pending
		from tenant_support_access a
		left join users g on g.tenant_id = a.tenant_id and g.id = a.granted_by
		left join users r on r.tenant_id = a.tenant_id and r.id = a.revoked_by
		where a.tenant_id = $1`, tenantID,
	).Scan(&out.GrantedAt, &out.GrantedByEmail, &out.ExpiresAt, &out.Reason,
		&out.RevokedAt, &out.RevokedByEmail, &out.NoticePending)
}

// GrantSupportAccess lets support in from now for d (at most
// MaxSupportGrant), replacing any earlier grant. Replacing a live grant keeps
// its support sessions; a grant after none was live ends any left on file.
// It also clears the upgrade notice: an owner who granted access has seen
// that it needs granting.
func (db *DB) GrantSupportAccess(ctx context.Context, tenantID, by uuid.UUID, d time.Duration, reason string, now time.Time) (SupportAccess, error) {
	if d <= 0 || d > MaxSupportGrant {
		return SupportAccess{}, fmt.Errorf("store: grant support access: duration %v out of range", d)
	}
	now = now.UTC().Truncate(time.Microsecond)
	var out SupportAccess
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// A session belongs to the grant it was issued under. When no grant
		// is live, end any support session still on file, so a new grant
		// lets support in afresh rather than reviving an old session.
		var live bool
		if err := tx.QueryRow(ctx, `
			select exists (select 1 from tenant_support_access
			               where tenant_id = $1 and granted_at is not null
			                 and revoked_at is null and expires_at > $2)`,
			tenantID, now).Scan(&live); err != nil {
			return err
		}
		if !live {
			if _, err := endSupportSessions(ctx, tx, tenantID, now); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			insert into tenant_support_access (tenant_id, granted_at, granted_by, expires_at, reason)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id) do update
				set granted_at = excluded.granted_at, granted_by = excluded.granted_by,
				    expires_at = excluded.expires_at, reason = excluded.reason,
				    revoked_at = null, revoked_by = null, notice_pending = false`,
			tenantID, now, nullUUIDPtr(by), now.Add(d), reason); err != nil {
			return err
		}
		return readSupportAccess(ctx, tx, tenantID, &out)
	})
	if err != nil {
		return SupportAccess{}, fmt.Errorf("store: grant support access: %w", err)
	}
	return out, nil
}

// RevokeSupportAccess ends a live grant now and, in the same transaction,
// every live session of the workspace's support user. revoked is false when
// there was no live grant to end; the support user's sessions are ended
// either way.
func (db *DB) RevokeSupportAccess(ctx context.Context, tenantID, by uuid.UUID, now time.Time) (out SupportAccess, revoked bool, sessionsEnded int64, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update tenant_support_access set revoked_at = $2, revoked_by = $3
			where tenant_id = $1 and granted_at is not null and revoked_at is null and expires_at > $2`,
			tenantID, now, nullUUIDPtr(by))
		if err != nil {
			return err
		}
		revoked = tag.RowsAffected() > 0
		if sessionsEnded, err = endSupportSessions(ctx, tx, tenantID, now); err != nil {
			return err
		}
		err = readSupportAccess(ctx, tx, tenantID, &out)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return SupportAccess{}, false, 0, fmt.Errorf("store: revoke support access: %w", err)
	}
	return out, revoked, sessionsEnded, nil
}

func endSupportSessions(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, now time.Time) (int64, error) {
	tag, err := tx.Exec(ctx, `
		update sessions s set revoked_at = $2
		from users u
		where u.tenant_id = s.tenant_id and u.id = s.user_id and u.email = $3
		  and s.tenant_id = $1 and s.revoked_at is null and s.expires_at > $2`,
		tenantID, now, SupportUserEmail)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// DismissSupportAccessNotice clears the upgrade notice without granting.
func (db *DB) DismissSupportAccessNotice(ctx context.Context, tenantID uuid.UUID) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`update tenant_support_access set notice_pending = false where tenant_id = $1`, tenantID)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: dismiss support access notice: %w", err)
	}
	return nil
}

// SupportAccessUpgradeAction is the audit action written once per workspace
// whose support user existed when 0127 turned support access off.
const SupportAccessUpgradeAction = "support_access.requires_grant"

// AuditSupportAccessUpgrade writes, for each workspace 0127 marked, the one
// audit row that tells its owners support access now requires their grant,
// clearing the mark in the same transaction. Idempotent and safe to run on
// every replica at once: the row lock on the mark lets one writer through.
// Returns how many rows it wrote.
func (db *DB) AuditSupportAccessUpgrade(ctx context.Context, now time.Time) (int, error) {
	var pending []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`select tenant_id from tenant_support_access where upgrade_audit_pending`)
		if err != nil {
			return err
		}
		pending, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: support access upgrade audit: %w", err)
	}
	written := 0
	for _, tenantID := range pending {
		err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			var ended int
			err := tx.QueryRow(ctx, `
				update tenant_support_access set upgrade_audit_pending = false
				where tenant_id = $1 and upgrade_audit_pending
				returning upgrade_sessions_ended`, tenantID).Scan(&ended)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil // another replica wrote it
			}
			if err != nil {
				return err
			}
			detail, _ := json.Marshal(map[string]any{
				"message":        "Support access now requires your grant.",
				"sessions_ended": ended,
			})
			if _, err := db.AppendAuditTx(ctx, tx, AuditEntry{
				TenantID: tenantID, ActorEmail: "system", Action: SupportAccessUpgradeAction,
				TargetType: "tenant", TargetID: tenantID.String(), Detail: detail, OccurredAt: now,
			}); err != nil {
				return err
			}
			written++
			return nil
		})
		if err != nil {
			return written, fmt.Errorf("store: support access upgrade audit: %w", err)
		}
	}
	return written, nil
}
