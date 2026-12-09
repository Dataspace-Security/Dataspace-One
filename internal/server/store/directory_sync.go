package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Directory sync (0417): groups read from Entra ID or AD for policy scoping,
// kept as a name and member addresses -- not console accounts.

// SyncedGroup is one group a sync read.
type SyncedGroup struct {
	ExternalID string
	Name       string
	Members    []string
}

// ReplaceSyncedGroups stores a source's full group read: groups upserted by
// their external id (so a policy that names one keeps naming it across
// renames), members replaced, and groups the read no longer names removed.
// Returns how many groups and memberships are stored.
func (db *DB) ReplaceSyncedGroups(ctx context.Context, tenantID uuid.UUID, source string, groups []SyncedGroup, now time.Time) (int, int, error) {
	members := 0
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		keep := make([]string, 0, len(groups))
		for _, g := range groups {
			keep = append(keep, g.ExternalID)
			var id uuid.UUID
			if err := tx.QueryRow(ctx, `
				insert into directory_sync_groups (tenant_id, id, source, external_id, name, synced_at)
				values ($1, $2, $3, $4, $5, $6)
				on conflict (tenant_id, source, external_id) do update set name = excluded.name, synced_at = excluded.synced_at
				returning id`, tenantID, NewID(), source, g.ExternalID, g.Name, now).Scan(&id); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `delete from directory_sync_members where tenant_id = $1 and group_id = $2`, tenantID, id); err != nil {
				return err
			}
			if len(g.Members) > 0 {
				tag, err := tx.Exec(ctx, `
					insert into directory_sync_members (tenant_id, group_id, email)
					select $1, $2, m from unnest($3::text[]) m
					where char_length(m) between 3 and 320
					on conflict do nothing`, tenantID, id, g.Members)
				if err != nil {
					return err
				}
				members += int(tag.RowsAffected())
			}
		}
		_, err := tx.Exec(ctx, `
			delete from directory_sync_groups
			where tenant_id = $1 and source = $2 and not (external_id = any($3::text[]))`, tenantID, source, keep)
		return err
	})
	return len(groups), members, err
}

// DeleteSyncedGroups removes a source's groups (its connection removed).
func (db *DB) DeleteSyncedGroups(ctx context.Context, tenantID uuid.UUID, source string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `delete from directory_sync_groups where tenant_id = $1 and source = $2`, tenantID, source)
		return err
	})
}
