package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Software is one installed application, as reported and joined with the
// device it was found on.
type Software struct {
	ID        uuid.UUID `json:"id"`
	DeviceID  uuid.UUID `json:"device_id"`
	Hostname  string    `json:"hostname,omitempty"`
	Name      string    `json:"name"`
	Version   string    `json:"version,omitempty"`
	Publisher string    `json:"publisher,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// IncomingSoftware is one entry from a device's report.
type IncomingSoftware struct {
	Name      string
	Version   string
	Publisher string
}

// ReplaceSoftware records one device's complete software inventory, replacing
// whatever it last reported.
//
// Every report is a full snapshot -- listing installed software is a single,
// fast operation, not a filesystem walk in progress -- so this both upserts
// what is present and deletes what the agent no longer sees, in one
// transaction. A device that reports zero items (uninstalled everything, or a
// lister that legitimately found nothing) retires everything it previously
// held; that is the honest reading of "here is everything," not a special
// case to guard against.
func (db *DB) ReplaceSoftware(ctx context.Context, tenantID, deviceID uuid.UUID, items []IncomingSoftware) (accepted, retired int, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		names := make([]string, len(items))
		versions := make([]string, len(items))

		if len(items) > 0 {
			batch := &pgx.Batch{}
			for i, it := range items {
				names[i], versions[i] = it.Name, it.Version
				batch.Queue(`
					insert into device_software
						(id, tenant_id, device_id, name, version, publisher)
					values ($1, $2, $3, $4, $5, $6)
					on conflict (tenant_id, device_id, name, version) do update
					set publisher = excluded.publisher,
					    last_seen = now()`,
					NewID(), tenantID, deviceID, it.Name, it.Version, it.Publisher)
			}
			results := tx.SendBatch(ctx, batch)
			for range items {
				if _, err := results.Exec(); err != nil {
					results.Close()
					return err
				}
				accepted++
			}
			if err := results.Close(); err != nil {
				return err
			}
		}

		// Anything for this device not in the set just reported is gone. The
		// unnest join handles the zero-items case correctly on its own: two
		// empty arrays produce zero rows to match against, so nothing matches
		// and every existing row for this device is retired.
		tag, err := tx.Exec(ctx, `
			delete from device_software
			where tenant_id = $1 and device_id = $2
			  and not exists (
			    select 1 from unnest($3::text[], $4::text[]) as reported(name, version)
			    where reported.name = device_software.name
			      and reported.version = device_software.version
			  )`, tenantID, deviceID, names, versions)
		if err != nil {
			return err
		}
		retired = int(tag.RowsAffected())

		_, err = tx.Exec(ctx, `
			update devices set last_software_report_at = now()
			where tenant_id = $1 and id = $2`, tenantID, deviceID)
		return err
	})
	if err != nil {
		return 0, 0, fmt.Errorf("store: replace software: %w", err)
	}
	return accepted, retired, nil
}

// SoftwareFilter narrows ListSoftware. A zero value lists everything, capped
// at the default limit.
type SoftwareFilter struct {
	DeviceID *uuid.UUID
	// Name matches a prefix, case-insensitively -- "is this on the fleet" is
	// usually asked by typing the start of a product name, not the exact
	// string a vendor put in its own uninstall registration.
	Name  string
	Limit int
}

// ListSoftware answers "what is installed" and "who has this installed",
// joined with the device's hostname the same way ListFindings joins one for
// discovery.
func (db *DB) ListSoftware(ctx context.Context, tenantID uuid.UUID, f SoftwareFilter) ([]Software, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}

	var out []Software
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select s.id, s.device_id, coalesce(d.hostname, ''), s.name, s.version,
			       s.publisher, s.first_seen, s.last_seen
			from device_software s
			left join devices d on d.id = s.device_id
			where ($1::uuid is null or s.device_id = $1::uuid)
			  and ($2 = '' or s.name ilike $2 || '%')
			order by s.name, s.device_id
			limit $3`, f.DeviceID, f.Name, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var x Software
			if err := rows.Scan(&x.ID, &x.DeviceID, &x.Hostname, &x.Name, &x.Version,
				&x.Publisher, &x.FirstSeen, &x.LastSeen); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list software: %w", err)
	}
	return out, nil
}
