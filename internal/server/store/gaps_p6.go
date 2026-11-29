package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The read models behind Data types, Destinations, Device control and Data
// flow: rollups of the event table each of those pages asks a question of,
// and the tenant's list of switched-off built-in detectors (0190).

// --- Switched-off built-in detectors -----------------------------------------

// DisabledDetector is one built-in detector a tenant switched off.
type DisabledDetector struct {
	DetectorID string     `json:"detector_id"`
	DisabledBy *uuid.UUID `json:"disabled_by,omitempty"`
	DisabledAt time.Time  `json:"disabled_at"`
}

// DisabledDetectors lists a tenant's switched-off built-ins by id.
func (db *DB) DisabledDetectors(ctx context.Context, tenantID uuid.UUID) ([]DisabledDetector, error) {
	var out []DisabledDetector
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select detector_id, disabled_by, disabled_at
			from disabled_detectors order by detector_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DisabledDetector
			if err := rows.Scan(&d.DetectorID, &d.DisabledBy, &d.DisabledAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: disabled detectors: %w", err)
	}
	return out, nil
}

// DisabledDetectorIDs is DisabledDetectors' ids, sorted.
func (db *DB) DisabledDetectorIDs(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	list, err := db.DisabledDetectors(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list))
	for _, d := range list {
		ids = append(ids, d.DetectorID)
	}
	return ids, nil
}

// SetDetectorEnabled switches a built-in detector on (deleting its row) or
// off (adding one). changed is false when it was already in that state, so
// the caller audits only real changes.
func (db *DB) SetDetectorEnabled(ctx context.Context, tenantID uuid.UUID, id string, enabled bool,
	by *uuid.UUID) (changed bool, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var tag interface{ RowsAffected() int64 }
		var err error
		if enabled {
			tag, err = tx.Exec(ctx, `delete from disabled_detectors where detector_id = $1`, id)
		} else {
			tag, err = tx.Exec(ctx, `
				insert into disabled_detectors (tenant_id, detector_id, disabled_by)
				values ($1, $2, $3)
				on conflict (tenant_id, detector_id) do nothing`, tenantID, id, by)
		}
		if err != nil {
			return err
		}
		changed = tag.RowsAffected() > 0
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: set detector enabled: %w", err)
	}
	return changed, nil
}

// matchCountSQL is one detector's count on one event (m is a jsonb_each row
// of events.matches); a value that is not a number counts 0.
const matchCountSQL = `case when jsonb_typeof(m.value -> 'count') = 'number'
	then (m.value ->> 'count')::numeric else 0 end`

// ExistingDevices reports which of ids (device ids as text) are this
// tenant's devices. Anything that is not a UUID is left out of the answer.
func (db *DB) ExistingDevices(ctx context.Context, tenantID uuid.UUID, deviceIDs []string) (map[string]bool, error) {
	out := map[string]bool{}
	var ids []uuid.UUID
	for _, raw := range deviceIDs {
		if id, err := uuid.Parse(raw); err == nil {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id from devices where id = any($1)`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out[id.String()] = true
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: existing devices: %w", err)
	}
	return out, nil
}

// --- Matches per detector ------------------------------------------------------

// DetectorMatchCount is how much one detector found in a window.
type DetectorMatchCount struct {
	DetectorID string `json:"id"`
	// Matches is the sum of the per-event counts the endpoints reported: one
	// file with 412 Aadhaar numbers adds 412.
	Matches int64 `json:"matches"`
	// Events is how many events carried at least one.
	Events int64 `json:"events"`
}

// DetectorMatches sums the endpoints' per-detector counts (events.matches,
// {"aadhaar": {"count": 412, ...}}) over events at or after since.
func (db *DB) DetectorMatches(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]DetectorMatchCount, error) {
	var out []DetectorMatchCount
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select m.key,
			       coalesce(sum(`+matchCountSQL+`), 0)::bigint,
			       count(*)
			from events e, jsonb_each(e.matches) m
			where jsonb_typeof(e.matches) = 'object' and e.occurred_at >= $1
			group by m.key
			order by 2 desc, 1`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c DetectorMatchCount
			if err := rows.Scan(&c.DetectorID, &c.Matches, &c.Events); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: detector matches: %w", err)
	}
	return out, nil
}

// --- Events per destination host ---------------------------------------------

// HostEvents is how many sensitive events went to one destination host.
type HostEvents struct {
	Host   string
	Events int64
}

// maxHostRows bounds the host rollup. Each row is one distinct host a
// sensitive event went to in the window; far beyond what a tenant's
// destination groups name.
const maxHostRows = 5000

// DestinationHostEvents counts labelled events per destination host at or
// after since -- hosts only: removable media, printers and internal copies
// carry a serial, a printer or a path in the same column. The caller
// matches hosts against group patterns with the endpoint's own matcher.
func (db *DB) DestinationHostEvents(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]HostEvents, error) {
	var out []HostEvents
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select lower(destination_detail), count(*)
			from events
			where occurred_at >= $1
			  and label is not null and label <> ''
			  and coalesce(destination_detail, '') <> ''
			  and coalesce(destination_kind, '') not in ('removable', 'printer', 'internal')
			group by 1
			order by 2 desc, 1
			limit $2`, since, maxHostRows)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h HostEvents
			if err := rows.Scan(&h.Host, &h.Events); err != nil {
				return err
			}
			out = append(out, h)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: destination host events: %w", err)
	}
	return out, nil
}

// --- Removable media seen ---------------------------------------------------

// removableSerialSQL is the serial of a removable-media event. Ingest fills
// destination_detail with the first non-empty of domain, serial, path and
// volume, so for a removable destination it holds the serial when the device
// reported one and the mount point ("E:\", "/media/...") when it did not.
// A path is never a serial: anything with a slash, backslash or colon is
// taken as the mount point and reads as no serial.
const removableSerialSQL = `case when coalesce(e.destination_detail, '') <> ''
	and e.destination_detail !~ '^/' and position('\' in e.destination_detail) = 0
	and position(':' in e.destination_detail) = 0
	then e.destination_detail else '' end`

// RemovableSeen is one removable device seen on one computer.
type RemovableSeen struct {
	VID      string
	PID      string
	Serial   string
	DeviceID uuid.UUID
	Hostname string
	// DeviceGroupID is the computer's group, for matching allow rules.
	DeviceGroupID *uuid.UUID
	// UserRef is the most recent signed-in user on these events.
	UserRef  string
	LastSeen time.Time
	Events   int64
	// Events7d and the counts after it are within the recent window.
	Events7d     int64
	Blocked7d    int64
	WouldBlock7d int64
	Copies7d     int64
	TopLabel     string
}

// maxSeenRows bounds the seen list.
const maxSeenRows = 1000

// RemovableSeenSince lists every (device model, serial, computer) that
// removable-media events name at or after since, newest first, with counts
// within the recent window (at or after recent).
func (db *DB) RemovableSeenSince(ctx context.Context, tenantID uuid.UUID, since, recent time.Time) ([]RemovableSeen, error) {
	var out []RemovableSeen
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with ev as (
				select e.*, `+removableSerialSQL+` as serial
				from events e
				where e.destination_kind = 'removable' and e.occurred_at >= $1
			)
			select coalesce(ev.destination_vid, ''), coalesce(ev.destination_pid, ''), ev.serial,
			       ev.device_id, d.hostname, d.device_group_id,
			       coalesce((array_agg(ev.actor_user order by ev.occurred_at desc)
			                 filter (where coalesce(ev.actor_user, '') <> ''))[1], ''),
			       max(ev.occurred_at), count(*),
			       count(*) filter (where ev.occurred_at >= $2),
			       count(*) filter (where ev.occurred_at >= $2
			                        and ev.verdict in ('block', 'quarantine', 'encrypt') and ev.enforced),
			       count(*) filter (where ev.occurred_at >= $2
			                        and ev.verdict in ('block', 'quarantine', 'encrypt') and not ev.enforced),
			       count(*) filter (where ev.occurred_at >= $2 and ev.operation = any($3))
			from ev
			join devices d on d.id = ev.device_id
			group by 1, 2, 3, 4, 5, 6
			order by max(ev.occurred_at) desc, 5, 3
			limit $4`, since, recent, copyOperations, maxSeenRows)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s RemovableSeen
			if err := rows.Scan(&s.VID, &s.PID, &s.Serial, &s.DeviceID, &s.Hostname, &s.DeviceGroupID,
				&s.UserRef, &s.LastSeen, &s.Events, &s.Events7d, &s.Blocked7d, &s.WouldBlock7d,
				&s.Copies7d); err != nil {
				return err
			}
			out = append(out, s)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		// The data type found most on each, within the recent window.
		lrows, err := tx.Query(ctx, `
			select vid, pid, serial, device_id, key from (
				select coalesce(e.destination_vid, '') vid, coalesce(e.destination_pid, '') pid,
				       `+removableSerialSQL+` serial, e.device_id, m.key,
				       row_number() over (partition by coalesce(e.destination_vid, ''),
				           coalesce(e.destination_pid, ''), `+removableSerialSQL+`, e.device_id
				           order by sum(`+matchCountSQL+`) desc, m.key) rn
				from events e, jsonb_each(e.matches) m
				where e.destination_kind = 'removable' and e.occurred_at >= $1
				  and jsonb_typeof(e.matches) = 'object'
				group by 1, 2, 3, 4, 5
			) x where rn = 1`, recent)
		if err != nil {
			return err
		}
		defer lrows.Close()
		type key struct {
			vid, pid, serial string
			dev              uuid.UUID
		}
		top := map[key]string{}
		for lrows.Next() {
			var k key
			var label string
			if err := lrows.Scan(&k.vid, &k.pid, &k.serial, &k.dev, &label); err != nil {
				return err
			}
			top[k] = label
		}
		if err := lrows.Err(); err != nil {
			return err
		}
		for i := range out {
			out[i].TopLabel = top[key{out[i].VID, out[i].PID, out[i].Serial, out[i].DeviceID}]
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: removable seen: %w", err)
	}
	return out, nil
}

// copyOperations are the collector operations that put a file on a device
// (policy.WriteOperations' copy-like half), for "Copied ×N".
var copyOperations = []string{"create", "modify", "file_copy", "write"}

// --- Data flow by team and outcome -------------------------------------------

// GroupFlow is one device group × channel cell of the data-flow rollup.
type GroupFlow struct {
	// GroupID is nil for devices in no group ("Other").
	GroupID    *uuid.UUID
	GroupName  string
	Channel    string
	Allowed    int64
	Warned     int64
	WouldBlock int64
	Blocked    int64
	// TopDestination is the most frequent destination: a host, a USB model
	// ("USB 0781:5583"), a serial, a printer or a path.
	TopDestination string
	// TopLabel is the detector with the most matches.
	TopLabel string
}

// flowDestinationSQL is what "top destination" names for one event.
const flowDestinationSQL = `case when e.destination_kind = 'removable' then
		case when e.destination_vid is not null
		     then 'USB ' || e.destination_vid || coalesce(':' || e.destination_pid, '')
		     else nullif(` + removableSerialSQL + `, '') end
	else nullif(e.destination_detail, '') end`

// DataFlowByGroup rolls labelled events at or after since up by the
// computer's device group and channel, split by what the policy did:
//
//   - blocked: a blocking verdict (block, quarantine, encrypt) that was
//     enforced;
//   - would block: a blocking verdict on a device that did not enforce it
//     (Monitor mode), so the event was recorded, not stopped;
//   - warned: warn, justify or approve -- the person was asked;
//   - allowed: everything else (allow, log).
//
// The label filter is the one AggregateDataFlow uses, so both describe the
// same events.
func (db *DB) DataFlowByGroup(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]GroupFlow, error) {
	var out []GroupFlow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.device_group_id, coalesce(g.name, ''), e.channel,
			       count(*) filter (where e.verdict not in ('block', 'quarantine', 'encrypt', 'warn', 'justify', 'approve')),
			       count(*) filter (where e.verdict in ('warn', 'justify', 'approve')),
			       count(*) filter (where e.verdict in ('block', 'quarantine', 'encrypt') and not e.enforced),
			       count(*) filter (where e.verdict in ('block', 'quarantine', 'encrypt') and e.enforced)
			from events e
			left join devices d on d.id = e.device_id
			left join device_groups g on g.id = d.device_group_id
			where e.label is not null and e.label <> '' and e.occurred_at >= $1
			group by 1, 2, 3
			order by count(*) desc, 2, 3`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f GroupFlow
			if err := rows.Scan(&f.GroupID, &f.GroupName, &f.Channel,
				&f.Allowed, &f.Warned, &f.WouldBlock, &f.Blocked); err != nil {
				return err
			}
			out = append(out, f)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		type key struct {
			group   uuid.UUID
			channel string
		}
		keyOf := func(g *uuid.UUID, ch string) key {
			k := key{channel: ch}
			if g != nil {
				k.group = *g
			}
			return k
		}
		read := func(sql string) (map[key]string, error) {
			rows, err := tx.Query(ctx, sql, since)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			got := map[key]string{}
			for rows.Next() {
				var g *uuid.UUID
				var ch, v string
				if err := rows.Scan(&g, &ch, &v); err != nil {
					return nil, err
				}
				got[keyOf(g, ch)] = v
			}
			return got, rows.Err()
		}
		dests, err := read(`
			select gid, channel, dest from (
				select gid, channel, dest,
				       row_number() over (partition by gid, channel order by n desc, dest) rn
				from (
					select d.device_group_id gid, e.channel, ` + flowDestinationSQL + ` dest, count(*) n
					from events e left join devices d on d.id = e.device_id
					where e.label is not null and e.label <> '' and e.occurred_at >= $1
					group by 1, 2, 3
				) c where dest is not null
			) x where rn = 1`)
		if err != nil {
			return err
		}
		labels, err := read(`
			select gid, channel, key from (
				select gid, channel, key,
				       row_number() over (partition by gid, channel order by n desc, key) rn
				from (
					select d.device_group_id gid, e.channel, m.key,
					       sum(` + matchCountSQL + `) n
					from events e left join devices d on d.id = e.device_id,
					     jsonb_each(e.matches) m
					where e.label is not null and e.label <> '' and e.occurred_at >= $1
					  and jsonb_typeof(e.matches) = 'object'
					group by 1, 2, 3
				) c
			) x where rn = 1`)
		if err != nil {
			return err
		}
		for i := range out {
			k := keyOf(out[i].GroupID, out[i].Channel)
			out[i].TopDestination, out[i].TopLabel = dests[k], labels[k]
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: data flow by group: %w", err)
	}
	return out, nil
}
