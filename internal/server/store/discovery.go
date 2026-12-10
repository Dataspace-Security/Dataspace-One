package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Finding is sensitive data at rest, as stored.
type Finding struct {
	ID         uuid.UUID  `json:"id"`
	DeviceID   uuid.UUID  `json:"device_id"`
	Hostname   string     `json:"hostname,omitempty"`
	Path       string     `json:"path"`
	SizeBytes  int64      `json:"size_bytes"`
	ModifiedAt *time.Time `json:"modified_at,omitempty"`
	Label      string     `json:"label"`
	// Matches is detector name to count. No values, ever -- the same rule as
	// events: what was found and how much, never what it was.
	Matches  json.RawMessage `json:"matches"`
	Datasets json.RawMessage `json:"datasets"`
	// Fingerprints is the at-rest counterpart of Matches/Datasets: document-
	// fingerprint hits, as [{name, matched, total, similarity}].
	Fingerprints json.RawMessage `json:"fingerprints"`
	Truncated    bool            `json:"truncated"`
	FirstSeen    time.Time       `json:"first_seen"`
	LastSeen     time.Time       `json:"last_seen"`
	// UserApplied is true when Label came from an operator's own sidecar
	// label (internal/detection.LabelFloor) rather than from Matches or
	// Datasets -- protocol.Finding's own field, carried on the wire since
	// the label-floor feature shipped but dropped here until 0040.
	UserApplied bool `json:"user_applied,omitempty"`

	// Source is "endpoint" (an agent's scan; DeviceID is set) or "connector"
	// (a cloud or database connector, 0500; DeviceID is the zero id and
	// ConnectorID is set). Exposure and Owner come from the provider's
	// sharing and ownership metadata and are empty for endpoint findings.
	Source        string     `json:"source"`
	ConnectorID   *uuid.UUID `json:"connector_id,omitempty"`
	ConnectorName string     `json:"connector_name,omitempty"`
	Exposure      string     `json:"exposure,omitempty"`
	Owner         string     `json:"owner,omitempty"`
}

// findingColumns is what ListFindings and FindingsByID read. device_id is
// null for a connector's finding; it reads as the zero id so the endpoint
// callers' types stay as they were.
const findingColumns = `f.id, coalesce(f.device_id, '00000000-0000-0000-0000-000000000000'::uuid),
	coalesce(d.hostname, cc.name, ''), f.path, f.size_bytes,
	f.modified_at, f.label, f.matches, f.datasets, f.fingerprints, f.truncated,
	f.first_seen, f.last_seen, f.user_applied, f.source, f.connector_id, coalesce(cc.name, ''),
	f.exposure, f.owner`

const findingJoins = `from discovery_findings f
	left join devices d on d.id = f.device_id
	left join cloud_connectors cc on cc.id = f.connector_id`

func scanFinding(rows pgx.Rows) (Finding, error) {
	var x Finding
	err := rows.Scan(&x.ID, &x.DeviceID, &x.Hostname, &x.Path, &x.SizeBytes,
		&x.ModifiedAt, &x.Label, &x.Matches, &x.Datasets, &x.Fingerprints, &x.Truncated,
		&x.FirstSeen, &x.LastSeen, &x.UserApplied, &x.Source, &x.ConnectorID, &x.ConnectorName,
		&x.Exposure, &x.Owner)
	return x, err
}

// IncomingFinding is one row from a scan.
type IncomingFinding struct {
	DeviceID     uuid.UUID
	Path         string
	SizeBytes    int64
	ModifiedAt   *time.Time
	Label        string
	Matches      json.RawMessage
	Datasets     json.RawMessage
	Fingerprints json.RawMessage
	Truncated    bool
	UserApplied  bool
	// Owner and ContentSHA256 feed the data-hygiene view (0620): the file's
	// owner as the device names it, and a digest of what was read.
	Owner         string
	ContentSHA256 string
}

// UpsertFindings records what a scan found.
//
// Upsert on (tenant, device, path), so a file that is rescanned updates in
// place and `first_seen` survives -- "this export has been sitting there since
// March" is the sentence an auditor cares about, and an append-only table would
// lose it on the second scan.
func (db *DB) UpsertFindings(ctx context.Context, tenantID uuid.UUID, generation string, findings []IncomingFinding) (int, error) {
	if len(findings) == 0 {
		return 0, nil
	}

	accepted := 0
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, f := range findings {
			// Fingerprints is additive: a caller built before this field
			// existed leaves it nil, and the column is `not null` the same way
			// datasets has been since 0011 -- coalesced here rather than
			// pushed onto every caller.
			if f.Fingerprints == nil {
				f.Fingerprints = json.RawMessage(`[]`)
			}
			batch.Queue(`
				insert into discovery_findings
					(id, tenant_id, device_id, path, size_bytes, modified_at,
					 label, matches, datasets, fingerprints, truncated, generation, user_applied,
					 owner, content_sha256)
				values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
				on conflict (tenant_id, device_id, path) do update
				set size_bytes   = excluded.size_bytes,
				    modified_at  = excluded.modified_at,
				    label        = excluded.label,
				    matches      = excluded.matches,
				    datasets     = excluded.datasets,
				    fingerprints = excluded.fingerprints,
				    truncated    = excluded.truncated,
				    generation   = excluded.generation,
				    user_applied = excluded.user_applied,
				    owner        = excluded.owner,
				    content_sha256 = excluded.content_sha256,
				    last_seen    = now()`,
				NewID(), tenantID, f.DeviceID, f.Path, f.SizeBytes, f.ModifiedAt,
				f.Label, f.Matches, f.Datasets, f.Fingerprints, f.Truncated, generation, f.UserApplied,
				f.Owner, f.ContentSHA256)
		}

		results := tx.SendBatch(ctx, batch)
		defer results.Close()
		for range findings {
			if _, err := results.Exec(); err != nil {
				return err
			}
			accepted++
		}
		return results.Close()
	})
	if err != nil {
		return 0, fmt.Errorf("store: upsert findings: %w", err)
	}
	return accepted, nil
}

// RetireStaleFindings removes everything this device reported before the given
// generation, and records that the scan finished.
//
// This is how a deleted file leaves the inventory. The agent never sends a
// "this is gone" message -- it could not, without remembering everything it has
// ever found -- so completion of a newer generation is the signal.
func (db *DB) RetireStaleFindings(ctx context.Context, tenantID, deviceID uuid.UUID, generation string, at time.Time) (int, error) {
	var retired, remaining int

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			delete from discovery_findings
			where device_id = $1 and generation <> $2`, deviceID, generation)
		if err != nil {
			return err
		}
		retired = int(tag.RowsAffected())

		// A clean-up task whose file the scan no longer found is done: the
		// file was deleted, moved, or encrypted past detection, which is
		// what the task asked for. The foreign key has already cleared
		// finding_id.
		if _, err := tx.Exec(ctx, `
			update cleanup_tasks
			set status = 'done', resolved_at = now(), resolved_via = 'rescan'
			where device_id = $1 and status = 'open' and finding_id is null`, deviceID); err != nil {
			return err
		}

		if err := tx.QueryRow(ctx,
			`select count(*) from discovery_findings where device_id = $1`,
			deviceID).Scan(&remaining); err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			update devices set last_scan_at = $2, last_scan_findings = $3
			where id = $1`, deviceID, at, remaining)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("store: retire findings: %w", err)
	}
	return retired, nil
}

// FindingFilter narrows an inventory query.
type FindingFilter struct {
	Label    string
	DeviceID *uuid.UUID
	Dataset  string
	// Source keeps only "endpoint" or only "connector" findings; '' is both.
	Source string
	Limit  int
}

// ListFindings returns the inventory.
func (db *DB) ListFindings(ctx context.Context, tenantID uuid.UUID, f FindingFilter) ([]Finding, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}

	var out []Finding
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+findingColumns+`
			`+findingJoins+`
			where ($1 = '' or f.label = $1)
			  and ($2::uuid is null or f.device_id = $2::uuid)
			  and ($3 = '' or f.datasets @> jsonb_build_array(jsonb_build_object('dataset', $3::text)))
			  and ($5 = '' or f.source = $5)
			order by f.label desc, f.size_bytes desc
			limit $4`, f.Label, f.DeviceID, f.Dataset, f.Limit, f.Source)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			x, err := scanFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// InventoryRow is one line of the data map.
type InventoryRow struct {
	Label      string `json:"label"`
	Files      int    `json:"files"`
	Devices    int    `json:"devices"`
	TotalBytes int64  `json:"total_bytes"`
	// ExactMatches is how many of those files contain the tenant's own
	// records rather than merely something shaped like them. It is the column
	// a security officer reads first.
	ExactMatches int `json:"exact_matches"`
}

// Inventory rolls findings up into the data map.
func (db *DB) Inventory(ctx context.Context, tenantID uuid.UUID) ([]InventoryRow, error) {
	var out []InventoryRow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select label,
			       count(*),
			       -- Places: devices, and connectors counted as one place each.
			       count(distinct coalesce(device_id, connector_id)),
			       coalesce(sum(size_bytes), 0),
			       count(*) filter (where jsonb_array_length(datasets) > 0)
			from discovery_findings
			group by label
			order by label desc`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var r InventoryRow
			if err := rows.Scan(&r.Label, &r.Files, &r.Devices, &r.TotalBytes,
				&r.ExactMatches); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// Whether discovery is still running, as distinct from whether it ever ran.
//
// devices.last_scan_at and last_scan_findings have been written since 0011 and
// read by nothing, so "which machines have stopped scanning" was a question the
// control plane held the answer to and could not be asked. A fleet where
// discovery silently died on half the endpoints looks identical to a healthy one
// from the inventory totals, because the other half keeps them above zero.

// ScanCoverage is how much of the fleet is still scanning.
type ScanCoverage struct {
	// Devices is live devices, the denominator.
	Devices int
	// Scanning have completed a scan since the cutoff.
	Scanning int
	// Stale scanned at some point and not since. This is the unambiguous
	// failure: something that was working has stopped.
	Stale int
	// Never have never completed one.
	//
	// Deliberately not counted as a failure. Discovery is a per-tenant setting
	// on the agent (config.ScanDisabled) that the control plane cannot see, so a
	// machine that has never scanned may be one deliberately configured not to.
	// Reporting that as a gap would be an alarm the tenant cannot clear, which
	// is an alarm people learn to dismiss.
	Never int
	// Newest is the most recent completed scan anywhere in the fleet, nil when
	// there has never been one.
	Newest *time.Time
}

// ScanCoverageSince counts devices by when they last completed a scan.
func (db *DB) ScanCoverageSince(ctx context.Context, tenantID uuid.UUID, cutoff time.Time) (ScanCoverage, error) {
	var c ScanCoverage
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*),
			       count(*) filter (where last_scan_at >= $1),
			       count(*) filter (where last_scan_at is not null and last_scan_at < $1),
			       count(*) filter (where last_scan_at is null),
			       max(last_scan_at)
			from devices
			where retired_at is null`, cutoff,
		).Scan(&c.Devices, &c.Scanning, &c.Stale, &c.Never, &c.Newest)
	})
	if err != nil {
		return ScanCoverage{}, fmt.Errorf("store: scan coverage: %w", err)
	}
	return c, nil
}

// DevicesNotScanning names the machines that scanned once and stopped, oldest
// first: the one that has been silent longest is the one to look at.
func (db *DB) DevicesNotScanning(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) ([]Device, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, machine_id, hostname, os,
			       coalesce(agent_version, ''), mode, last_seen_at
			from devices
			where retired_at is null
			  and last_scan_at is not null and last_scan_at < $1
			order by last_scan_at
			limit $2`, cutoff, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Device
			if err := rows.Scan(&d.ID, &d.TenantID, &d.MachineID, &d.Hostname, &d.OS,
				&d.AgentVersion, &d.Mode, &d.LastSeenAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: devices not scanning: %w", err)
	}
	return out, nil
}
