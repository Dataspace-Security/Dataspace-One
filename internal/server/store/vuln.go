package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// VulnCatalogueMeta is what the page shows about the imported catalogue.
// The records themselves stay in the signed payload the agent downloads.
type VulnCatalogueMeta struct {
	Source      string    `json:"source"`
	ImportedAt  time.Time `json:"imported_at"`
	RecordCount int       `json:"record_count"`
}

// VulnFinding is one match an agent reported for a version it had read.
type VulnFinding struct {
	Hostname   string    `json:"hostname"`
	DeviceID   uuid.UUID `json:"device_id"`
	Product    string    `json:"product"`
	Version    string    `json:"version"`
	CVE        string    `json:"cve"`
	Title      string    `json:"title"`
	ReportedAt time.Time `json:"reported_at"`
	// KnownExploited is true when this CVE is in the KEV list the workspace
	// imported. It is false both when the CVE is absent from that list and
	// when no list has been imported; the caller must not treat the second
	// case as "not exploited".
	KnownExploited bool `json:"known_exploited"`
}

// ErrNoVulnCatalogue means this workspace has not imported one.
var ErrNoVulnCatalogue = errors.New("store: no vulnerability catalogue")

// PutVulnCatalogue replaces the workspace catalogue with a signed payload.
func (db *DB) PutVulnCatalogue(ctx context.Context, tenantID uuid.UUID, meta VulnCatalogueMeta, payload, signature []byte) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into vuln_catalogue (tenant_id, source, imported_at, record_count, payload, signature)
			values ($1, $2, $3, $4, $5, $6)
			on conflict (tenant_id) do update set
				source = excluded.source,
				imported_at = excluded.imported_at,
				record_count = excluded.record_count,
				payload = excluded.payload,
				signature = excluded.signature`,
			tenantID, meta.Source, meta.ImportedAt, meta.RecordCount, payload, signature)
		return err
	})
}

// VulnCatalogue returns the signed document and the facts the page shows.
func (db *DB) VulnCatalogue(ctx context.Context, tenantID uuid.UUID) (VulnCatalogueMeta, []byte, []byte, error) {
	var meta VulnCatalogueMeta
	var payload, signature []byte
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select source, imported_at, record_count, payload, signature
			from vuln_catalogue where tenant_id = $1`, tenantID).
			Scan(&meta.Source, &meta.ImportedAt, &meta.RecordCount, &payload, &signature)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoVulnCatalogue
		}
		return err
	})
	return meta, payload, signature, err
}

// IncomingVulnFinding is one row of an agent's report.
type IncomingVulnFinding struct {
	Product string
	Version string
	CVE     string
	Title   string
}

// ReplaceVulnFindings replaces one device's findings with this report.
// An empty report clears them: the agent read the machine and nothing matched.
func (db *DB) ReplaceVulnFindings(ctx context.Context, tenantID, deviceID uuid.UUID, at time.Time, items []IncomingVulnFinding) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from vuln_findings where device_id = $1`, deviceID); err != nil {
			return err
		}
		for _, it := range items {
			if it.Product == "" || it.Version == "" || it.CVE == "" {
				continue
			}
			if _, err := tx.Exec(ctx, `
				insert into vuln_findings (tenant_id, device_id, product, version, cve, title, reported_at)
				values ($1, $2, $3, $4, $5, $6, $7)`,
				tenantID, deviceID, it.Product, it.Version, it.CVE, it.Title, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// VulnFindings lists the newest findings, at most limit rows.
func (db *DB) VulnFindings(ctx context.Context, tenantID uuid.UUID, limit int) ([]VulnFinding, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	var out []VulnFinding
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.hostname, f.device_id, f.product, f.version, f.cve, f.title, f.reported_at,
			       k.cve_id is not null
			from vuln_findings f
			  join devices d on d.id = f.device_id
			  left join patch_kev k
			    on k.tenant_id = f.tenant_id and k.cve_id = upper(f.cve)
			order by (k.cve_id is not null) desc, f.reported_at desc, f.cve
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f VulnFinding
			if err := rows.Scan(&f.Hostname, &f.DeviceID, &f.Product, &f.Version, &f.CVE, &f.Title, &f.ReportedAt, &f.KnownExploited); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// KEVImported reports whether this workspace has imported a CISA KEV list.
// A finding that is not flagged is not the same thing as a finding that was
// checked and was not on the list.
func (db *DB) KEVImported(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var imported bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select exists (select 1 from patch_kev_imports)`).Scan(&imported)
	})
	return imported, err
}
