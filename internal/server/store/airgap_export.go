package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The sections a connected deployment puts in an offline bundle, built
// from what the workspace has imported, in the formats the imports read.

// AirgapKEVExport builds CISA KEV JSON from the workspace's imported list.
func (db *DB) AirgapKEVExport(ctx context.Context, tenantID uuid.UUID, at time.Time) ([]byte, int, error) {
	type entry struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		ShortDescription  string `json:"shortDescription"`
		DueDate           string `json:"dueDate"`
		KnownRansomware   string `json:"knownRansomwareCampaignUse"`
	}
	var list []entry
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select cve_id, vendor_project, product, vulnerability_name, coalesce(to_char(date_added, 'YYYY-MM-DD'), ''),
			       short_description, coalesce(to_char(due_date, 'YYYY-MM-DD'), ''), known_ransomware
			from patch_kev order by cve_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e entry
			if err := rows.Scan(&e.CVEID, &e.VendorProject, &e.Product, &e.VulnerabilityName, &e.DateAdded,
				&e.ShortDescription, &e.DueDate, &e.KnownRansomware); err != nil {
				return err
			}
			list = append(list, e)
		}
		return rows.Err()
	})
	if err != nil || len(list) == 0 {
		return nil, 0, err
	}
	b, err := json.Marshal(map[string]any{"title": "CISA Catalog of Known Exploited Vulnerabilities (offline bundle)",
		"catalogVersion": at.UTC().Format("2006.01.02"), "dateReleased": at.UTC().Format(time.RFC3339),
		"count": len(list), "vulnerabilities": list})
	return b, len(list), err
}

// AirgapScoresExport builds the CVE score file from the imported scores.
func (db *DB) AirgapScoresExport(ctx context.Context, tenantID uuid.UUID) ([]byte, int, error) {
	type entry struct {
		CVE            string   `json:"cve"`
		CVSS           *float64 `json:"cvss,omitempty"`
		CVSSVersion    string   `json:"cvss_version,omitempty"`
		EPSS           *float64 `json:"epss,omitempty"`
		EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
	}
	var list []entry
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select cve_id, cvss_score::float8, cvss_version, epss::float8, epss_percentile::float8
			from patch_cve_scores order by cve_id limit 20000`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e entry
			if err := rows.Scan(&e.CVE, &e.CVSS, &e.CVSSVersion, &e.EPSS, &e.EPSSPercentile); err != nil {
				return err
			}
			list = append(list, e)
		}
		return rows.Err()
	})
	if err != nil || len(list) == 0 {
		return nil, 0, err
	}
	b, err := json.Marshal(map[string]any{"source": "offline bundle", "scores": list})
	return b, len(list), err
}

// AirgapPatchCatalogue lists the approved patch packages created since
// since, with their CVEs: the monthly bundle's catalogue listing.
func (db *DB) AirgapPatchCatalogue(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]byte, int, error) {
	type entry struct {
		PackageID string   `json:"package_id"`
		Title     string   `json:"title"`
		SHA256    string   `json:"sha256,omitempty"`
		CVEs      []string `json:"cves,omitempty"`
	}
	list := []entry{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select p.package_id, p.title, p.sha256,
			       coalesce(array_agg(c.cve_id order by c.cve_id) filter (where c.cve_id is not null), '{}')
			from patch_packages p
			left join patch_package_cves c on c.tenant_id = p.tenant_id and c.package_id = p.package_id
			where p.state = 'approved' and p.created_at >= $1
			group by p.package_id, p.title, p.sha256 order by p.package_id limit 5000`, since.UTC().Format(time.RFC3339))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e entry
			if err := rows.Scan(&e.PackageID, &e.Title, &e.SHA256, &e.CVEs); err != nil {
				return err
			}
			list = append(list, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, err
	}
	b, err := json.Marshal(list)
	return b, len(list), err
}
