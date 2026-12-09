package patch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CISA's Known Exploited Vulnerabilities catalogue.
//
// The feed is a JSON file CISA publishes daily
// (known_exploited_vulnerabilities.json). It reaches a tenant the way a
// package bundle does: an operator posts the file to the API (an owner or
// admin in the console, or an admin API key with the patch:intake scope from
// a connected acquisition host), and the server parses, checks and records
// it on the tenant's audit chain. Nothing here fetches from the internet: the
// control plane makes no outbound call it was not configured to make, and an
// air-gapped on-premises install can carry the file in.
//
// A KEV CVE matters through the packages that fix it (patch_package_cves, plus
// CVEs a vendor named in a title): such a package is ranked first on the
// Patches page and may be expedited.

// MaxKEVBytes caps one uploaded feed. The real file is a few MiB.
const MaxKEVBytes = 32 << 20

// maxKEVEntries caps the entries one import may carry.
const maxKEVEntries = 100000

// kevFeed is the subset of the CISA schema the server reads. Unknown fields
// are ignored: CISA adds fields from time to time.
type kevFeed struct {
	Title           string     `json:"title"`
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Count           int        `json:"count"`
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

type kevEntry struct {
	CVEID             string `json:"cveID"`
	VendorProject     string `json:"vendorProject"`
	Product           string `json:"product"`
	VulnerabilityName string `json:"vulnerabilityName"`
	DateAdded         string `json:"dateAdded"`
	ShortDescription  string `json:"shortDescription"`
	DueDate           string `json:"dueDate"`
	KnownRansomware   string `json:"knownRansomwareCampaignUse"`
}

// KEVEntry is one known-exploited CVE as the tenant last imported it.
type KEVEntry struct {
	CVE               string `json:"cve"`
	VendorProject     string `json:"vendor_project"`
	Product           string `json:"product"`
	VulnerabilityName string `json:"vulnerability_name"`
	DateAdded         string `json:"date_added,omitempty"`
	DueDate           string `json:"due_date,omitempty"`
	KnownRansomware   string `json:"known_ransomware,omitempty"`
}

// KEVImport is one recorded import.
type KEVImport struct {
	ID             uuid.UUID `json:"id"`
	CatalogVersion string    `json:"catalog_version"`
	DateReleased   string    `json:"date_released"`
	Entries        int       `json:"entries"`
	Skipped        int       `json:"skipped,omitempty"`
	SHA256         string    `json:"sha256"`
	ImportedBy     string    `json:"imported_by"`
	ImportedAt     time.Time `json:"imported_at"`
	// Source is "upload" or "cisa" (fetched by the server).
	Source string `json:"source"`
}

func kevDate(s string) *time.Time {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	if err != nil {
		return nil
	}
	return &t
}

func clip(s string, n int) string { return truncate(strings.TrimSpace(s), n) }

// ImportKEV replaces the tenant's KEV catalogue with the one in raw. A file
// that is not the CISA format, or carries no valid entry, is refused and the
// catalogue already there is kept.
func (s *Service) ImportKEV(ctx context.Context, tenantID uuid.UUID, actor string, raw []byte) (KEVImport, error) {
	return s.ImportKEVFrom(ctx, tenantID, actor, raw, KEVSourceUpload, false)
}

// KEV catalogue sources.
const (
	KEVSourceUpload = "upload"
	KEVSourceCISA   = "cisa"
)

// kevShrinkFloor: a catalogue under half the size of the last one, when the
// last had at least this many entries, is refused unless forced. CISA only
// ever adds to the list; a sudden drop is a truncated or doctored file.
const kevShrinkFloor = 100

// ImportKEVFrom is ImportKEV with the catalogue's source recorded, and
// allowShrink to accept a catalogue much smaller than the last.
func (s *Service) ImportKEVFrom(ctx context.Context, tenantID uuid.UUID, actor string, raw []byte, source string, allowShrink bool) (KEVImport, error) {
	if source != KEVSourceCISA {
		source = KEVSourceUpload
	}
	if len(raw) == 0 {
		return KEVImport{}, errf(ErrInvalid, "the KEV file is empty")
	}
	if len(raw) > MaxKEVBytes {
		return KEVImport{}, errf(ErrInvalid, "the KEV file is larger than %d bytes", MaxKEVBytes)
	}
	var f kevFeed
	if err := json.Unmarshal(raw, &f); err != nil {
		return KEVImport{}, errf(ErrInvalid, "not a CISA KEV JSON file: %v", err)
	}
	if len(f.Vulnerabilities) > maxKEVEntries {
		return KEVImport{}, errf(ErrInvalid, "the KEV file has more than %d entries", maxKEVEntries)
	}
	seen := map[string]bool{}
	var (
		cves, vendors, products, names, descs, ransom []string
		added, due                                    []*time.Time
		skipped                                       int
	)
	for _, v := range f.Vulnerabilities {
		c, ok := NormalizeCVE(v.CVEID)
		if !ok || seen[c] {
			skipped++
			continue
		}
		seen[c] = true
		cves = append(cves, c)
		vendors = append(vendors, clip(v.VendorProject, 200))
		products = append(products, clip(v.Product, 200))
		names = append(names, clip(v.VulnerabilityName, 500))
		descs = append(descs, clip(v.ShortDescription, 2000))
		ransom = append(ransom, clip(v.KnownRansomware, 40))
		added = append(added, kevDate(v.DateAdded))
		due = append(due, kevDate(v.DueDate))
	}
	if len(cves) == 0 {
		return KEVImport{}, errf(ErrInvalid, "the file has no vulnerabilities with a valid cveID; is it the CISA KEV catalogue?")
	}
	if !allowShrink {
		if last, err := s.LatestKEVImport(ctx, tenantID); err == nil && last != nil &&
			last.Entries >= kevShrinkFloor && len(cves)*2 < last.Entries {
			return KEVImport{}, errf(ErrInvalid,
				"this catalogue has %d entries, under half the %d of the last one; CISA only adds to the list, so this looks truncated or altered (import again with force to accept it)",
				len(cves), last.Entries)
		}
	}
	sum := sha256.Sum256(raw)
	imp := KEVImport{Source: source,
		ID: store.NewID(), CatalogVersion: clip(f.CatalogVersion, 64), DateReleased: clip(f.DateReleased, 64),
		Entries: len(cves), Skipped: skipped, SHA256: hex.EncodeToString(sum[:]),
		ImportedBy: strings.TrimPrefix(actor, "user:"), ImportedAt: s.now().UTC(),
	}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from patch_kev`); err != nil {
			return err
		}
		// One statement for the whole catalogue: COPY is not allowed on a
		// table with row-level security, and a row per round trip is slow.
		if _, err := tx.Exec(ctx, `
			insert into patch_kev (tenant_id, cve_id, vendor_project, product, vulnerability_name,
				short_description, known_ransomware, date_added, due_date)
			select $1, * from unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[],
				$8::date[], $9::date[])`,
			tenantID, cves, vendors, products, names, descs, ransom, added, due); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_kev_imports (id, tenant_id, catalog_version, date_released, entries, sha256, imported_by, imported_at, source)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			imp.ID, tenantID, imp.CatalogVersion, imp.DateReleased, imp.Entries, imp.SHA256, imp.ImportedBy, imp.ImportedAt, imp.Source); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.kev_imported", ObjectType: "kev_catalog", ObjectID: imp.ID.String(),
			Details: map[string]any{"catalog_version": imp.CatalogVersion, "date_released": imp.DateReleased,
				"entries": imp.Entries, "skipped": skipped, "sha256": imp.SHA256, "source": imp.Source}})
	})
	if err != nil {
		return KEVImport{}, err
	}
	return imp, nil
}

// LatestKEVImport returns the last import, or nil when there has been none.
func (s *Service) LatestKEVImport(ctx context.Context, tenantID uuid.UUID) (*KEVImport, error) {
	var out *KEVImport
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var k KEVImport
		err := tx.QueryRow(ctx, `
			select id, catalog_version, date_released, entries, sha256, imported_by, imported_at, source
			from patch_kev_imports order by imported_at desc limit 1`).Scan(&k.ID, &k.CatalogVersion,
			&k.DateReleased, &k.Entries, &k.SHA256, &k.ImportedBy, &k.ImportedAt, &k.Source)
		if noRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &k
		return nil
	})
	return out, err
}

// kevFor returns the KEV entries among cves, keyed by CVE.
func kevFor(ctx context.Context, tx pgx.Tx, cves []string) (map[string]KEVEntry, error) {
	out := map[string]KEVEntry{}
	if len(cves) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `
		select cve_id, vendor_project, product, vulnerability_name,
		       coalesce(to_char(date_added, 'YYYY-MM-DD'), ''), coalesce(to_char(due_date, 'YYYY-MM-DD'), ''),
		       known_ransomware
		from patch_kev where cve_id = any($1)`, cves)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e KEVEntry
		if err := rows.Scan(&e.CVE, &e.VendorProject, &e.Product, &e.VulnerabilityName, &e.DateAdded, &e.DueDate, &e.KnownRansomware); err != nil {
			return nil, err
		}
		out[e.CVE] = e
	}
	return out, rows.Err()
}
