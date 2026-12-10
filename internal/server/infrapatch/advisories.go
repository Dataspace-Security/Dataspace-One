package infrapatch

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Advisory is one vendor security release: versions from AffectedFrom
// (inclusive, "" = any) below FixedIn are exposed to CVEs.
type Advisory struct {
	ID           uuid.UUID `json:"id"`
	Product      string    `json:"product"`
	Platform     string    `json:"platform"`
	AffectedFrom string    `json:"affected_from"`
	FixedIn      string    `json:"fixed_in"`
	CVEs         []string  `json:"cves"`
	Severity     string    `json:"severity"`
	Title        string    `json:"title"`
	URL          string    `json:"url"`
	Source       string    `json:"source"`
	CreatedBy    string    `json:"created_by"`
	CreatedAt    time.Time `json:"created_at"`
}

var (
	cveIDRe   = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)
	versionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+:~_-]{0,39}$`)
	severity  = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "unknown": true}
)

// Validate normalises and checks an advisory.
func (a *Advisory) Validate() error {
	a.Product = strings.ToLower(strings.TrimSpace(a.Product))
	if _, ok := ProductByKey(a.Product); !ok {
		return errf(ErrInvalid, "unknown product %q", a.Product)
	}
	a.Platform = clean(a.Platform, 80)
	a.AffectedFrom, a.FixedIn = strings.TrimSpace(a.AffectedFrom), strings.TrimSpace(a.FixedIn)
	if !versionRe.MatchString(a.FixedIn) {
		return errf(ErrInvalid, "fixed_in must be a version")
	}
	if a.AffectedFrom != "" && !versionRe.MatchString(a.AffectedFrom) {
		return errf(ErrInvalid, "affected_from must be a version or empty")
	}
	if a.AffectedFrom != "" && CompareVersions(a.AffectedFrom, a.FixedIn) >= 0 {
		return errf(ErrInvalid, "affected_from must be below fixed_in")
	}
	if a.Product == "microcode" && a.Platform == "" {
		return errf(ErrInvalid, "a microcode advisory names the CPU signature it applies to (vendor-family-model-stepping)")
	}
	seen := map[string]bool{}
	var cves []string
	for _, c := range a.CVEs {
		c = strings.ToUpper(strings.TrimSpace(c))
		if !cveIDRe.MatchString(c) {
			return errf(ErrInvalid, "%q is not a CVE id", c)
		}
		if !seen[c] {
			seen[c] = true
			cves = append(cves, c)
		}
	}
	sort.Strings(cves)
	a.CVEs = cves
	if a.CVEs == nil {
		a.CVEs = []string{}
	}
	a.Severity = strings.ToLower(strings.TrimSpace(a.Severity))
	if a.Severity == "" {
		a.Severity = "unknown"
	}
	if !severity[a.Severity] {
		return errf(ErrInvalid, "severity must be critical, high, medium, low or unknown")
	}
	a.Title = clean(a.Title, 200)
	a.URL = clean(a.URL, 500)
	if a.URL != "" && !strings.HasPrefix(a.URL, "https://") {
		return errf(ErrInvalid, "the advisory link must be https")
	}
	if a.Source != "feed" {
		a.Source = "catalogue"
	}
	return nil
}

// Affects reports whether version (on platform) is exposed to a.
func (a Advisory) Affects(product, platform, version string) bool {
	if a.Product != product || version == "" {
		return false
	}
	if a.Platform != "" && a.Platform != platform && !strings.HasPrefix(upstreamVersion(version)+".", a.Platform+".") {
		return false
	}
	if a.AffectedFrom != "" && CompareVersions(version, a.AffectedFrom) < 0 {
		return false
	}
	return CompareVersions(version, a.FixedIn) < 0
}

const advCols = `id, product, platform, affected_from, fixed_in, cves, severity, title, url, source, created_by, created_at`

func scanAdvisory(r pgx.Row) (Advisory, error) {
	var a Advisory
	err := r.Scan(&a.ID, &a.Product, &a.Platform, &a.AffectedFrom, &a.FixedIn, &a.CVEs, &a.Severity,
		&a.Title, &a.URL, &a.Source, &a.CreatedBy, &a.CreatedAt)
	return a, err
}

// ListAdvisories returns the tenant's catalogue, optionally one product.
func (s *Service) ListAdvisories(ctx context.Context, tenantID uuid.UUID, product string) ([]Advisory, error) {
	out := []Advisory{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = listAdvisoriesTx(ctx, tx, product)
		return err
	})
	return out, err
}

func listAdvisoriesTx(ctx context.Context, tx pgx.Tx, product string) ([]Advisory, error) {
	out := []Advisory{}
	rows, err := tx.Query(ctx, `select `+advCols+` from infra_advisories
		where ($1 = '' or product = $1) order by product, platform, fixed_in`, product)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a, err := scanAdvisory(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// MaxImport bounds one feed document.
const MaxImport = 2000

// UpsertAdvisories adds or replaces catalogue entries (one entered by hand,
// or a feed document's). An entry with the same product, platform and
// range replaces the earlier one. Returns how many were written.
func (s *Service) UpsertAdvisories(ctx context.Context, tenantID uuid.UUID, a Actor, in []Advisory, source string) (int, error) {
	if len(in) == 0 || len(in) > MaxImport {
		return 0, errf(ErrInvalid, "between 1 and %d advisories at a time", MaxImport)
	}
	for i := range in {
		in[i].Source = source
		if err := in[i].Validate(); err != nil {
			return 0, errf(ErrInvalid, "entry %d: %v", i+1, err)
		}
	}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, v := range in {
			if _, err := tx.Exec(ctx, `
				insert into infra_advisories (id, tenant_id, product, platform, affected_from, fixed_in, cves,
					severity, title, url, source, created_by)
				values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
				on conflict (tenant_id, product, platform, affected_from, fixed_in) do update set
					cves = excluded.cves, severity = excluded.severity, title = excluded.title,
					url = excluded.url, source = excluded.source`,
				store.NewID(), tenantID, v.Product, v.Platform, v.AffectedFrom, v.FixedIn, v.CVEs,
				v.Severity, v.Title, v.URL, v.Source, a.Email); err != nil {
				return err
			}
		}
		products := map[string]bool{}
		for _, v := range in {
			products[v.Product] = true
		}
		var names []string
		for p := range products {
			names = append(names, p)
		}
		sort.Strings(names)
		return s.audit(ctx, tx, tenantID, a, "infra.advisories_upserted", "infra_advisory", "",
			map[string]any{"count": len(in), "source": source, "products": names})
	})
	return len(in), err
}

// DeleteAdvisory removes one catalogue entry.
func (s *Service) DeleteAdvisory(ctx context.Context, tenantID uuid.UUID, a Actor, id uuid.UUID) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var product, fixed string
		err := tx.QueryRow(ctx, `delete from infra_advisories where id = $1 returning product, fixed_in`, id).Scan(&product, &fixed)
		if noRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, a, "infra.advisory_deleted", "infra_advisory", id.String(),
			map[string]any{"product": product, "fixed_in": fixed})
	})
}
