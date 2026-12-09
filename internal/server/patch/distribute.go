package patch

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// shaHex is the object name a distribution point serves. It is the catalog
// sha256, so a mirror cannot be asked for a different object than the one
// the ticket will check.
var shaHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// MirrorObjectURL is base with the object sha as the last path segment.
// base must be https, with a host and no user info. The query string is
// dropped: a mirror is a content address, not a signed central URL.
func MirrorObjectURL(base, sha string) (string, error) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return "", errf(ErrInvalid, "distribution point must be an https URL with no user info and no query")
	}
	if !shaHex.MatchString(sha) {
		return "", errf(ErrInvalid, "distribution point object name must be the package sha256")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + sha
	u.Fragment = ""
	return u.String(), nil
}

// siteMirror is the device's site copy of sha, or "" when the site has
// no distribution point or the stored URL is no longer acceptable.
func (s *Service) siteMirror(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, sha string) string {
	var base string
	err := tx.QueryRow(ctx, `
		select coalesce(d.base_url, '')
		from patch_endpoints e
		left join patch_distribution_points d
		  on d.tenant_id = e.tenant_id and d.site = e.site
		where e.endpoint_id = $1`, deviceID.String()).Scan(&base)
	if err != nil || strings.TrimSpace(base) == "" {
		return ""
	}
	u, err := MirrorObjectURL(base, sha)
	if err != nil {
		return ""
	}
	return u
}

// noteSiteFetch counts one completed fetch from the site origin. It is not
// called when a download grant is minted: a grant is not a fetch (N11).
func (s *Service) noteSiteFetch(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) error {
	tag, err := tx.Exec(ctx, `
		update patch_distribution_points d
		set fetches = fetches + 1
		from patch_endpoints e
		where e.endpoint_id = $1
		  and d.tenant_id = e.tenant_id
		  and d.site = e.site`, deviceID.String())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errf(ErrInvalid, "distribution point")
	}
	return nil
}

// PeerCache is the answer for a site. Measured is true once devices have
// fetched from that origin at least once. Enabled stays false: this build
// does not serve package bytes from a peer.
func PeerCache(fetches int64) (measured, enabled bool, reason string) {
	if fetches < 1 {
		return false, false, "this site has not been fetched from yet"
	}
	return true, false, "the site has been measured; devices do not share packages with each other directly: choose a patch relay for the site to serve them from one machine"
}

// DistributionFetches is how many times devices were sent to this site's origin.
func (s *Service) DistributionFetches(ctx context.Context, tenantID uuid.UUID, site string) (int64, error) {
	var n int64
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select fetches from patch_distribution_points where site = $1`, site).Scan(&n)
		if err != nil {
			return errf(ErrNotFound, "distribution point")
		}
		return nil
	})
	return n, err
}

// DistributionPoint is one site's content source. Devices whose endpoint
// site matches fetch from BaseURL before the central store.
type DistributionPoint struct {
	Site      string    `json:"site"`
	BaseURL   string    `json:"base_url"`
	UpdatedAt time.Time `json:"updated_at"`
	// Fetches is how many times a device at this site was given this origin.
	Fetches int64 `json:"fetches"`
}

// ListDistributionPoints returns every site origin, in site order.
func (s *Service) ListDistributionPoints(ctx context.Context, tenantID uuid.UUID) ([]DistributionPoint, error) {
	var out []DistributionPoint
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select site, base_url, updated_at, fetches from patch_distribution_points
			order by site`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var dp DistributionPoint
			if err := rows.Scan(&dp.Site, &dp.BaseURL, &dp.UpdatedAt, &dp.Fetches); err != nil {
				return err
			}
			out = append(out, dp)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteDistributionPoint removes a site origin. Devices there go back to
// the central store on the next grant.
func (s *Service) DeleteDistributionPoint(ctx context.Context, tenantID uuid.UUID, actor, site string) error {
	site = strings.TrimSpace(site)
	if site == "" {
		return errf(ErrInvalid, "site is required")
	}
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from patch_distribution_points where site = $1`, site)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(ErrNotFound, "distribution point")
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "patch.distribution_point_deleted",
			ObjectType: "distribution_point", ObjectID: tenantID.String() + "/" + site,
			Details: map[string]any{"site": site},
		})
	})
}

// SetDistributionPoint records the https origin a site serves package
// bytes from. The object name is the sha256, appended at download time.
func (s *Service) SetDistributionPoint(ctx context.Context, tenantID uuid.UUID, actor, site, baseURL string) (DistributionPoint, error) {
	site = strings.TrimSpace(site)
	if site == "" || len(site) > 64 {
		return DistributionPoint{}, errf(ErrInvalid, "site is required")
	}
	if _, err := MirrorObjectURL(baseURL, strings.Repeat("a", 64)); err != nil {
		return DistributionPoint{}, err
	}
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	var out DistributionPoint
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			insert into patch_distribution_points (tenant_id, site, base_url, updated_at)
			values ($1, $2, $3, $4)
			on conflict (tenant_id, site) do update set base_url = $3, updated_at = $4
			returning site, base_url, updated_at`,
			tenantID, site, baseURL, s.now()).Scan(&out.Site, &out.BaseURL, &out.UpdatedAt); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "patch.distribution_point_set",
			ObjectType: "distribution_point", ObjectID: tenantID.String() + "/" + site,
			Details: map[string]any{"site": site, "base_url": baseURL},
		})
	})
	return out, err
}
