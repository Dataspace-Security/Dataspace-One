package patch

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// siteRelays are the relays at deviceID's site other than itself, with an
// address peers can reach (feature 35). A relay whose device has never
// reported an IP is left out.
func siteRelays(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) []protocol.RelayEndpoint {
	rows, err := tx.Query(ctx, `
		select r.device_id, r.port, coalesce(f.ip_address, '')
		from patch_endpoints e
		join patch_relays r on r.tenant_id = e.tenant_id and r.site = e.site
		left join device_facts f on f.tenant_id = r.tenant_id and f.device_id = r.device_id
		where e.endpoint_id = $1 and r.device_id <> $2
		order by r.gateway desc, r.device_id`, deviceID.String(), deviceID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []protocol.RelayEndpoint
	for rows.Next() {
		var id uuid.UUID
		var port int
		var ip string
		if rows.Scan(&id, &port, &ip) != nil {
			continue
		}
		addr := net.ParseIP(ip)
		if addr == nil || addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		out = append(out, protocol.RelayEndpoint{
			URL:      "https://" + net.JoinHostPort(addr.String(), strconv.Itoa(port)),
			DeviceID: id.String(),
		})
		if len(out) == 4 {
			break
		}
	}
	return out
}

// RelayObject answers a gateway relay asking for an object it does not hold.
// Allowed only when the caller is a gateway relay, the sha is an approved
// package in its workspace, and a deployment assigns that package to a
// device at the relay's site: a relay fetches what its site needs, nothing
// else. The answer is a URL to fetch (presigned, or the vendor's for a
// vendor-addressed package) or the bytes, as for a device's own grant.
func (s *Service) RelayObject(ctx context.Context, tenantID, relayID uuid.UUID, sha string) (redirect string, rc io.ReadCloser, info objstore.ObjectInfo, err error) {
	if !shaHex.MatchString(sha) {
		return "", nil, info, errf(ErrInvalid, "object name must be a sha256")
	}
	var p Package
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var gateway bool
		var site string
		if err := tx.QueryRow(ctx, `select gateway, site from patch_relays where device_id = $1`, relayID).Scan(&gateway, &site); err != nil {
			if noRows(err) {
				return errf(ErrForbidden, "this device is not a patch relay")
			}
			return err
		}
		if !gateway {
			return errf(ErrForbidden, "this relay is not a gateway")
		}
		var pkgID string
		err := tx.QueryRow(ctx, `
			select p.package_id
			from patch_packages p
			where p.sha256 = $1 and p.state = 'approved'
			  and exists (
			    select 1 from patch_targets t
			    join patch_endpoints e on e.tenant_id = t.tenant_id and e.endpoint_id = t.endpoint_id
			    where t.package_id = p.package_id and e.site = $2)
			limit 1`, sha, site).Scan(&pkgID)
		if noRows(err) {
			return errf(ErrNotFound, "no package for this site has that content")
		}
		if err != nil {
			return err
		}
		p, err = getPackage(ctx, tx, pkgID)
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor: "device:" + relayID.String(), Action: "patch.relay_fetch",
			ObjectType: "package", ObjectID: pkgID, PackageID: pkgID,
			Details: map[string]any{"relay": relayID.String(), "site": site, "sha256": sha},
		})
	})
	if err != nil {
		return "", nil, info, err
	}
	// Vendor first, as for every device: the gateway fetches the vendor's
	// address itself rather than through this server.
	if agentSourceURL(p.SourceURL) {
		return p.SourceURL, nil, info, nil
	}
	rp, rerr := s.repoForChecked(ctx, tenantID)
	if rerr != nil {
		return "", nil, info, rerr
	}
	if rp != nil {
		if u, perr := rp.Presign(ctx, sha, s.presignTTL); perr == nil {
			return u, nil, info, nil
		}
		r, inf, oerr := rp.Open(ctx, sha)
		if oerr == nil {
			return "", r, inf, nil
		}
		if !errors.Is(oerr, objstore.ErrNotFound) {
			return "", nil, info, oerr
		}
	}
	if agentSourceURL(p.SourceURL) {
		return p.SourceURL, nil, info, nil
	}
	return "", nil, info, errf(ErrNotFound, "package content is not in the repository")
}

// sitePeers are other devices at deviceID's site that already hold the
// package (device-to-device sharing, 0429): sharing is on for the site, their
// assignment for the package is past the download, and they have reported an
// address. A random four, so a site's first downloaders are not asked by
// everyone; a peer that has since evicted the package answers 404 and the
// next source is used.
func sitePeers(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, packageID string) []protocol.RelayEndpoint {
	rows, err := tx.Query(ctx, `
		select distinct on (r.endpoint_id) r.endpoint_id, s.port, coalesce(f.ip_address, '')
		from patch_endpoints e
		join patch_peer_sharing s on s.tenant_id = e.tenant_id and s.site = e.site
		join patch_endpoints r on r.tenant_id = e.tenant_id and r.site = e.site and r.endpoint_id <> e.endpoint_id
		join patch_targets t on t.tenant_id = r.tenant_id and t.endpoint_id = r.endpoint_id and t.package_id = $2
		left join device_facts f on f.tenant_id = r.tenant_id and f.device_id::text = r.endpoint_id
		left join patch_relays pr on pr.tenant_id = r.tenant_id and pr.device_id::text = r.endpoint_id
		where e.endpoint_id = $1 and pr.device_id is null
		  and t.state in ('downloaded', 'staged', 'deferred', 'installing', 'installed', 'verified', 'pending_reboot')`,
		deviceID.String(), packageID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []protocol.RelayEndpoint
	for rows.Next() {
		var id string
		var port int
		var ip string
		if rows.Scan(&id, &port, &ip) != nil {
			continue
		}
		addr := net.ParseIP(ip)
		if addr == nil || addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		out = append(out, protocol.RelayEndpoint{
			URL:      "https://" + net.JoinHostPort(addr.String(), strconv.Itoa(port)),
			DeviceID: id,
		})
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] }) // #nosec G404 -- spreads load across peers; nothing secret depends on it
	if len(out) > 4 {
		out = out[:4]
	}
	return out
}
