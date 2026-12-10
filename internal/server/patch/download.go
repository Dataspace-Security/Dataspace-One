package patch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Grant modes returned in DownloadGrant.Mode.
const (
	GrantPresigned = "presigned"
	GrantStream    = "stream"
	// GrantAgent: the device downloads the package's own https address and
	// stores it locally. The server has approved the package and does not
	// hold the bytes. A fleet rollout does not use this mode.
	GrantAgent = "agent"
)

// DownloadGrant tells an authorised device where to fetch one package. SHA256
// and Size always come from the catalog row, never from the request, so the
// device verifies what the operator approved.
type DownloadGrant struct {
	Mode      string    `json:"mode"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	FileName  string    `json:"file_name"`
	// MirrorURL is the device's site distribution point, when one is
	// configured. Empty means the central grant is the only copy.
	MirrorURL string `json:"mirror_url,omitempty"`
	// Relays are the site's relay agents (feature 35), tried first.
	Relays []protocol.RelayEndpoint `json:"relays,omitempty"`
	// Site and Preferred: the device's site and the source the site last
	// measured as nearest (distribution.go). A hint; the grant's own
	// sources and the vendor-first address are unchanged.
	Site      string `json:"site,omitempty"`
	Preferred string `json:"preferred,omitempty"`
}

// maxGrantsPerTarget is how many presigned URLs one assignment may be granted
// before an administrator must re-dispatch it. A healthy download needs one; the
// rest cover retries and a cleaned-up staged copy.
const maxGrantsPerTarget = 6

type clientIPKey struct{}

// WithClientIP records the device's network address (from the mTLS peer) so
// the audited download grant can carry it. The Service methods keep their
// signatures; the address travels in the context.
func WithClientIP(ctx context.Context, ip string) context.Context {
	if len(ip) > 64 {
		ip = ip[:64]
	}
	return context.WithValue(ctx, clientIPKey{}, ip)
}

func clientIPFrom(ctx context.Context) string {
	ip, _ := ctx.Value(clientIPKey{}).(string)
	return ip
}

// ContentPath is the relative mTLS path of the streaming content endpoint for
// one (deployment, package). Shared by the grant and the agent route.
func ContentPath(deploymentID, packageID string) string {
	return "/api/agent/v1/patch/content/" + url.PathEscape(deploymentID) + "/" + url.PathEscape(packageID)
}

// downloadableTargetState reports whether a target is in a state from which a device may fetch
// the package: before the download, during it, and staged (a re-download after
// the staged copy was cleaned up).
func downloadableTargetState(state string) bool {
	switch canonicalState(state) {
	case StatePending, StateAssigned, StateDownloading, StateStaged:
		return true
	}
	return false
}

// authorizeTx is the single authorization decision shared by the grant and the
// stream path. It runs inside the caller's tenant transaction and returns the
// catalog package (the only source of sha/size).
//
// A target must exist for exactly (deployment, this device, package); anything
// else is "not found" so a device cannot probe other devices' deployments. A
// deployment that is not active, a target past its download phase, or a package
// that is not approved (revoked, quarantined, rejected, purged) is forbidden:
// such content is never served.
//
// A deployment waiting for approval has no targets; a device holding a live
// prestage for it (prestage.go) may download its payload, and nothing else:
// prestage is then true.
func authorizeTx(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, deploymentID, packageID string) (Package, bool, error) {
	var targetState string
	err := tx.QueryRow(ctx, `
		select state from patch_targets
		where deployment_id = $1 and endpoint_id = $2 and package_id = $3`,
		deploymentID, deviceID.String(), packageID).Scan(&targetState)
	if noRows(err) {
		ok, perr := prestageAuthorized(ctx, tx, deviceID, deploymentID, packageID)
		if perr != nil {
			return Package{}, false, perr
		}
		if !ok {
			return Package{}, false, errf(ErrNotFound, "no such assignment")
		}
		p, perr := getPackage(ctx, tx, packageID)
		if perr != nil {
			return Package{}, false, perr
		}
		if p.State != "approved" {
			return Package{}, false, errf(ErrForbidden, "package is %s and is not served", p.State)
		}
		return p, true, nil
	}
	if err != nil {
		return Package{}, false, err
	}

	var depState string
	err = tx.QueryRow(ctx, `select state from patch_deployments where deployment_id = $1`, deploymentID).Scan(&depState)
	if noRows(err) {
		return Package{}, false, errf(ErrNotFound, "no such assignment")
	}
	if err != nil {
		return Package{}, false, err
	}
	if depState != "active" {
		return Package{}, false, errf(ErrForbidden, "deployment is %s", depState)
	}
	if !downloadableTargetState(targetState) {
		return Package{}, false, errf(ErrForbidden, "assignment is %s; nothing to download", targetState)
	}

	p, err := getPackage(ctx, tx, packageID)
	if err != nil {
		return Package{}, false, err
	}
	if p.State != "approved" {
		return Package{}, false, errf(ErrForbidden, "package is %s and is not served", p.State)
	}
	return p, false, nil
}

// agentSourceURL reports whether the catalog address is one the agent may
// fetch itself: https, a host, and no embedded userinfo.
func agentSourceURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil {
		return false
	}
	return u.Scheme == "https" && u.Hostname() != ""
}

// AuthorizeDownload decides whether this device may download this package for
// this deployment and, if so, returns how. The decision and its audit row
// commit together.
//
// Presigned: a single-object GET URL for tenants/<tenant>/patch/<aa>/<sha>
// valid for the configured TTL. It is bound to the tenant and the content by
// its key, and to the device by this check, which is audited. Stream: the
// relative path of the mTLS content endpoint, used when the backend cannot
// presign (filesystem). In presigned DownloadMode a backend that cannot presign
// is an error: SaaS never silently proxies package bytes.
func (s *Service) AuthorizeDownload(ctx context.Context, tenantID, deviceID uuid.UUID, deploymentID, packageID string) (DownloadGrant, error) {
	rp, err := s.repoForChecked(ctx, tenantID)
	if err != nil {
		return DownloadGrant{}, err // F1: residency refusal
	}
	// rp may be nil here: an agent-fetched grant never touches the object
	// store, so a tenant without one can still use it. The presign and
	// stream branches below refuse when they would need the store.

	var grant DownloadGrant
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, prestage, err := authorizeTx(ctx, tx, deviceID, deploymentID, packageID)
		if err != nil {
			return err
		}

		grant = DownloadGrant{SHA256: p.SHA256, Size: p.Size, FileName: p.FileName, ExpiresAt: s.now().Add(s.presignTTL)}
		var ringMode string
		if err := tx.QueryRow(ctx, `select ring_mode from patch_deployments where deployment_id = $1`, deploymentID).Scan(&ringMode); err != nil {
			return err
		}
		// Vendor first, for every rollout: an approved package with an https
		// address is downloaded by each endpoint from there (or from its
		// site's relay or a neighbour), never through this server, which
		// would not scale to a fleet. The agent checks the bytes against the
		// signed ticket. Only a package with no vendor address (imported,
		// offline) comes from the object store, by presigned link, and only
		// where the store cannot presign, streamed as a last resort.
		_ = ringMode
		if agentSourceURL(p.SourceURL) {
			grant.Mode, grant.URL = GrantAgent, p.SourceURL
		} else if rp == nil {
			return ErrObjectsNotConfigured
		} else if s.downloadMode != DownloadStream {
			u, perr := rp.Presign(ctx, p.SHA256, s.presignTTL)
			switch {
			case perr == nil:
				grant.Mode, grant.URL = GrantPresigned, u
			case errors.Is(perr, objstore.ErrPresignUnsupported):
				if s.downloadMode == DownloadPresigned {
					return fmt.Errorf("patch: download mode is presigned but the object store cannot presign: %w", perr)
				}
			default:
				return fmt.Errorf("patch: presign: %w", perr)
			}
		}
		ttl := ""
		if grant.Mode == "" {
			grant.Mode, grant.URL = GrantStream, ContentPath(deploymentID, packageID)
		} else if grant.Mode != GrantAgent {
			ttl = s.presignTTL.String()
		}
		// The agent-fetched address is the approved vendor URL. A site mirror
		// is a copy of the server's object, so it belongs only to a fleet grant.
		if grant.Mode != GrantAgent {
			grant.MirrorURL = s.siteMirror(ctx, tx, deviceID, p.SHA256)
		}
		// Relays serve any approved package, the vendor-addressed ones
		// included: a gateway fetches those from the vendor URL.
		grant.Relays = append(siteRelays(ctx, tx, deviceID), sitePeers(ctx, tx, deviceID, packageID)...)
		grant.Site, grant.Preferred = sitePreferredSource(ctx, tx, deviceID)

		// A presigned URL is a bearer capability, so the number of them one
		// assignment may mint is capped. The conditional update is the atomic
		// check-and-increment; a stream grant carries no bearer URL and is not
		// counted. The counter is reset when the target is (re)dispatched.
		ip := clientIPFrom(ctx)
		if grant.Mode == GrantAgent {
			return s.audit(ctx, tx, tenantID, ev{
				Actor: "device:" + deviceID.String(), Action: "patch.download_granted",
				ObjectType: "deployment", ObjectID: deploymentID, PackageID: packageID,
				Details: map[string]any{
					"device": deviceID.String(), "deployment": deploymentID, "package": packageID,
					"mode": grant.Mode, "sha256": p.SHA256, "client_ip": ip, "prestage": prestage,
				},
			})
		}
		if grant.Mode == GrantPresigned && prestage {
			tag, err := tx.Exec(ctx, `
				update patch_prestage set grants_issued = grants_issued + 1
				where deployment_id = $1 and endpoint_id = $2 and package_id = $3 and grants_issued < $4`,
				deploymentID, deviceID.String(), packageID, maxGrantsPerTarget)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errf(ErrForbidden, "download grant limit reached for this pre-download")
			}
		} else if grant.Mode == GrantPresigned {
			tag, err := tx.Exec(ctx, `
				update patch_targets
				set grants_issued = grants_issued + 1, last_grant_at = $4, last_grant_ip = $5
				where deployment_id = $1 and endpoint_id = $2 and package_id = $3 and grants_issued < $6`,
				deploymentID, deviceID.String(), packageID, s.nowStr(), ip, maxGrantsPerTarget)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return errf(ErrForbidden, "download grant limit reached; ask an administrator to re-dispatch")
			}
		}

		return s.audit(ctx, tx, tenantID, ev{
			Actor: "device:" + deviceID.String(), Action: "patch.download_granted",
			ObjectType: "deployment", ObjectID: deploymentID, PackageID: packageID,
			Details: map[string]any{
				"device": deviceID.String(), "deployment": deploymentID, "package": packageID,
				"mode": grant.Mode, "sha256": p.SHA256, "ttl": ttl, "client_ip": ip, "prestage": prestage,
			},
		})
	})
	if err != nil {
		return DownloadGrant{}, err
	}
	return grant, nil
}

// OpenContent re-runs the same authorization and returns the repository object
// for the stream path, with the catalog sha256. It refuses when the grant would
// have been presigned (presigned mode, or auto mode on a backend that can
// presign): those bytes are fetched from the object store, not through the API.
func (s *Service) OpenContent(ctx context.Context, tenantID, deviceID uuid.UUID, deploymentID, packageID string) (io.ReadCloser, objstore.ObjectInfo, string, error) {
	rp, err := s.repoForChecked(ctx, tenantID)
	if err != nil {
		return nil, objstore.ObjectInfo{}, "", err // F1: residency refusal
	}
	if rp == nil {
		return nil, objstore.ObjectInfo{}, "", ErrObjectsNotConfigured
	}

	var p Package
	var ringMode string
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		p, _, err = authorizeTx(ctx, tx, deviceID, deploymentID, packageID)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `select ring_mode from patch_deployments where deployment_id = $1`, deploymentID).Scan(&ringMode)
	})
	if err != nil {
		return nil, objstore.ObjectInfo{}, "", err
	}
	_ = ringMode
	if agentSourceURL(p.SourceURL) {
		return nil, objstore.ObjectInfo{}, "", errf(ErrForbidden, "this package is downloaded by the agent from its approved address")
	}

	switch s.downloadMode {
	case DownloadPresigned:
		return nil, objstore.ObjectInfo{}, "", errf(ErrForbidden, "this deployment serves content by presigned URL only")
	case DownloadAuto:
		// Same rule as AuthorizeDownload: auto streams only when the backend
		// cannot presign. Any other presign failure is an error there, so it
		// must not open a stream here either.
		_, perr := rp.Presign(ctx, p.SHA256, s.presignTTL)
		switch {
		case perr == nil:
			return nil, objstore.ObjectInfo{}, "", errf(ErrForbidden, "content is served by presigned URL, not streamed")
		case !errors.Is(perr, objstore.ErrPresignUnsupported):
			return nil, objstore.ObjectInfo{}, "", fmt.Errorf("patch: presign: %w", perr)
		}
	}

	rc, info, err := rp.Open(ctx, p.SHA256)
	if err != nil {
		if errors.Is(err, objstore.ErrNotFound) {
			return nil, objstore.ObjectInfo{}, "", errf(ErrNotFound, "package content is not in the repository")
		}
		return nil, objstore.ObjectInfo{}, "", err
	}
	return rc, info, p.SHA256, nil
}
