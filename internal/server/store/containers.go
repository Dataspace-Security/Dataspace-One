package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Containers (0610): registry connections, the image inventory, the
// promotion policy and remediation tracking. The logic lives in
// internal/server/containers; these are its rows.

// ErrContainerNotFound is a registry, image or row that is not there.
var ErrContainerNotFound = errors.New("store: not found")

// ContainerRegistry is one registry connection. The secret is not on it.
type ContainerRegistry struct {
	ID           uuid.UUID  `json:"id"`
	Name         string     `json:"name"`
	Provider     string     `json:"provider"`
	BaseURL      string     `json:"base_url"`
	Username     string     `json:"username"`
	Repositories []string   `json:"repositories"`
	HasSecret    bool       `json:"has_secret"`
	CreatedAt    time.Time  `json:"created_at"`
	LastReadAt   *time.Time `json:"last_read_at,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
}

// PutContainerRegistry inserts or replaces a registry. A nil sealed secret
// keeps the stored one.
func (db *DB) PutContainerRegistry(ctx context.Context, tenantID uuid.UUID, r ContainerRegistry, sealed []byte, by uuid.UUID) error {
	if r.Repositories == nil {
		r.Repositories = []string{}
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into container_registries (tenant_id, id, name, provider, base_url, username, secret_sealed, repositories, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			on conflict (tenant_id, id) do update set
				name = excluded.name, provider = excluded.provider, base_url = excluded.base_url,
				username = excluded.username, repositories = excluded.repositories,
				secret_sealed = coalesce(excluded.secret_sealed, container_registries.secret_sealed),
				last_error = ''`,
			tenantID, r.ID, r.Name, r.Provider, r.BaseURL, r.Username, sealed, r.Repositories, by)
		return err
	})
}

const registryCols = `id, name, provider, base_url, username, repositories, secret_sealed is not null, created_at, last_read_at, last_error`

func scanRegistry(row pgx.Row, r *ContainerRegistry) error {
	return row.Scan(&r.ID, &r.Name, &r.Provider, &r.BaseURL, &r.Username, &r.Repositories, &r.HasSecret, &r.CreatedAt, &r.LastReadAt, &r.LastError)
}

// ListContainerRegistries lists the workspace's registries.
func (db *DB) ListContainerRegistries(ctx context.Context, tenantID uuid.UUID) ([]ContainerRegistry, error) {
	out := []ContainerRegistry{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+registryCols+` from container_registries order by name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ContainerRegistry
			if err := scanRegistry(rows, &r); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ContainerRegistryWithSecret reads one registry and its sealed secret.
func (db *DB) ContainerRegistryWithSecret(ctx context.Context, tenantID, id uuid.UUID) (ContainerRegistry, []byte, error) {
	var r ContainerRegistry
	var sealed []byte
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := scanRegistry(tx.QueryRow(ctx, `select `+registryCols+` from container_registries where id = $1`, id), &r); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrContainerNotFound
			}
			return err
		}
		return tx.QueryRow(ctx, `select secret_sealed from container_registries where id = $1`, id).Scan(&sealed)
	})
	return r, sealed, err
}

// DeleteContainerRegistry removes a registry; its images stay, with the
// registry id cleared.
func (db *DB) DeleteContainerRegistry(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from container_registries where id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrContainerNotFound
		}
		_, err = tx.Exec(ctx, `update container_images set registry_id = null where registry_id = $1`, id)
		return err
	})
}

// NoteContainerRegistryRead records a read's time and error ("" for none).
func (db *DB) NoteContainerRegistryRead(ctx context.Context, tenantID, id uuid.UUID, at time.Time, errMsg string) error {
	if len(errMsg) > 500 {
		errMsg = errMsg[:500]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update container_registries set last_read_at = $2, last_error = $3 where id = $1`, id, at, errMsg)
		return err
	})
}

// ContainerImage is one image digest the workspace knows.
type ContainerImage struct {
	Ref             string          `json:"ref"`
	Digest          string          `json:"digest"`
	RegistryID      *uuid.UUID      `json:"registry_id,omitempty"`
	Source          string          `json:"source"`
	SBOMFormat      string          `json:"sbom_format,omitempty"`
	Tags            []string        `json:"tags"`
	Platform        string          `json:"platform,omitempty"`
	Created         *time.Time      `json:"created,omitempty"`
	BaseName        string          `json:"base_name,omitempty"`
	OSID            string          `json:"os_id,omitempty"`
	OSVersion       string          `json:"os_version,omitempty"`
	Packages        json.RawMessage `json:"packages,omitempty"`
	Notes           json.RawMessage `json:"notes"`
	Findings        json.RawMessage `json:"findings,omitempty"`
	Summary         json.RawMessage `json:"summary"`
	Signature       string          `json:"signature"`
	SignatureDetail string          `json:"signature_detail,omitempty"`
	ScannedAt       *time.Time      `json:"scanned_at,omitempty"`
	ScanError       string          `json:"scan_error,omitempty"`
}

func rawOr(b json.RawMessage, def string) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage(def)
	}
	return b
}

// UpsertContainerImage stores an image's scan. Its tags move to it: a tag
// now pointing at this digest is removed from the repository's other
// digests, since a tag names one digest at a time.
func (db *DB) UpsertContainerImage(ctx context.Context, tenantID uuid.UUID, im ContainerImage) error {
	if im.Tags == nil {
		im.Tags = []string{}
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if len(im.Tags) > 0 {
			if _, err := tx.Exec(ctx, `
				update container_images
				set tags = array(select t from unnest(tags) t where t <> all($3))
				where ref = $1 and digest <> $2 and tags && $3`, im.Ref, im.Digest, im.Tags); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `
			insert into container_images (tenant_id, ref, digest, registry_id, source, sbom_format, tags, platform, created,
				base_name, os_id, os_version, packages, notes, findings, summary, signature, signature_detail, scanned_at, scan_error)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
			on conflict (tenant_id, ref, digest) do update set
				registry_id = coalesce(excluded.registry_id, container_images.registry_id),
				source = excluded.source, sbom_format = excluded.sbom_format,
				tags = array(select distinct t from unnest(container_images.tags || excluded.tags) t order by t),
				platform = excluded.platform, created = coalesce(excluded.created, container_images.created),
				base_name = excluded.base_name, os_id = excluded.os_id, os_version = excluded.os_version,
				packages = excluded.packages, notes = excluded.notes, findings = excluded.findings, summary = excluded.summary,
				signature = case when excluded.signature = '' then container_images.signature else excluded.signature end,
				signature_detail = case when excluded.signature = '' then container_images.signature_detail else excluded.signature_detail end,
				scanned_at = excluded.scanned_at, scan_error = excluded.scan_error`,
			tenantID, im.Ref, im.Digest, im.RegistryID, im.Source, im.SBOMFormat, im.Tags, im.Platform, im.Created,
			im.BaseName, im.OSID, im.OSVersion, rawOr(im.Packages, "[]"), rawOr(im.Notes, "[]"), rawOr(im.Findings, "[]"),
			rawOr(im.Summary, "{}"), im.Signature, im.SignatureDetail, im.ScannedAt, im.ScanError)
		return err
	})
}

// UpdateContainerFindings replaces one image's findings and summary (a
// re-match after a new catalogue import, without a new scan).
func (db *DB) UpdateContainerFindings(ctx context.Context, tenantID uuid.UUID, ref, digest string, findings, summary json.RawMessage) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update container_images set findings = $3, summary = $4 where ref = $1 and digest = $2`,
			ref, digest, findings, summary)
		return err
	})
}

const imageListCols = `ref, digest, registry_id, source, sbom_format, tags, platform, created, base_name, os_id, os_version,
	notes, summary, signature, signature_detail, scanned_at, scan_error`

func scanImageList(row pgx.Row, im *ContainerImage) error {
	return row.Scan(&im.Ref, &im.Digest, &im.RegistryID, &im.Source, &im.SBOMFormat, &im.Tags, &im.Platform, &im.Created,
		&im.BaseName, &im.OSID, &im.OSVersion, &im.Notes, &im.Summary, &im.Signature, &im.SignatureDetail, &im.ScannedAt, &im.ScanError)
}

// ListContainerImages lists images without their package lists and
// findings (ContainerImageDetail has them).
func (db *DB) ListContainerImages(ctx context.Context, tenantID uuid.UUID, limit int) ([]ContainerImage, error) {
	if limit <= 0 || limit > 5000 {
		limit = 5000
	}
	out := []ContainerImage{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+imageListCols+` from container_images order by ref, created desc nulls last limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var im ContainerImage
			if err := scanImageList(rows, &im); err != nil {
				return err
			}
			out = append(out, im)
		}
		return rows.Err()
	})
	return out, err
}

// ContainerImageDetail reads one image with packages and findings.
func (db *DB) ContainerImageDetail(ctx context.Context, tenantID uuid.UUID, ref, digest string) (ContainerImage, error) {
	var im ContainerImage
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select `+imageListCols+`, packages, findings from container_images where ref = $1 and digest = $2`, ref, digest).
			Scan(&im.Ref, &im.Digest, &im.RegistryID, &im.Source, &im.SBOMFormat, &im.Tags, &im.Platform, &im.Created,
				&im.BaseName, &im.OSID, &im.OSVersion, &im.Notes, &im.Summary, &im.Signature, &im.SignatureDetail, &im.ScannedAt,
				&im.ScanError, &im.Packages, &im.Findings)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrContainerNotFound
		}
		return err
	})
	return im, err
}

// ContainerImageByRef resolves a tag or a digest of ref to the image row
// (list columns), or ErrContainerNotFound.
func (db *DB) ContainerImageByRef(ctx context.Context, tenantID uuid.UUID, ref, tagOrDigest string) (ContainerImage, error) {
	var im ContainerImage
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := scanImageList(tx.QueryRow(ctx, `select `+imageListCols+` from container_images
			where ref = $1 and (digest = $2 or $2 = any(tags)) order by (digest = $2) desc limit 1`, ref, tagOrDigest), &im)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrContainerNotFound
		}
		return err
	})
	return im, err
}

// ContainerFindingSets returns, per "ref@digest" of every scanned image, the
// set of CVEs its findings name.
func (db *DB) ContainerFindingSets(ctx context.Context, tenantID uuid.UUID) (map[string]map[string]bool, error) {
	out := map[string]map[string]bool{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select i.ref, i.digest, coalesce(array_agg(f->>'cve') filter (where f is not null), '{}')
			from container_images i left join lateral jsonb_array_elements(i.findings) f on true
			where i.scanned_at is not null
			group by i.ref, i.digest`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ref, digest string
			var cves []string
			if err := rows.Scan(&ref, &digest, &cves); err != nil {
				return err
			}
			set := map[string]bool{}
			for _, c := range cves {
				set[c] = true
			}
			out[ref+"@"+digest] = set
		}
		return rows.Err()
	})
	return out, err
}

// ContainerPolicyRow is the stored policy and signing keys.
type ContainerPolicyRow struct {
	Policy     json.RawMessage `json:"policy"`
	PublicKeys []string        `json:"public_keys"`
	HasWebhook bool            `json:"webhook_configured"`
	UpdatedAt  *time.Time      `json:"updated_at,omitempty"`
}

// ContainerPolicy reads the policy; ErrContainerNotFound before one is saved.
func (db *DB) ContainerPolicy(ctx context.Context, tenantID uuid.UUID) (ContainerPolicyRow, error) {
	var p ContainerPolicyRow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select policy, public_keys, webhook_token_hash is not null, updated_at from container_policy`).
			Scan(&p.Policy, &p.PublicKeys, &p.HasWebhook, &p.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrContainerNotFound
		}
		return err
	})
	return p, err
}

// PutContainerPolicy saves the policy and keys, keeping the webhook token.
func (db *DB) PutContainerPolicy(ctx context.Context, tenantID uuid.UUID, policy json.RawMessage, keys []string, by uuid.UUID) error {
	if keys == nil {
		keys = []string{}
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into container_policy (tenant_id, policy, public_keys, updated_by, updated_at) values ($1, $2, $3, $4, now())
			on conflict (tenant_id) do update set policy = excluded.policy, public_keys = excluded.public_keys,
				updated_by = excluded.updated_by, updated_at = now()`, tenantID, policy, keys, by)
		return err
	})
}

// SetContainerWebhookToken stores the hash of a new admission webhook
// secret, creating the policy row with def when there is none.
func (db *DB) SetContainerWebhookToken(ctx context.Context, tenantID uuid.UUID, hash []byte, def json.RawMessage, by uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into container_policy (tenant_id, policy, webhook_token_hash, updated_by, updated_at) values ($1, $2, $3, $4, now())
			on conflict (tenant_id) do update set webhook_token_hash = excluded.webhook_token_hash,
				updated_by = excluded.updated_by, updated_at = now()`, tenantID, def, hash, by)
		return err
	})
}

// TenantForContainerWebhook finds the workspace whose admission webhook
// secret hashes to hash. Through the system pool: a cluster calling the
// webhook has no session and no tenant until this answers.
func (db *DB) TenantForContainerWebhook(ctx context.Context, hash []byte) (uuid.UUID, error) {
	var id uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select tenant_id from container_policy where webhook_token_hash = $1`, hash).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrContainerNotFound
		}
		return err
	})
	return id, err
}

// ContainerRemediation is one tracked rebuild.
type ContainerRemediation struct {
	ID             uuid.UUID  `json:"id"`
	Ref            string     `json:"ref"`
	CVE            string     `json:"cve"`
	Status         string     `json:"status"`
	OpenedDigest   string     `json:"opened_digest"`
	OpenedAt       time.Time  `json:"opened_at"`
	ResolvedDigest string     `json:"resolved_digest,omitempty"`
	ResolvedAt     *time.Time `json:"resolved_at,omitempty"`
}

// ListContainerRemediations lists open ones first, then the newest resolved.
func (db *DB) ListContainerRemediations(ctx context.Context, tenantID uuid.UUID, openOnly bool) ([]ContainerRemediation, error) {
	out := []ContainerRemediation{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, ref, cve, status, opened_digest, opened_at, resolved_digest, resolved_at
			from container_remediations where (not $1 or status = 'rebuild_needed')
			order by (status = 'rebuild_needed') desc, coalesce(resolved_at, opened_at) desc limit 2000`, openOnly)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ContainerRemediation
			if err := rows.Scan(&r.ID, &r.Ref, &r.CVE, &r.Status, &r.OpenedDigest, &r.OpenedAt, &r.ResolvedDigest, &r.ResolvedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// RemediationOpen is a new "rebuild needed".
type RemediationOpen struct{ Ref, CVE, Digest string }

// ApplyContainerRemediations opens and resolves remediations in one
// transaction. resolved maps [ref, cve] to the fixing digest.
func (db *DB) ApplyContainerRemediations(ctx context.Context, tenantID uuid.UUID, open []RemediationOpen, resolved map[[2]string]string, at time.Time) (opened, closed int, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, o := range open {
			tag, err := tx.Exec(ctx, `
				insert into container_remediations (tenant_id, id, ref, cve, status, opened_digest, opened_at)
				values ($1, $2, $3, $4, 'rebuild_needed', $5, $6)
				on conflict (tenant_id, ref, cve) where status = 'rebuild_needed' do nothing`,
				tenantID, uuid.New(), o.Ref, o.CVE, o.Digest, at)
			if err != nil {
				return err
			}
			opened += int(tag.RowsAffected())
		}
		for k, digest := range resolved {
			tag, err := tx.Exec(ctx, `
				update container_remediations set status = 'resolved', resolved_digest = $3, resolved_at = $4
				where ref = $1 and cve = $2 and status = 'rebuild_needed'`, k[0], k[1], digest, at)
			if err != nil {
				return err
			}
			closed += int(tag.RowsAffected())
		}
		return nil
	})
	return opened, closed, err
}

// VulnScores returns the workspace's imported CVSS base scores and its
// CISA KEV list, for matching image packages.
func (db *DB) VulnScores(ctx context.Context, tenantID uuid.UUID) (map[string]float64, map[string]bool, error) {
	cvss, kev := map[string]float64{}, map[string]bool{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select cve_id, cvss_score::float8 from patch_cve_scores where cvss_score is not null`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var s float64
			if err := rows.Scan(&id, &s); err != nil {
				rows.Close()
				return err
			}
			cvss[id] = s
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `select cve_id from patch_kev`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			kev[id] = true
		}
		return rows.Err()
	})
	return cvss, kev, err
}
