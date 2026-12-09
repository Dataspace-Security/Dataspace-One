package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SupportBundle is one consented support bundle (migration 0592), without
// its archive.
type SupportBundle struct {
	ID           uuid.UUID  `json:"id"`
	State        string     `json:"state"`
	Sections     []string   `json:"sections"`
	ConsentedBy  uuid.UUID  `json:"consented_by"`
	ConsentEmail string     `json:"consent_email"`
	ConsentText  string     `json:"consent_text"`
	ConsentedAt  time.Time  `json:"consented_at"`
	Reason       string     `json:"reason"`
	SizeBytes    int64      `json:"size_bytes"`
	SHA256       string     `json:"sha256"`
	Redactions   int        `json:"redactions"`
	Error        string     `json:"error,omitempty"`
	Downloads    int        `json:"downloads"`
	CreatedAt    time.Time  `json:"created_at"`
	ReadyAt      *time.Time `json:"ready_at,omitempty"`
	ExpiresAt    time.Time  `json:"expires_at"`
}

// ErrSupportBundleNotReady is a download of a bundle that is still being
// built, failed, or has expired.
var ErrSupportBundleNotReady = errors.New("store: support bundle not ready")

// MaxSupportBundleBytes caps a stored archive. A bundle is text: versions,
// counts and two thousand log lines compress to well under this.
const MaxSupportBundleBytes = 20 << 20

const supportBundleColumns = `id, state, sections, consented_by, consent_email, consent_text, consented_at, reason,
	size_bytes, sha256, redactions, error, downloads, created_at, ready_at, expires_at`

func scanSupportBundle(row pgx.Row) (SupportBundle, error) {
	var b SupportBundle
	err := row.Scan(&b.ID, &b.State, &b.Sections, &b.ConsentedBy, &b.ConsentEmail, &b.ConsentText, &b.ConsentedAt,
		&b.Reason, &b.SizeBytes, &b.SHA256, &b.Redactions, &b.Error, &b.Downloads, &b.CreatedAt, &b.ReadyAt, &b.ExpiresAt)
	return b, err
}

// CreateSupportBundle records the owner's consent and the pending bundle.
func (db *DB) CreateSupportBundle(ctx context.Context, tenantID uuid.UUID, sections []string,
	by uuid.UUID, email, consentText, reason string) (SupportBundle, error) {
	var b SupportBundle
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		b, err = scanSupportBundle(tx.QueryRow(ctx, `
			insert into support_bundles (id, tenant_id, sections, consented_by, consent_email, consent_text, reason)
			values ($1, $2, $3, $4, $5, $6, $7)
			returning `+supportBundleColumns, NewID(), tenantID, sections, by, email, consentText, clip(reason, 500)))
		return err
	})
	return b, err
}

// SetSupportBundleJob links the bundle to the job building it.
func (db *DB) SetSupportBundleJob(ctx context.Context, tenantID, id, jobID uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update support_bundles set job_id = $2 where id = $1`, id, jobID)
		return err
	})
}

// GetSupportBundle reads one bundle's record.
func (db *DB) GetSupportBundle(ctx context.Context, tenantID, id uuid.UUID) (SupportBundle, error) {
	var b SupportBundle
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		b, err = scanSupportBundle(tx.QueryRow(ctx, `select `+supportBundleColumns+` from support_bundles where id = $1`, id))
		return err
	})
	return b, err
}

// FinishSupportBundle stores the built archive.
func (db *DB) FinishSupportBundle(ctx context.Context, tenantID, id uuid.UUID, archive []byte, sha string, redactions int) error {
	if len(archive) > MaxSupportBundleBytes {
		return db.FailSupportBundle(ctx, tenantID, id, "the bundle is larger than 20 MiB")
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update support_bundles
			set state = 'ready', archive = $2, size_bytes = $3, sha256 = $4, redactions = $5, ready_at = now(), error = ''
			where id = $1`, id, archive, len(archive), sha, redactions)
		return err
	})
}

// FailSupportBundle records why a bundle could not be built.
func (db *DB) FailSupportBundle(ctx context.Context, tenantID, id uuid.UUID, reason string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update support_bundles set state = 'failed', error = $2 where id = $1`, id, clip(reason, 500))
		return err
	})
}

// ListSupportBundles lists a tenant's bundles, newest first.
func (db *DB) ListSupportBundles(ctx context.Context, tenantID uuid.UUID) ([]SupportBundle, error) {
	out := []SupportBundle{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+supportBundleColumns+` from support_bundles order by created_at desc limit 50`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			b, err := scanSupportBundle(rows)
			if err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// SupportBundleArchive returns a ready, unexpired bundle's archive and
// counts the download.
func (db *DB) SupportBundleArchive(ctx context.Context, tenantID, id uuid.UUID) (SupportBundle, []byte, error) {
	var b SupportBundle
	var archive []byte
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		b, err = scanSupportBundle(tx.QueryRow(ctx, `
			update support_bundles set downloads = downloads + 1
			where id = $1 and state = 'ready' and expires_at > now()
			returning `+supportBundleColumns, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSupportBundleNotReady
		}
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `select archive from support_bundles where id = $1`, id).Scan(&archive)
	})
	return b, archive, err
}

// PurgeExpiredSupportBundles drops the archives of expired bundles, keeping
// the consent record.
func (db *DB) PurgeExpiredSupportBundles(ctx context.Context) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update support_bundles set archive = null where expires_at < now() and archive is not null`)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}
