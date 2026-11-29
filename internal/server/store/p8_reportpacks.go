package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// gaps-p8, GC3: report-pack formats, link delivery and file retention (0213).

// Report pack formats.
const (
	PackFormatPDF    = "pdf"
	PackFormatCSVZip = "csv_zip"
)

func packFormatOr(f string) string {
	if f == "" {
		return PackFormatPDF
	}
	return f
}

// Report pack settings defaults: three years of files, seven-day links.
const (
	DefaultPackKeepDays = 1095
	DefaultPackLinkDays = 7
)

// ReportPackSettings is how long a workspace keeps generated files and how
// long an emailed link works.
type ReportPackSettings struct {
	KeepDays       int        `json:"keep_days"`
	LinkDays       int        `json:"link_days"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	UpdatedByEmail string     `json:"updated_by_email,omitempty"`
}

// GetReportPackSettings returns the workspace's settings, or the defaults.
func (db *DB) GetReportPackSettings(ctx context.Context, tenantID uuid.UUID) (ReportPackSettings, error) {
	out := ReportPackSettings{KeepDays: DefaultPackKeepDays, LinkDays: DefaultPackLinkDays}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx, `
			select s.keep_days, s.link_days, s.updated_at, coalesce(u.email, '')
			from report_pack_settings s left join users u on u.id = s.updated_by`).
			Scan(&out.KeepDays, &out.LinkDays, &at, &out.UpdatedByEmail)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out.UpdatedAt = &at
		}
		return err
	})
	if err != nil {
		return ReportPackSettings{}, fmt.Errorf("store: get report pack settings: %w", err)
	}
	return out, nil
}

// SetReportPackSettings saves the workspace's settings.
func (db *DB) SetReportPackSettings(ctx context.Context, tenantID uuid.UUID, keepDays, linkDays int, by uuid.UUID) (ReportPackSettings, error) {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into report_pack_settings (tenant_id, keep_days, link_days, updated_by)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update
			set keep_days = excluded.keep_days, link_days = excluded.link_days,
			    updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, keepDays, linkDays, by)
		return err
	})
	if err != nil {
		return ReportPackSettings{}, fmt.Errorf("store: set report pack settings: %w", err)
	}
	return db.GetReportPackSettings(ctx, tenantID)
}

// PurgeExpiredReportPacks deletes packs older than each workspace's keep
// period (the default where none is set), across every tenant, and skips any
// workspace under a legal hold: a hold freezes every deletion. System-scoped,
// as the app role cannot delete a pack.
func (db *DB) PurgeExpiredReportPacks(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			delete from report_packs p
			where p.generated_at < $1::timestamptz - make_interval(days => coalesce(
			        (select s.keep_days from report_pack_settings s where s.tenant_id = p.tenant_id), $2::int))
			  and not exists (select 1 from legal_holds h where h.tenant_id = p.tenant_id)`,
			now, DefaultPackKeepDays)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge expired report packs: %w", err)
	}
	return n, nil
}

// ReportPackLink is one emailed download link.
type ReportPackLink struct {
	ID             uuid.UUID  `json:"id"`
	PackID         uuid.UUID  `json:"pack_id"`
	Recipient      string     `json:"recipient"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	Downloads      int        `json:"downloads"`
	LastDownloadAt *time.Time `json:"last_download_at,omitempty"`
	// RevokedAt is when an owner or admin revoked the link (0224); a
	// revoked link no longer works.
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	// Kind is "email" (sent by a schedule) or "shared" (made on demand and
	// copied by an owner or admin, 0261); Recipient is then the label they
	// gave it. CreatedByEmail is who made a shared link.
	Kind           string `json:"kind"`
	CreatedByEmail string `json:"created_by_email,omitempty"`
}

// Report pack link kinds (0261).
const (
	PackLinkEmail  = "email"
	PackLinkShared = "shared"
)

// ShareReportPackLink records an on-demand link to one of the workspace's
// packs (RP-2): the token hashing to tokenHash, a label for whom it is for,
// and its expiry. The audit row audit builds is appended in the same
// transaction, so the link and its record commit together. A pack that is
// not the workspace's is ErrReportPackNotFound.
func (db *DB) ShareReportPackLink(ctx context.Context, tenantID, packID, by uuid.UUID, label string,
	tokenHash []byte, created, expires time.Time, audit func(ReportPackLink) AuditEntry) (ReportPackLink, error) {
	l := ReportPackLink{ID: NewID(), PackID: packID, Recipient: label, CreatedAt: created,
		ExpiresAt: expires, Kind: PackLinkShared}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from report_packs where id = $1)`, packID).
			Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrReportPackNotFound
		}
		if err := tx.QueryRow(ctx, `
			insert into report_pack_links (id, tenant_id, pack_id, token_hash, recipient, created_at, expires_at, kind, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, 'shared', $8)
			returning coalesce((select email from users where id = $8), '')`,
			l.ID, tenantID, packID, tokenHash, label, created, expires, by).Scan(&l.CreatedByEmail); err != nil {
			return err
		}
		entry := audit(l)
		entry.TenantID = tenantID
		_, err := db.AppendAuditTx(ctx, tx, entry)
		return err
	})
	if errors.Is(err, ErrReportPackNotFound) {
		return ReportPackLink{}, err
	}
	if err != nil {
		return ReportPackLink{}, fmt.Errorf("store: share report pack link: %w", err)
	}
	return l, nil
}

// InsertReportPackLink records a link whose token hashes to tokenHash.
func (db *DB) InsertReportPackLink(ctx context.Context, tenantID, packID uuid.UUID, recipient string,
	tokenHash []byte, created, expires time.Time) (ReportPackLink, error) {
	l := ReportPackLink{ID: NewID(), PackID: packID, Recipient: recipient, CreatedAt: created, ExpiresAt: expires,
		Kind: PackLinkEmail}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into report_pack_links (id, tenant_id, pack_id, token_hash, recipient, created_at, expires_at)
			values ($1, $2, $3, $4, $5, $6, $7)`,
			l.ID, tenantID, packID, tokenHash, recipient, created, expires)
		return err
	})
	if err != nil {
		return ReportPackLink{}, fmt.Errorf("store: insert report pack link: %w", err)
	}
	return l, nil
}

// ListReportPackLinks returns the links sent for the workspace's packs,
// newest first.
func (db *DB) ListReportPackLinks(ctx context.Context, tenantID uuid.UUID, limit int) ([]ReportPackLink, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	out := []ReportPackLink{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select l.id, l.pack_id, l.recipient, l.created_at, l.expires_at, l.downloads, l.last_download_at,
			       l.revoked_at, l.kind, coalesce(u.email, '')
			from report_pack_links l left join users u on u.id = l.created_by
			order by l.created_at desc, l.id limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var l ReportPackLink
			if err := rows.Scan(&l.ID, &l.PackID, &l.Recipient, &l.CreatedAt, &l.ExpiresAt,
				&l.Downloads, &l.LastDownloadAt, &l.RevokedAt, &l.Kind, &l.CreatedByEmail); err != nil {
				return err
			}
			out = append(out, l)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list report pack links: %w", err)
	}
	return out, nil
}

// ErrReportPackLinkExpired is a link past its expiry.
var ErrReportPackLinkExpired = errors.New("store: report pack link expired")

// ErrReportPackLinkRevoked is a link an owner or admin revoked (0224).
var ErrReportPackLinkRevoked = errors.New("store: report pack link revoked")

// RevokeReportPackLink stops a link working, now, and appends the audit row
// audit builds in the same transaction: the revocation and its record commit
// together. An unknown link is ErrReportPackNotFound; one already revoked is
// ErrReportPackLinkRevoked.
func (db *DB) RevokeReportPackLink(ctx context.Context, tenantID, linkID, by uuid.UUID, now time.Time,
	audit func(ReportPackLink) AuditEntry) (ReportPackLink, error) {
	var l ReportPackLink
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			update report_pack_links set revoked_at = $2, revoked_by = $3
			where id = $1 and revoked_at is null
			returning id, pack_id, recipient, created_at, expires_at, downloads, last_download_at, revoked_at, kind`,
			linkID, now, by).Scan(&l.ID, &l.PackID, &l.Recipient, &l.CreatedAt, &l.ExpiresAt,
			&l.Downloads, &l.LastDownloadAt, &l.RevokedAt, &l.Kind)
		if errors.Is(err, pgx.ErrNoRows) {
			var exists bool
			if err := tx.QueryRow(ctx, `select exists (select 1 from report_pack_links where id = $1)`, linkID).
				Scan(&exists); err != nil {
				return err
			}
			if exists {
				return ErrReportPackLinkRevoked
			}
			return ErrReportPackNotFound
		}
		if err != nil {
			return err
		}
		entry := audit(l)
		entry.TenantID = tenantID
		_, err = db.AppendAuditTx(ctx, tx, entry)
		return err
	})
	if errors.Is(err, ErrReportPackNotFound) || errors.Is(err, ErrReportPackLinkRevoked) {
		return ReportPackLink{}, err
	}
	if err != nil {
		return ReportPackLink{}, fmt.Errorf("store: revoke report pack link: %w", err)
	}
	return l, nil
}

// RedeemReportPackLink finds the link whose token hashes to tokenHash, in any
// workspace, and returns its tenant, the link and the pack with its file,
// counting the download. An unknown token is ErrReportPackNotFound; an
// expired one ErrReportPackLinkExpired and a revoked one
// ErrReportPackLinkRevoked (nothing is counted).
func (db *DB) RedeemReportPackLink(ctx context.Context, tokenHash []byte, now time.Time) (uuid.UUID, ReportPackLink, ReportPack, error) {
	var (
		tenantID uuid.UUID
		link     ReportPackLink
		pack     ReportPack
	)
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select tenant_id, id, pack_id, recipient, created_at, expires_at, downloads, last_download_at, revoked_at, kind
			from report_pack_links where token_hash = $1`, tokenHash).
			Scan(&tenantID, &link.ID, &link.PackID, &link.Recipient, &link.CreatedAt, &link.ExpiresAt,
				&link.Downloads, &link.LastDownloadAt, &link.RevokedAt, &link.Kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReportPackNotFound
		}
		if err != nil {
			return err
		}
		if link.RevokedAt != nil {
			return ErrReportPackLinkRevoked
		}
		if !now.Before(link.ExpiresAt) {
			return ErrReportPackLinkExpired
		}
		pack, err = scanReportPack(tx.QueryRow(ctx,
			`select `+reportPackColumns+` `+reportPackFrom+` where p.id = $1 and p.tenant_id = $2`,
			link.PackID, tenantID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReportPackNotFound
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `select pdf from report_packs where id = $1`, link.PackID).Scan(&pack.PDF); err != nil {
			return err
		}
		link.Downloads++
		link.LastDownloadAt = &now
		_, err = tx.Exec(ctx, `update report_pack_links set downloads = downloads + 1, last_download_at = $2
			where id = $1`, link.ID, now)
		return err
	})
	if errors.Is(err, ErrReportPackNotFound) || errors.Is(err, ErrReportPackLinkExpired) ||
		errors.Is(err, ErrReportPackLinkRevoked) {
		return uuid.Nil, ReportPackLink{}, ReportPack{}, err
	}
	if err != nil {
		return uuid.Nil, ReportPackLink{}, ReportPack{}, fmt.Errorf("store: redeem report pack link: %w", err)
	}
	return tenantID, link, pack, nil
}
