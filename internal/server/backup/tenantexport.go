package backup

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// F2: RunBackup is a deployment backup (pg_dump cannot filter one tenant out
// of a shared catalogue). RunTenantExport is the per-tenant extract: every
// row of every table that has a tenant_id column, read inside the tenant's
// own row-level-security session so the database itself confines it to the
// tenant, written as one CSV per table in a zip, then encrypted and signed
// like a backup. It is an export (offboarding, portability, legal hold), not
// a database dump: it is verified with -backup-verify and not restored with
// -backup-restore.

// TenantExportSuffix names a per-tenant export file.
const TenantExportSuffix = ".tenant.zip.enc"

// TenantExportIndex is index.json inside the zip.
type TenantExportIndex struct {
	TenantID   uuid.UUID        `json:"tenant_id"`
	ExportedAt time.Time        `json:"exported_at"`
	Tables     map[string]int64 `json:"tables"`
	// Skipped is tables the application role cannot read, with the reason.
	Skipped map[string]string `json:"skipped,omitempty"`
}

// backupIDOf is the backup id a backup or export file is named by.
func backupIDOf(path string) string {
	base := filepath.Base(path)
	base = strings.TrimSuffix(base, TenantExportSuffix)
	return strings.TrimSuffix(base, ".sql.enc")
}

// removeFiles deletes either kind of file for a backup id, with its sidecar.
func (s *Service) removeFiles(backupID string) {
	for _, suffix := range []string{".sql.enc", TenantExportSuffix} {
		p := filepath.Join(s.dir, backupID+suffix)
		_ = os.Remove(p)
		_ = os.Remove(p + sidecarSuffix)
	}
}

// RunTenantExport writes an encrypted, signed per-tenant export.
func (s *Service) RunTenantExport(ctx context.Context, tenantID, userID uuid.UUID) (*BackupManifest, *TenantExportIndex, error) {
	if s.sealer == nil || s.signer == nil {
		return nil, nil, errors.New("backup: export needs the deployment KEK and signing key")
	}
	if tenantID == uuid.Nil {
		return nil, nil, errors.New("backup: export needs a tenant")
	}
	backupID := fmt.Sprintf("tenant-%s-%s", time.Now().Format("20060102-150405"), uuid.New().String()[:8])
	fp := ""
	if f, ok := s.sealer.(interface{ Fingerprint() []byte }); ok {
		fp = fmt.Sprintf("%x", f.Fingerprint())
	}
	manifest := &BackupManifest{
		ID: store.NewID(), TenantID: tenantID, BackupID: backupID, CreatedAt: time.Now(),
		CreatedBy: userID, KeyFingerprint: fp, RetainedUntil: time.Now().AddDate(0, 0, 14), Status: "complete",
	}

	tables, err := s.tenantTables(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("backup: create directory: %w", err)
	}
	tmp, err := os.CreateTemp(s.dir, "dssone-export-*.zip")
	if err != nil {
		return nil, nil, fmt.Errorf("backup: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Chmod(0o600)
	defer os.Remove(tmpPath)

	idx := &TenantExportIndex{TenantID: tenantID, ExportedAt: time.Now().UTC(), Tables: map[string]int64{}}
	zw := zip.NewWriter(tmp)
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// The tenant's own row is keyed by id.
		if err := exportTable(ctx, tx, zw, tenantID, "tenants", "id", idx); err != nil {
			return err
		}
		for _, t := range tables {
			if err := exportTable(ctx, tx, zw, tenantID, t, "tenant_id", idx); err != nil {
				return err
			}
		}
		w, err := zw.Create("index.json")
		if err != nil {
			return err
		}
		return json.NewEncoder(w).Encode(idx)
	})
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, nil, fmt.Errorf("backup: export tenant: %w", err)
	}

	if err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into backup_manifests
				(id, tenant_id, backup_id, created_by, key_fingerprint, retained_until, status, checksum, signature)
			values ($1, $2, $3, $4, $5, $6, $7, '', '')`,
			manifest.ID, manifest.TenantID, manifest.BackupID, manifest.CreatedBy,
			manifest.KeyFingerprint, manifest.RetainedUntil, manifest.Status)
		return err
	}); err != nil {
		return nil, nil, fmt.Errorf("backup: insert manifest: %w", err)
	}
	if err := s.sealFile(ctx, manifest, tmpPath, backupID+TenantExportSuffix); err != nil {
		return nil, nil, err
	}
	return manifest, idx, nil
}

// exportTable copies one table's rows for the tenant into the zip. A table
// the application role may not read is recorded as skipped; the savepoint
// keeps the transaction usable.
func exportTable(ctx context.Context, tx pgx.Tx, zw *zip.Writer, tenantID uuid.UUID, table, column string, idx *TenantExportIndex) error {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	w, err := zw.Create(table + ".csv")
	if err != nil {
		_ = sp.Rollback(ctx)
		return err
	}
	q := fmt.Sprintf("copy (select * from %s where %s = '%s') to stdout with (format csv, header)",
		pgx.Identifier{table}.Sanitize(), pgx.Identifier{column}.Sanitize(), tenantID.String())
	tag, err := sp.Conn().PgConn().CopyTo(ctx, w, q)
	if err != nil {
		_ = sp.Rollback(ctx)
		if idx.Skipped == nil {
			idx.Skipped = map[string]string{}
		}
		idx.Skipped[table] = err.Error()
		return nil
	}
	idx.Tables[table] = tag.RowsAffected()
	return sp.Commit(ctx)
}

// tenantTables is every ordinary or partitioned table (not a partition) in the
// public schema with a tenant_id column.
func (s *Service) tenantTables(ctx context.Context) ([]string, error) {
	var out []string
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select c.relname
			from pg_class c
			join pg_namespace n on n.oid = c.relnamespace
			join pg_attribute a on a.attrelid = c.oid and a.attname = 'tenant_id' and not a.attisdropped
			where n.nspname = 'public' and c.relkind in ('r', 'p') and not c.relispartition
			order by c.relname`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}
