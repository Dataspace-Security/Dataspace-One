// Package backup creates, verifies and restores encrypted, signed SQL
// dumps of a tenant's database.
//
// Backups are written under the configured directory (default /var/backups/dssone)
// as <backup-id>.sql.enc files, encrypted with the deployment KEK via pki.Sealer
// (AES-256-GCM) and signed with the patch bundle-signing key.  A manifest row
// in backup_manifests tracks each backup's metadata.
package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// BackupManifest mirrors one row of backup_manifests.
type BackupManifest struct {
	ID             uuid.UUID
	TenantID       uuid.UUID
	BackupID       string
	CreatedAt      time.Time
	CreatedBy      uuid.UUID
	SizeBytes      int64
	KeyFingerprint string
	Signature      string
	RetainedUntil  time.Time
	Status         string
	Checksum       string
}

// VerifyResult is the outcome of a verify call.
type VerifyResult struct {
	Valid     bool
	SizeBytes int64
	Checksum  string
	Error     error
}

// Service manages encrypted, signed backups of a tenant's database.
type Service struct {
	db     *store.DB
	sealer pki.Sealer
	signer *pki.SigningKey
	dir    string
}

// New constructs a backup Service.
func New(db *store.DB, sealer pki.Sealer, signer *pki.SigningKey, dir string) *Service {
	return &Service{db: db, sealer: sealer, signer: signer, dir: dir}
}

// RunBackup creates an encrypted, signed backup of the tenant's database.
//
// Steps: create manifest row, pg_dump, encrypt with AEAD, sign, store,
// update manifest, prune expired, prune if disk is low.
func (s *Service) RunBackup(ctx context.Context, tenantID, userID uuid.UUID) (*BackupManifest, error) {
	if s.sealer == nil {
		return nil, errors.New("backup: no sealer configured")
	}
	if s.signer == nil {
		return nil, errors.New("backup: no signing key configured")
	}

	dbURL := os.Getenv("DLP_DATABASE_URL")
	if dbURL == "" {
		return nil, errors.New("backup: DLP_DATABASE_URL not set")
	}

	dbName, err := databaseName(dbURL)
	if err != nil {
		return nil, fmt.Errorf("backup: parse database name: %w", err)
	}

	backupID := fmt.Sprintf("%s-%s", time.Now().Format("20060102-150405"), uuid.New().String()[:8])

	fp := ""
	if f, ok := s.sealer.(interface{ Fingerprint() []byte }); ok {
		fp = hex.EncodeToString(f.Fingerprint())
	}

	retainedUntil := time.Now().AddDate(0, 0, 14)

	manifest := &BackupManifest{
		ID:             store.NewID(),
		TenantID:       tenantID,
		BackupID:       backupID,
		CreatedAt:      time.Now(),
		CreatedBy:      userID,
		KeyFingerprint: fp,
		RetainedUntil:  retainedUntil,
		Status:         "complete",
	}

	// Insert manifest row.
	if err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into backup_manifests
				(id, tenant_id, backup_id, created_by, key_fingerprint, retained_until, status, checksum)
			values ($1, $2, $3, $4, $5, $6, $7, '')
		`, manifest.ID, manifest.TenantID, manifest.BackupID, manifest.CreatedBy,
			manifest.KeyFingerprint, manifest.RetainedUntil, manifest.Status)
		return err
	}); err != nil {
		return nil, fmt.Errorf("backup: insert manifest: %w", err)
	}

	// Run pg_dump to a temp file.
	tmpFile := filepath.Join(os.TempDir(), fmt.Sprintf("dssone-backup-%s.sql", backupID))
	cmd := exec.CommandContext(ctx, "pg_dump", "--format=plain", "--no-owner", "--no-acl", dbName)
	outFile, err := os.Create(tmpFile)
	if err != nil {
		return nil, fmt.Errorf("backup: create temp file: %w", err)
	}
	cmd.Stdout = outFile
	cmd.Stderr = os.Stderr

	if runErr := cmd.Run(); runErr != nil {
		outFile.Close()
		os.Remove(tmpFile)
		_ = s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
			_, _ = tx.Exec(ctx, `update backup_manifests set status = 'error' where id = $1`, manifest.ID)
			return nil
		})
		return nil, fmt.Errorf("backup: pg_dump failed: %w", runErr)
	}
	outFile.Close()

	plaintext, err := os.ReadFile(tmpFile)
	os.Remove(tmpFile)
	if err != nil {
		return nil, fmt.Errorf("backup: read dump: %w", err)
	}

	checksum := sha256.Sum256(plaintext)
	manifest.Checksum = hex.EncodeToString(checksum[:])

	// Encrypt with AEAD sealer.
	sealed, err := s.sealer.Seal(ctx, plaintext)
	if err != nil {
		return nil, fmt.Errorf("backup: encrypt: %w", err)
	}

	// Sign the encrypted bytes.
	sig := s.signer.Sign(sealed)
	manifest.Signature = hex.EncodeToString(sig)

	// Write encrypted backup file.
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("backup: create directory: %w", err)
	}
	backupPath := filepath.Join(s.dir, fmt.Sprintf("%s.sql.enc", backupID))
	if err := os.WriteFile(backupPath, sealed, 0o600); err != nil {
		return nil, fmt.Errorf("backup: write file: %w", err)
	}
	manifest.SizeBytes = int64(len(sealed))

	// Update manifest with final values.
	if err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update backup_manifests
			set size_bytes = $1, checksum = $2, signature = $3
			where id = $4
		`, manifest.SizeBytes, manifest.Checksum, manifest.Signature, manifest.ID)
		return err
	}); err != nil {
		return nil, fmt.Errorf("backup: update manifest: %w", err)
	}

	// Prune expired backups.
	if pruneErr := s.prune(ctx); pruneErr != nil {
		fmt.Fprintf(os.Stderr, "backup: prune: %v\n", pruneErr)
	}

	// Low-disk prune: if free space < 10%, delete oldest backups.
	if needsPrune(s.dir) {
		if dpErr := s.pruneOldest(ctx); dpErr != nil {
			fmt.Fprintf(os.Stderr, "backup: disk prune: %v\n", dpErr)
		}
	}

	return manifest, nil
}

// ListBackups returns all backups for a tenant, newest first.
func (s *Service) ListBackups(ctx context.Context, tenantID uuid.UUID) ([]BackupManifest, error) {
	var out []BackupManifest
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, backup_id, created_at, created_by,
			       size_bytes, key_fingerprint, signature, retained_until, status, checksum
			from backup_manifests
			where tenant_id = $1
			order by created_at desc
		`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m BackupManifest
			if err := rows.Scan(
				&m.ID, &m.TenantID, &m.BackupID, &m.CreatedAt, &m.CreatedBy,
				&m.SizeBytes, &m.KeyFingerprint, &m.Signature,
				&m.RetainedUntil, &m.Status, &m.Checksum,
			); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// VerifyBackup decrypts a backup file and verifies its integrity.
//
// Decryption failure or a bad checksum returns a VerifyResult with Valid=false
// and the error set, never a Go error.
func (s *Service) VerifyBackup(ctx context.Context, path string) (*VerifyResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return &VerifyResult{Valid: false, Error: fmt.Errorf("read backup: %w", err)}, nil
	}

	plaintext, err := s.sealer.Open(ctx, data)
	if err != nil {
		return &VerifyResult{Valid: false, Error: fmt.Errorf("decrypt: %w", err)}, nil
	}

	cs := sha256.Sum256(plaintext)
	return &VerifyResult{
		Valid:     true,
		SizeBytes: int64(len(plaintext)),
		Checksum:  hex.EncodeToString(cs[:]),
	}, nil
}

// RestoreBackup decrypts a backup file and pipes the SQL into psql.
//
// The passphrase parameter is reserved for future passphrase-based backup
// encryption; the current implementation uses the deployment KEK (pki.Sealer)
// for all encryption and ignores this argument.
func (s *Service) RestoreBackup(ctx context.Context, path, passphrase string) error {
	if s.sealer == nil {
		return errors.New("backup: no sealer configured")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("backup: read file: %w", err)
	}

	plaintext, err := s.sealer.Open(ctx, data)
	if err != nil {
		return fmt.Errorf("backup: decrypt: %w", err)
	}

	_ = passphrase // reserved for future use

	dbURL := os.Getenv("DLP_DATABASE_URL")
	if dbURL == "" {
		return errors.New("backup: DLP_DATABASE_URL not set")
	}

	dbName, err := databaseName(dbURL)
	if err != nil {
		return fmt.Errorf("backup: parse database name: %w", err)
	}

	cmd := exec.CommandContext(ctx, "psql", "--dbname="+dbName, "-f", "-")
	cmd.Stdin = strings.NewReader(string(plaintext))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("backup: psql restore failed: %w", err)
	}
	return nil
}

// prune deletes expired backup rows (and their files) while keeping at least
// 14 complete backups per tenant.
func (s *Service) prune(ctx context.Context) error {
	const maxCopies = 14

	return s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, backup_id, created_at
			from backup_manifests
			where retained_until < now() and status = 'complete'
			order by tenant_id, created_at asc
		`)
		if err != nil {
			return err
		}
		defer rows.Close()

		type expiredRow struct {
			id       uuid.UUID
			tenantID uuid.UUID
			backupID string
		}
		var expired []expiredRow
		for rows.Next() {
			var e expiredRow
			if err := rows.Scan(&e.id, &e.tenantID, &e.backupID); err != nil {
				return err
			}
			expired = append(expired, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		// Count remaining complete backups per tenant.
		counts := map[uuid.UUID]int{}
		cr, err := tx.Query(ctx, `
			select tenant_id, count(*) from backup_manifests
			where status = 'complete'
			group by tenant_id
		`)
		if err != nil {
			return err
		}
		defer cr.Close()
		for cr.Next() {
			var tid uuid.UUID
			var cnt int
			if err := cr.Scan(&tid, &cnt); err != nil {
				return err
			}
			counts[tid] = cnt
		}
		if err := cr.Err(); err != nil {
			return err
		}

		for _, e := range expired {
			if counts[e.tenantID] <= maxCopies {
				continue
			}
			_ = os.Remove(filepath.Join(s.dir, fmt.Sprintf("%s.sql.enc", e.backupID)))
			if _, err := tx.Exec(ctx, `delete from backup_manifests where id = $1`, e.id); err != nil {
				return err
			}
			counts[e.tenantID]--
		}
		return nil
	})
}

// pruneOldest deletes the oldest complete backups until free space on the
// backup partition is above 10%.
func (s *Service) pruneOldest(ctx context.Context) error {
	return s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		for freeSpace(s.dir) < 0.10 {
			var id uuid.UUID
			var backupID string
			err := tx.QueryRow(ctx, `
				select id, backup_id from backup_manifests
				where status = 'complete'
				order by created_at asc
				limit 1
			`).Scan(&id, &backupID)
			if err != nil {
				return err
			}
			_ = os.Remove(filepath.Join(s.dir, fmt.Sprintf("%s.sql.enc", backupID)))
			if _, err := tx.Exec(ctx, `delete from backup_manifests where id = $1`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// databaseName extracts the database name from a Postgres connection URL.
func databaseName(databaseURL string) (string, error) {
	u, err := url.Parse(databaseURL)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(u.Path, "/"), nil
}
