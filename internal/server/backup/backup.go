// Package backup creates, verifies and restores encrypted, signed SQL
// dumps of the deployment database.
//
// Honesty about tenancy (F2): pg_dump cannot filter one workspace out of a
// shared Postgres catalogue. The tenantID on a manifest authorises who may
// request and list the backup; the dump itself is the whole database named by
// DLP_DATABASE_URL. Callers that need a single-tenant extract must use DSAR
// export until a logical per-tenant exporter exists — labelling a whole-DB
// dump as "per-tenant" was the earlier defect.
//
// Safety: dumps are written under the configured directory (default
// /var/backups/dssone) as <backup-id>.sql.enc, encrypted with the deployment
// KEK (pki.Sealer) and signed with the patch bundle-signing key. Temp
// plaintext never lands in the shared OS temp dir. Restore and verify check
// the signature before trusting the bytes, and psql/pg_dump always use the
// full connection URL so ambient PG* settings cannot target another server.
package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// Service manages encrypted, signed backups of the deployment database.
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

// RunBackup creates an encrypted, signed dump of the database named by
// DLP_DATABASE_URL. tenantID is recorded on the manifest for access control
// (who may list this backup); it does not filter the dump to one tenant.
func (s *Service) RunBackup(ctx context.Context, tenantID, userID uuid.UUID) (*BackupManifest, error) {
	if s.sealer == nil {
		return nil, errors.New("backup: no sealer configured")
	}
	if s.signer == nil {
		return nil, errors.New("backup: no signing key configured")
	}

	dbURL := strings.TrimSpace(os.Getenv("DLP_DATABASE_URL"))
	if dbURL == "" {
		return nil, errors.New("backup: DLP_DATABASE_URL not set")
	}
	if _, err := url.Parse(dbURL); err != nil {
		return nil, fmt.Errorf("backup: parse DLP_DATABASE_URL: %w", err)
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

	if err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into backup_manifests
				(id, tenant_id, backup_id, created_by, key_fingerprint, retained_until, status, checksum, signature)
			values ($1, $2, $3, $4, $5, $6, $7, '', '')
		`, manifest.ID, manifest.TenantID, manifest.BackupID, manifest.CreatedBy,
			manifest.KeyFingerprint, manifest.RetainedUntil, manifest.Status)
		return err
	}); err != nil {
		return nil, fmt.Errorf("backup: insert manifest: %w", err)
	}

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("backup: create directory: %w", err)
	}

	// Plaintext temp under the backup dir (0700), never the shared OS temp.
	tmpFile, err := os.CreateTemp(s.dir, "dssone-backup-*.sql")
	if err != nil {
		return nil, fmt.Errorf("backup: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Chmod(0o600)
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	cmd, err := pgCommand(ctx, "pg_dump", dbURL, "--format=plain", "--no-owner", "--no-acl")
	if err != nil {
		_ = tmpFile.Close()
		return nil, err
	}
	cmd.Stdout = tmpFile
	cmd.Stderr = os.Stderr
	if runErr := cmd.Run(); runErr != nil {
		_ = tmpFile.Close()
		_ = s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
			_, _ = tx.Exec(ctx, `update backup_manifests set status = 'error' where id = $1`, manifest.ID)
			return nil
		})
		return nil, fmt.Errorf("backup: pg_dump failed: %w", runErr)
	}
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("backup: close temp: %w", err)
	}

	if err := s.sealFile(ctx, manifest, tmpPath, fmt.Sprintf("%s.sql.enc", backupID)); err != nil {
		return nil, err
	}

	if pruneErr := s.prune(ctx); pruneErr != nil {
		fmt.Fprintf(os.Stderr, "backup: prune: %v\n", pruneErr)
	}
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

// VerifyBackup decrypts a backup, checks its ed25519 signature against the
// deployment signing key, and verifies the plaintext SHA-256 when a matching
// manifest row exists.
func (s *Service) VerifyBackup(ctx context.Context, path string) (*VerifyResult, error) {
	if s.sealer == nil {
		return &VerifyResult{Valid: false, Error: errors.New("no sealer configured")}, nil
	}
	if s.signer == nil {
		return &VerifyResult{Valid: false, Error: errors.New("no signing key configured")}, nil
	}

	sealed, err := os.ReadFile(path)
	if err != nil {
		return &VerifyResult{Valid: false, Error: fmt.Errorf("read backup: %w", err)}, nil
	}

	backupID := backupIDOf(path)
	var wantSig, wantChecksum string
	if s.db != nil {
		_ = s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
			return tx.QueryRow(ctx, `
				select coalesce(signature, ''), coalesce(checksum, '')
				from backup_manifests where backup_id = $1`, backupID,
			).Scan(&wantSig, &wantChecksum)
		})
	}
	// G1: an empty or rebuilt database has no manifest row. Fall back to the
	// signature file written beside the backup. The signature is checked
	// against the signing key below, so the file itself need not be trusted.
	if wantSig == "" {
		if sc, err := readSidecar(path); err == nil {
			wantSig, wantChecksum = sc.Signature, sc.Checksum
		}
	}

	// With no signature anywhere, refuse rather than claim integrity we
	// cannot prove.
	if wantSig == "" {
		return &VerifyResult{Valid: false, Error: errors.New("no signature in manifest or signature file; refuse to verify")}, nil
	}
	sig, decErr := hex.DecodeString(wantSig)
	if decErr != nil || pki.Verify(s.signer.Public, sealed, sig) != nil {
		return &VerifyResult{Valid: false, Error: errors.New("signature does not verify")}, nil
	}

	plaintext, err := s.sealer.Open(ctx, sealed)
	if err != nil {
		return &VerifyResult{Valid: false, Error: fmt.Errorf("decrypt: %w", err)}, nil
	}

	cs := sha256.Sum256(plaintext)
	got := hex.EncodeToString(cs[:])
	if wantChecksum != "" && wantChecksum != got {
		return &VerifyResult{Valid: false, Error: errors.New("checksum mismatch")}, nil
	}
	return &VerifyResult{Valid: true, SizeBytes: int64(len(plaintext)), Checksum: got}, nil
}

// RestoreBackup decrypts a backup after verifying its signature, then pipes
// the SQL into psql using the full DLP_DATABASE_URL. The passphrase argument
// is refused if non-empty: encryption is the deployment KEK only; accepting
// a passphrase that is ignored would pretend a second factor exists.
func (s *Service) RestoreBackup(ctx context.Context, path, passphrase string) error {
	if s.sealer == nil {
		return errors.New("backup: no sealer configured")
	}
	if s.signer == nil {
		return errors.New("backup: no signing key configured")
	}
	if strings.HasSuffix(path, TenantExportSuffix) {
		return errors.New("backup: this is a per-tenant export (CSV per table), not a database dump; it is not restored with -backup-restore")
	}
	if strings.TrimSpace(passphrase) != "" {
		return errors.New("backup: passphrase encryption is not implemented; unset DLP_BACKUP_PASSPHRASE and rely on the deployment KEK")
	}

	dbURL := strings.TrimSpace(os.Getenv("DLP_DATABASE_URL"))
	if dbURL == "" {
		return errors.New("backup: DLP_DATABASE_URL not set")
	}
	if _, err := url.Parse(dbURL); err != nil {
		return fmt.Errorf("backup: parse DLP_DATABASE_URL: %w", err)
	}

	res, err := s.VerifyBackup(ctx, path)
	if err != nil {
		return err
	}
	if res == nil || !res.Valid {
		if res != nil && res.Error != nil {
			return fmt.Errorf("backup: verify failed: %w", res.Error)
		}
		return errors.New("backup: verify failed")
	}

	sealed, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("backup: read file: %w", err)
	}
	plaintext, err := s.sealer.Open(ctx, sealed)
	if err != nil {
		return fmt.Errorf("backup: decrypt: %w", err)
	}

	cmd, err := pgCommand(ctx, "psql", dbURL, "-v", "ON_ERROR_STOP=1", "-f", "-")
	if err != nil {
		return err
	}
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
			if err := rows.Scan(&e.id, &e.tenantID, &e.backupID, new(time.Time)); err != nil {
				return err
			}
			expired = append(expired, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		counts := map[uuid.UUID]int{}
		cr, err := tx.Query(ctx, `
			select tenant_id, count(*) from backup_manifests
			where status = 'complete' and backup_id not like 'tenant-%'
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
			// A per-tenant export is not a restore point: it goes when its
			// retention ends and does not count toward the copies kept, so
			// exports never push a database backup out.
			export := strings.HasPrefix(e.backupID, "tenant-")
			if !export && counts[e.tenantID] <= maxCopies {
				continue
			}
			s.removeFiles(e.backupID)
			if _, err := tx.Exec(ctx, `delete from backup_manifests where id = $1`, e.id); err != nil {
				return err
			}
			if !export {
				counts[e.tenantID]--
			}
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
			s.removeFiles(backupID)
			if _, err := tx.Exec(ctx, `delete from backup_manifests where id = $1`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// sidecarSuffix names the signature file written beside each backup.
const sidecarSuffix = ".sig.json"

type sidecar struct {
	Signature string `json:"signature"`
	Checksum  string `json:"checksum"`
}

func writeSidecar(backupPath, sig, checksum string) error {
	b, err := json.Marshal(sidecar{Signature: sig, Checksum: checksum})
	if err != nil {
		return err
	}
	return os.WriteFile(backupPath+sidecarSuffix, b, 0o600)
}

func readSidecar(backupPath string) (sidecar, error) {
	var sc sidecar
	b, err := os.ReadFile(backupPath + sidecarSuffix)
	if err != nil {
		return sc, err
	}
	err = json.Unmarshal(b, &sc)
	return sc, err
}

// pgCommand runs a Postgres client tool against the full connection URL with
// the password moved into PGPASSWORD, so it does not appear in process
// arguments (G4). The rest of the URL still pins host, port and database.
func pgCommand(ctx context.Context, tool, dbURL string, args ...string) (*exec.Cmd, error) {
	u, err := url.Parse(dbURL)
	if err != nil {
		return nil, fmt.Errorf("backup: parse DLP_DATABASE_URL: %w", err)
	}
	env := os.Environ()
	if u.User != nil {
		if pw, ok := u.User.Password(); ok {
			env = append(env, "PGPASSWORD="+pw)
			u.User = url.User(u.User.Username())
		}
	}
	q := u.Query()
	if pw := q.Get("password"); pw != "" {
		env = append(env, "PGPASSWORD="+pw)
		q.Del("password")
		u.RawQuery = q.Encode()
	}
	cmd := exec.CommandContext(ctx, tool, append([]string{"--dbname=" + u.String()}, args...)...) // #nosec G702 G204 -- tool and database URL are the operator's own configuration
	cmd.Env = env
	return cmd, nil
}

// sealFile encrypts and signs the plaintext at tmpPath into s.dir/name, writes
// the signature sidecar, and records size, checksum and signature on the
// manifest row.
func (s *Service) sealFile(ctx context.Context, manifest *BackupManifest, tmpPath, name string) error {
	plaintext, err := os.ReadFile(tmpPath)
	if err != nil {
		return fmt.Errorf("backup: read dump: %w", err)
	}
	_ = os.Remove(tmpPath)

	checksum := sha256.Sum256(plaintext)
	manifest.Checksum = hex.EncodeToString(checksum[:])

	sealed, err := s.sealer.Seal(ctx, plaintext)
	if err != nil {
		return fmt.Errorf("backup: encrypt: %w", err)
	}

	sig := s.signer.Sign(sealed)
	manifest.Signature = hex.EncodeToString(sig)

	backupPath := filepath.Join(s.dir, name)
	if err := os.WriteFile(backupPath, sealed, 0o600); err != nil { // #nosec G703 -- the operator's configured backup path
		return fmt.Errorf("backup: write file: %w", err)
	}
	// G1: the signature and checksum also live beside the file, so a restore
	// into an empty database (disaster recovery) can still verify it.
	if err := writeSidecar(backupPath, manifest.Signature, manifest.Checksum); err != nil {
		return fmt.Errorf("backup: write signature file: %w", err)
	}
	manifest.SizeBytes = int64(len(sealed))

	if err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update backup_manifests
			set size_bytes = $1, checksum = $2, signature = $3
			where id = $4
		`, manifest.SizeBytes, manifest.Checksum, manifest.Signature, manifest.ID)
		return err
	}); err != nil {
		return fmt.Errorf("backup: update manifest: %w", err)
	}
	return nil
}
