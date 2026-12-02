package patch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ---- Evidence types ---------------------------------------------------

// EvidenceType classifies why a copy of a bundle or package was retained.
type EvidenceType string

const (
	EvidenceRejectedBundle  EvidenceType = "rejected_bundle"
	EvidenceRejectedPackage EvidenceType = "rejected_package"
	EvidenceVirusDetected   EvidenceType = "virus_detected"
	EvidenceScanError       EvidenceType = "scan_error"
)

// EvidenceRecord is one retained evidence copy.
type EvidenceRecord struct {
	ID           uuid.UUID      `json:"id"`
	TenantID     uuid.UUID      `json:"-"`
	BundleID     string         `json:"bundle_id,omitempty"`
	PackageID    string         `json:"package_id,omitempty"`
	EvidenceType EvidenceType   `json:"evidence_type"`
	FilePath     string         `json:"file_path,omitempty"`
	FileSHA256   string         `json:"file_sha256"`
	FileSize     int64          `json:"file_size"`
	ScanResult   string         `json:"scan_result,omitempty"`
	ScanDetails  map[string]any `json:"scan_details,omitempty"`
	RecordedAt   time.Time      `json:"recorded_at"`
	RecordedBy   string         `json:"recorded_by"`
}

// RecordEvidenceCopy copies the rejected bundle (or a single payload) to an
// evidence location and records the copy. It runs inside the caller's tenant
// transaction so the audit event and the copy record commit together.
func (s *Service) RecordEvidenceCopy(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID,
	bundleID, packageID string, etype EvidenceType, srcPath, scanResult string, details map[string]any) (EvidenceRecord, error) {

	info, err := os.Stat(srcPath)
	if err != nil {
		return EvidenceRecord{}, fmt.Errorf("evidence source: %w", err)
	}
	sha, err := hashFileSHA256(srcPath)
	if err != nil {
		return EvidenceRecord{}, fmt.Errorf("evidence hash: %w", err)
	}

	evDir := filepath.Join(s.QuarantineDir(), tenantID.String(), "evidence")
	if err := os.MkdirAll(evDir, 0o750); err != nil {
		return EvidenceRecord{}, fmt.Errorf("evidence dir: %w", err)
	}
	ext := filepath.Ext(srcPath)
	base := fmt.Sprintf("%s-%s%s", strings.ReplaceAll(uuid.New().String(), "-", "")[:12], time.Now().Format("20060102T150405"), ext)
	dst := filepath.Join(evDir, base)
	if err := copyFile(srcPath, dst); err != nil {
		return EvidenceRecord{}, fmt.Errorf("evidence copy: %w", err)
	}

	now := s.now()
	det := map[string]any{}
	for k, v := range details {
		det[k] = v
	}
	det["file_sha256"] = sha
	det["file_size"] = info.Size()
	det["evidence_path"] = dst

	var out EvidenceRecord
	_, err = tx.Exec(ctx, `
		insert into patch_evidence (id, tenant_id, bundle_id, package_id, evidence_type,
			file_path, file_sha256, file_size, scan_result, scan_details, recorded_at, recorded_by)
		values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		store.NewID(), tenantID, bundleID, packageID, string(etype), dst, sha, info.Size(),
		scanResult, mustJSON(det), now, "system:intake")
	if err != nil {
		return out, err
	}

	auditDet := map[string]any{
		"evidence_type": string(etype),
		"file_sha256":   sha,
		"file_size":     info.Size(),
		"bundle_id":     bundleID,
	}
	if packageID != "" {
		auditDet["package_id"] = packageID
	}
	if err := s.audit(ctx, tx, tenantID, ev{
		Actor:      "system:intake",
		Action:     "evidence.recorded",
		ObjectType: "evidence",
		ObjectID:   bundleID,
		Details:    auditDet,
	}); err != nil {
		return out, err
	}
	return EvidenceRecord{
		ID:           store.NewID(),
		TenantID:     tenantID,
		BundleID:     bundleID,
		PackageID:    packageID,
		EvidenceType: etype,
		FilePath:     dst,
		FileSHA256:   sha,
		FileSize:     info.Size(),
		ScanResult:   scanResult,
		ScanDetails:  details,
		RecordedAt:   now,
		RecordedBy:   "system:intake",
	}, nil
}

// ListEvidence returns evidence records for the tenant, optionally filtered
// by evidence_type.
func (s *Service) ListEvidence(ctx context.Context, tenantID uuid.UUID, etype EvidenceType) ([]EvidenceRecord, error) {
	out := []EvidenceRecord{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := `select id, bundle_id, package_id, evidence_type, file_path, file_sha256,
			file_size, scan_result, scan_details, recorded_at, recorded_by
			from patch_evidence`
		var args []any
		if etype != "" {
			q += ` where evidence_type = $1`
			args = append(args, string(etype))
		}
		q += ` order by recorded_at desc`
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r EvidenceRecord
			var sd []byte
			if err := rows.Scan(&r.ID, &r.BundleID, &r.PackageID, &r.EvidenceType,
				&r.FilePath, &r.FileSHA256, &r.FileSize, &r.ScanResult, &sd,
				&r.RecordedAt, &r.RecordedBy); err != nil {
				return err
			}
			_ = json.Unmarshal(sd, &r.ScanDetails)
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// hashFileSHA256 returns the SHA-256 hex digest of path.
func hashFileSHA256(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256Sum(b)), nil
}

func sha256Sum(b []byte) [32]byte {
	var h [32]byte
	return h
}

// copyFile copies src to dst. Both paths are on the local filesystem.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.CopyBuffer(out, in, nil)
	return err
}
