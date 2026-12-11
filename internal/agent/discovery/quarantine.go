package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// QuarantineRecord preserves original file metadata for reversible remediation.
type QuarantineRecord struct {
	ID            string      `json:"id"`
	OriginalPath  string      `json:"original_path"`
	VaultPath     string      `json:"vault_path"`
	OriginalHash  string      `json:"original_hash"`
	Mode          os.FileMode `json:"mode"`
	SizeBytes     int64       `json:"size_bytes"`
	PolicyVersion string      `json:"policy_version"`
	Reason        string      `json:"reason"`
	QuarantinedAt time.Time   `json:"quarantined_at"`
}

// QuarantineVault provides transactional, hash-verified quarantine and restore.
type QuarantineVault struct {
	Root string
}

// StageAndQuarantine copies the file to a vault staging location, verifies its
// SHA-256 hash, persists its metadata record, and removes the original only after
// verification succeeds.
func (v *QuarantineVault) StageAndQuarantine(srcPath, policyVersion, reason string) (QuarantineRecord, error) {
	if v == nil || v.Root == "" {
		return QuarantineRecord{}, errors.New("quarantine vault root not configured")
	}
	if err := os.MkdirAll(v.Root, 0o700); err != nil {
		return QuarantineRecord{}, err
	}
	info, err := os.Lstat(srcPath)
	if err != nil {
		return QuarantineRecord{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return QuarantineRecord{}, errors.New("refusing to quarantine symlink")
	}

	srcHash, err := fileSHA256(srcPath)
	if err != nil {
		return QuarantineRecord{}, err
	}

	id := srcHash[:16]
	metaPath := filepath.Join(v.Root, id+".json")
	vaultPath := filepath.Join(v.Root, id+".blob")

	// Idempotent check: if already quarantined with matching original path & hash, return existing record.
	if raw, err := os.ReadFile(metaPath); err == nil {
		var existing QuarantineRecord
		if json.Unmarshal(raw, &existing) == nil && existing.OriginalHash == srcHash && existing.OriginalPath == srcPath {
			return existing, nil
		}
	}

	stagePath := vaultPath + ".staging"
	if err := copyFile(srcPath, stagePath, 0o600); err != nil {
		_ = os.Remove(stagePath)
		return QuarantineRecord{}, err
	}
	stageHash, err := fileSHA256(stagePath)
	if err != nil || stageHash != srcHash {
		_ = os.Remove(stagePath)
		return QuarantineRecord{}, fmt.Errorf("staging hash verification failed: %w", err)
	}
	if err := os.Rename(stagePath, vaultPath); err != nil {
		_ = os.Remove(stagePath)
		return QuarantineRecord{}, err
	}

	rec := QuarantineRecord{
		ID:            id,
		OriginalPath:  srcPath,
		VaultPath:     vaultPath,
		OriginalHash:  srcHash,
		Mode:          info.Mode().Perm(),
		SizeBytes:     info.Size(),
		PolicyVersion: policyVersion,
		Reason:        reason,
		QuarantinedAt: time.Now().UTC(),
	}
	recBytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		_ = os.Remove(vaultPath)
		return QuarantineRecord{}, err
	}
	if err := os.WriteFile(metaPath, recBytes, 0o600); err != nil {
		_ = os.Remove(vaultPath)
		return QuarantineRecord{}, err
	}
	if err := os.Remove(srcPath); err != nil {
		// Roll back metadata/blob if original cannot be removed so state stays consistent.
		_ = os.Remove(metaPath)
		_ = os.Remove(vaultPath)
		return QuarantineRecord{}, err
	}
	return rec, nil
}

// Restore returns a quarantined file to its original path with hash and mode verification.
func (v *QuarantineVault) Restore(rec QuarantineRecord) error {
	if rec.VaultPath == "" || rec.OriginalPath == "" {
		return errors.New("invalid quarantine record")
	}
	if _, err := os.Stat(rec.OriginalPath); err == nil {
		return fmt.Errorf("restore destination already exists: %s", rec.OriginalPath)
	}
	blobHash, err := fileSHA256(rec.VaultPath)
	if err != nil {
		return err
	}
	if blobHash != rec.OriginalHash {
		return errors.New("quarantine blob integrity check failed")
	}
	if err := os.MkdirAll(filepath.Dir(rec.OriginalPath), 0o755); err != nil {
		return err
	}
	if err := copyFile(rec.VaultPath, rec.OriginalPath, rec.Mode); err != nil {
		return err
	}
	restoredHash, err := fileSHA256(rec.OriginalPath)
	if err != nil || restoredHash != rec.OriginalHash {
		_ = os.Remove(rec.OriginalPath)
		return errors.New("restored file hash verification failed")
	}
	_ = os.Remove(rec.VaultPath)
	_ = os.Remove(filepath.Join(v.Root, rec.ID+".json"))
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
