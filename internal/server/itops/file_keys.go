package itops

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync"

	"github.com/dataspace-security/dssone/internal/filecrypt"
	"github.com/google/uuid"
)

var fileKeyMu sync.Mutex

// FileKeys returns the workspace's file keys, opened, current first,
// creating the first one when there is none. Devices get them to encrypt
// (the current one) and to open files (all of them); the console uses them
// for an owner's recovery.
func (s *Service) FileKeys(ctx context.Context, tenantID uuid.UUID) ([]filecrypt.Key, error) {
	if !s.Ready() {
		return nil, ErrNotConfigured
	}
	rows, err := s.db.FileKeys(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		fileKeyMu.Lock()
		rows, err = s.db.FileKeys(ctx, tenantID)
		if err == nil && len(rows) == 0 {
			_, err = s.RotateFileKey(ctx, tenantID, "system")
			if err == nil {
				rows, err = s.db.FileKeys(ctx, tenantID)
			}
		}
		fileKeyMu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	out := make([]filecrypt.Key, 0, len(rows))
	for _, r := range rows {
		k, err := s.sealer.Open(ctx, r.Sealed)
		if err != nil {
			return nil, fmt.Errorf("itops: open file key %s: %w", r.ID, err)
		}
		out = append(out, filecrypt.Key{ID: r.ID.String(), Key: k})
	}
	return out, nil
}

// RotateFileKey makes a new current key. Files encrypted under older keys
// still open: devices keep every key.
func (s *Service) RotateFileKey(ctx context.Context, tenantID uuid.UUID, by string) (string, error) {
	if !s.Ready() {
		return "", ErrNotConfigured
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return "", err
	}
	sealed, err := s.sealer.Seal(ctx, k)
	if err != nil {
		return "", err
	}
	row, err := s.db.AddFileKey(ctx, tenantID, sealed, by)
	if err != nil {
		return "", err
	}
	return row.ID.String(), nil
}
