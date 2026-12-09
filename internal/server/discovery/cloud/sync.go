package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/discovery"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// SyncResult is one source read's outcome.
type SyncResult struct {
	Read            int `json:"read"`
	NewWithoutAgent int `json:"new_without_agent"`
}

// Sync reads one connected source and stores what it named, replacing the
// source's earlier list. A failed read is recorded on the connection and
// leaves the stored machines as they were.
func Sync(ctx context.Context, db *store.DB, sealer pki.Sealer, notifier *notify.Service, rd *Reader, tenantID uuid.UUID, kind string) (SyncResult, error) {
	src, sealed, err := db.DiscoverySourceSecret(ctx, tenantID, kind)
	if err != nil {
		return SyncResult{}, err
	}
	var cfg Config
	if err := json.Unmarshal(src.Config, &cfg); err != nil {
		return SyncResult{}, fmt.Errorf("cloud: stored %s settings are unreadable: %w", kind, err)
	}
	secret, err := sealer.Open(ctx, sealed)
	if err != nil {
		return SyncResult{}, err
	}
	if rd == nil {
		rd = &Reader{}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	assets, err := rd.Read(ctx, kind, cfg, secret)
	now := time.Now().UTC()
	if err != nil {
		_ = db.NoteDiscoveryRead(context.WithoutCancel(ctx), tenantID, kind, src.ConnectedAt, now, 0, readError(err))
		return SyncResult{}, err
	}
	added, err := discovery.Record(ctx, db, notifier, tenantID, kind, assets, true, now)
	if err != nil {
		return SyncResult{}, err
	}
	if err := db.NoteDiscoveryRead(ctx, tenantID, kind, src.ConnectedAt, now, len(assets), ""); err != nil {
		return SyncResult{}, err
	}
	return SyncResult{Read: len(assets), NewWithoutAgent: len(added)}, nil
}

// readError is what a failed read records: this package's own messages,
// which name the provider and the status, or a generic line.
func readError(err error) string {
	if msg := err.Error(); strings.HasPrefix(msg, "cloud: ") {
		return strings.TrimPrefix(msg, "cloud: ")
	}
	return "the read failed"
}
