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
	// Groups and Memberships are the directory groups synced (Entra, LDAP
	// with sync_groups on); GroupError why that part failed, when it did.
	Groups      int    `json:"groups,omitempty"`
	Memberships int    `json:"memberships,omitempty"`
	GroupError  string `json:"group_error,omitempty"`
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
	res := SyncResult{Read: len(assets), NewWithoutAgent: len(added)}
	note := ""
	// Directory sync: groups for policy scoping, from the same connection.
	// A failure here does not undo the machine read; it is recorded on the
	// connection and the groups already stored stay as they were.
	if cfg.SyncGroups && (kind == KindEntra || kind == KindLDAP) {
		groups, gerr := rd.ReadGroups(ctx, kind, cfg, secret)
		if gerr != nil {
			res.GroupError = readError(gerr)
			note = "groups: " + res.GroupError
		} else {
			in := make([]store.SyncedGroup, 0, len(groups))
			for _, g := range groups {
				in = append(in, store.SyncedGroup{ExternalID: g.ExternalID, Name: g.Name, Members: g.Members})
			}
			n, m, err := db.ReplaceSyncedGroups(ctx, tenantID, kind, in, now)
			if err != nil {
				return SyncResult{}, err
			}
			res.Groups, res.Memberships = n, m
		}
	}
	if err := db.NoteDiscoveryRead(ctx, tenantID, kind, src.ConnectedAt, now, len(assets), note); err != nil {
		return SyncResult{}, err
	}
	return res, nil
}

// readError is what a failed read records: this package's own messages,
// which name the provider and the status, or a generic line.
func readError(err error) string {
	if msg := err.Error(); strings.HasPrefix(msg, "cloud: ") {
		return strings.TrimPrefix(msg, "cloud: ")
	}
	return "the read failed"
}
