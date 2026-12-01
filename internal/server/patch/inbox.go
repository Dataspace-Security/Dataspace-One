package patch

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acqstatus"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// InboxSummary counts files handled in one inbox scan.
type InboxSummary struct {
	Processed int `json:"processed"`
	Rejected  int `json:"rejected"`
}

// ProcessInboxDir ingests .pmb bundles, .status.json reports, and .intel.json
// snapshots dropped into dir (G-32), moving processed files into processed/ or rejected/.
func (s *Service) ProcessInboxDir(ctx context.Context, tenantID uuid.UUID, dir string) (InboxSummary, error) {
	var sum InboxSummary
	if strings.TrimSpace(dir) == "" {
		return sum, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return sum, nil
		}
		return sum, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		if err := ctx.Err(); err != nil {
			return sum, err
		}
		full := filepath.Join(dir, e.Name())
		ok := false
		lower := strings.ToLower(e.Name())
		switch {
		case strings.HasSuffix(lower, ".pmb"):
			if s.rateLimiter != nil && !s.rateLimiter.Allow(ctx, tenantID) {
				s.emitAlert(ctx, tenantID, "patch.inbox_rate_limit",
					"Patch drop-directory intake rate limit reached",
					"Skipped "+e.Name()+" due to configured intake rate limit.",
					"/patches/imports")
				continue
			}
			b, err := s.IntakeFile(ctx, tenantID, full, IntakeOptions{
				Filename: e.Name(),
				Actor:    "inbox-watcher",
				Adapter:  "drop-directory",
			})
			ok = err == nil && b.State == "validated"
		case strings.HasSuffix(lower, acqstatus.FileSuffix):
			raw, err := os.ReadFile(full)
			if err == nil {
				_, ingErr := s.IngestAcquisitionStatus(ctx, tenantID, "inbox-watcher", raw)
				ok = ingErr == nil
			}
		case strings.HasSuffix(lower, ".intel.json"):
			raw, err := os.ReadFile(full)
			if err == nil {
				var snap IntelSnapshot
				if json.Unmarshal(raw, &snap) == nil && len(snap.Windows)+len(snap.Apps)+len(snap.Resolved) > 0 {
					snap.ImportedBy = "inbox-watcher"
					_, impErr := s.RecordIntelSnapshot(ctx, tenantID, snap)
					ok = impErr == nil
				}
			}
		default:
			continue
		}
		destFolder := "processed"
		if ok {
			sum.Processed++
		} else {
			sum.Rejected++
			destFolder = "rejected"
		}
		destDir := filepath.Join(dir, destFolder)
		_ = os.MkdirAll(destDir, 0o750)
		_ = os.Rename(full, filepath.Join(destDir, e.Name()))
	}
	return sum, nil
}

// RunInboxWatcher polls dir (and optional <tenant-uuid>/ subdirectories) on every interval.
func (s *Service) RunInboxWatcher(ctx context.Context, dir string, every time.Duration) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	if every <= 0 {
		every = 15 * time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		s.sweepInboxDir(ctx, dir)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) sweepInboxDir(ctx context.Context, dir string) {
	var defaultTenant uuid.UUID
	_ = s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select id from tenants order by created_at asc limit 1`).Scan(&defaultTenant)
	})
	if defaultTenant != uuid.Nil {
		if _, err := s.ProcessInboxDir(ctx, defaultTenant, dir); err != nil {
			slog.Warn("patch inbox watcher failed", "dir", dir, "err", err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		tid, err := uuid.Parse(e.Name())
		if err != nil {
			continue
		}
		if _, err := s.ProcessInboxDir(ctx, tid, filepath.Join(dir, e.Name())); err != nil {
			slog.Warn("patch tenant inbox watcher failed", "tenant", tid, "err", err)
		}
	}
}
