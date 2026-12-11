package discovery

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// JournalHealth describes the reliability state of an OS filesystem change journal.
type JournalHealth string

const (
	JournalHealthy             JournalHealth = "healthy"
	JournalStarting            JournalHealth = "starting"
	JournalCheckpointRecovered JournalHealth = "checkpoint_recovered"
	JournalEventsLost          JournalHealth = "events_lost"
	JournalOverflowDetected    JournalHealth = "overflow_detected"
	JournalUnsupportedFS       JournalHealth = "unsupported_fs"
	JournalPermissionDenied    JournalHealth = "permission_denied"
	JournalReconcileRequired   JournalHealth = "reconciliation_required"
	JournalReconciling         JournalHealth = "reconciliation_in_progress"
)

// FileChangeOp identifies the type of filesystem change observed by a journal.
type FileChangeOp string

const (
	ChangeCreate FileChangeOp = "create"
	ChangeModify FileChangeOp = "modify"
	ChangeRename FileChangeOp = "rename"
	ChangeDelete FileChangeOp = "delete"
)

// FileChange is a single normalized event emitted by a ChangeJournal.
type FileChange struct {
	Path      string       `json:"path"`
	OldPath   string       `json:"old_path,omitempty"`
	Op        FileChangeOp `json:"op"`
	Timestamp time.Time    `json:"timestamp"`
}

// JournalCheckpoint captures a resumable OS journal cursor.
type JournalCheckpoint struct {
	Platform   string    `json:"platform"`
	Cursor     string    `json:"cursor"`
	RecordedAt time.Time `json:"recorded_at"`
}

// ChangeJournal abstracts OS-specific incremental change feeds (USN Journal,
// FSEvents, fanotify) with explicit health and reconciliation signaling.
type ChangeJournal interface {
	Start(ctx context.Context) error
	Events() <-chan FileChange
	Checkpoint() JournalCheckpoint
	Resume(checkpoint JournalCheckpoint) error
	Health() JournalHealth
}

// NeedsReconciliation reports whether journal health requires a full filesystem walk.
func NeedsReconciliation(h JournalHealth) bool {
	switch h {
	case JournalEventsLost, JournalOverflowDetected, JournalUnsupportedFS,
		JournalPermissionDenied, JournalReconcileRequired:
		return true
	default:
		return false
	}
}

// CoverageMetrics separates DAR coverage into three honest dimensions so
// uninspected/encrypted files never inflate inspection coverage.
type CoverageMetrics struct {
	ExpectedLocations   int `json:"expected_locations"`
	DiscoveredLocations int `json:"discovered_locations"`
	TotalDiscovered     int `json:"total_discovered"`
	EligibleFiles       int `json:"eligible_files"`
	FullyInspected      int `json:"fully_inspected"`
	PartiallyInspected  int `json:"partially_inspected"`
	Encrypted           int `json:"encrypted"`
	Unsupported         int `json:"unsupported"`
	Failed              int `json:"failed"`
	Skipped             int `json:"skipped"`
	RequiredUnits       int `json:"required_units"`
	InspectedUnits      int `json:"inspected_units"`
}

// DiscoveryPercent returns percentage of expected storage locations discovered.
func (m CoverageMetrics) DiscoveryPercent() float64 {
	if m.ExpectedLocations <= 0 {
		return 0
	}
	return float64(m.DiscoveredLocations) * 100 / float64(m.ExpectedLocations)
}

// InspectionPercent returns percentage of eligible discovered files fully inspected.
func (m CoverageMetrics) InspectionPercent() float64 {
	if m.EligibleFiles <= 0 {
		return 0
	}
	return float64(m.FullyInspected) * 100 / float64(m.EligibleFiles)
}

// ContentPercent returns percentage of required pages/images successfully inspected.
func (m CoverageMetrics) ContentPercent() float64 {
	if m.RequiredUnits <= 0 {
		return 0
	}
	return float64(m.InspectedUnits) * 100 / float64(m.RequiredUnits)
}

// DSPMMetadata holds security posture attributes collected independently of
// content inspection (so encrypted or oversized files still report posture).
type DSPMMetadata struct {
	Path           string    `json:"path"`
	Permissions    string    `json:"permissions"`
	WorldReadable  bool      `json:"world_readable"`
	StorageTier    string    `json:"storage_tier"`
	SizeBytes      int64     `json:"size_bytes"`
	ModifiedAt     time.Time `json:"modified_at"`
	CollectedAt    time.Time `json:"collected_at"`
}

// CollectDSPMMetadata gathers posture metadata using stat only (no content read).
func CollectDSPMMetadata(path string) (DSPMMetadata, error) {
	info, err := os.Stat(path)
	if err != nil {
		return DSPMMetadata{}, err
	}
	mode := info.Mode().Perm()
	return DSPMMetadata{
		Path:          path,
		Permissions:   mode.String(),
		WorldReadable: mode&0o004 != 0,
		StorageTier:   classifyStorageTier(path),
		SizeBytes:     info.Size(),
		ModifiedAt:    info.ModTime().UTC(),
		CollectedAt:   time.Now().UTC(),
	}, nil
}

func classifyStorageTier(path string) string {
	lower := strings.ToLower(filepath.ToSlash(path))
	switch {
	case strings.Contains(lower, "/onedrive"), strings.Contains(lower, "/google drive"), strings.Contains(lower, "/dropbox"):
		return "cloud-sync"
	case strings.HasPrefix(lower, "/media/"), strings.HasPrefix(lower, "/volumes/"):
		return "removable-or-external"
	default:
		return "local-disk"
	}
}

// PolicyAwareIndexValid reports whether a cached scan index entry remains valid
// for the active policy version.
func PolicyAwareIndexValid(storedPolicyVersion, currentPolicyVersion string) bool {
	if currentPolicyVersion == "" {
		return true
	}
	return storedPolicyVersion == currentPolicyVersion
}
