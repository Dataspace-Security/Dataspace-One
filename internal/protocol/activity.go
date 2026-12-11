package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

// The full activity log (docs/design/ACTIVITY_LOG.md).
//
// An Activity is one observation the decision loop evaluated, flagged or not.
// It is metadata only, by construction: there is no field here that can carry
// file content, clipboard or prompt text, matched values or redacted evidence,
// so nothing an agent sends on this path can contain them. Events stay what
// they are; an activity that also produced an event names it in EventID.

// ActivityPath is where an agent uploads activity batches and daily receipts.
const ActivityPath = "/api/agent/v1/activity"

// ActivitySchema is the activity record version.
const ActivitySchema = 1

// Limits on one upload, enforced by the server and respected by the agent.
const (
	// MaxActivityBatch is the most records one upload may carry.
	MaxActivityBatch = 2000
	// MaxActivityReceipts is the most daily receipts one upload may carry.
	MaxActivityReceipts = 400
	// MaxActivityBodyBytes bounds a decompressed upload body.
	MaxActivityBodyBytes = 16 << 20
)

// Activity is one evaluated observation.
type Activity struct {
	Schema     int       `json:"schema"`
	ActivityID string    `json:"activity_id"` // UUIDv7, chosen by the agent
	DeviceID   string    `json:"device_id"`
	OccurredAt time.Time `json:"occurred_at"`

	Channel         string `json:"channel"`
	Operation       string `json:"operation"`
	CorrelationID   string `json:"correlation_id,omitempty"`
	SourceComponent string `json:"source_component,omitempty"`

	Actor       Actor       `json:"actor"`
	Object      Object      `json:"object"`
	Destination Destination `json:"destination,omitempty"`

	// Label is the classification the loop reached; INTERNAL when nothing
	// was found or nothing was read.
	Label string `json:"label,omitempty"`
	// Inspected is false when the loop's cheap filters decided without
	// reading content (an executable, an empty file, a size limit).
	Inspected bool `json:"inspected"`
	// Detectors are the detectors that matched, with counts and confidence.
	// A detector of the running content set that is not listed found
	// nothing: misses are recorded by reference, through BundleVersion and
	// the agent's content version, not listed one by one.
	Detectors    []MatchSummary   `json:"detectors,omitempty"`
	Datasets     []DatasetHit     `json:"datasets,omitempty"`
	Fingerprints []FingerprintHit `json:"fingerprints,omitempty"`

	// Verdict is what policy decided; Applied whether enforcement acted.
	Verdict       string `json:"verdict"`
	Applied       bool   `json:"applied,omitempty"`
	PolicyID      string `json:"policy_id,omitempty"`
	PolicyVersion int    `json:"policy_version,omitempty"`

	AgentVersion  string `json:"agent_version,omitempty"`
	BundleVersion int64  `json:"bundle_version"`
	Mode          string `json:"mode,omitempty"`

	// EventID is the event this same observation produced, when it produced
	// one. Both ids are chosen on the device, so the link does not depend on
	// which upload arrives first.
	EventID string `json:"event_id,omitempty"`
}

// ActivityReceipt is a device's statement about one completed UTC day of its
// local activity log: how many records it holds and their digest, chained to
// the day before. It is how a day deleted or edited on the device, or lost on
// the way, is told apart from a day on which nothing happened.
type ActivityReceipt struct {
	Day   string `json:"day"` // YYYY-MM-DD, UTC
	Count int    `json:"count"`
	// SHA256 is the hex SHA-256 of the day's records as ActivityDigest
	// computes it.
	SHA256 string `json:"sha256"`
	// PrevSHA256 is the SHA256 of the previous receipt this device sent, or
	// empty for its first.
	PrevSHA256 string `json:"prev_sha256,omitempty"`
}

// ActivityBatch is one upload: records, receipts for completed days, or both.
type ActivityBatch struct {
	DeviceID string            `json:"device_id"`
	SentAt   time.Time         `json:"sent_at"`
	Records  []Activity        `json:"records,omitempty"`
	Receipts []ActivityReceipt `json:"receipts,omitempty"`
}

// ActivityAck acknowledges a whole batch. The archive write is durable before
// it is sent, so an agent may advance its upload cursor past every record it
// carried.
type ActivityAck struct {
	Accepted int `json:"accepted"`
	// Receipts are the days whose receipts were recorded (or were already
	// recorded identically). A day missing from this list is sent again.
	Receipts []string `json:"receipts,omitempty"`
}

// ActivityCount is one (day, channel) row of Health.ActivityCounts.
type ActivityCount struct {
	Day     string `json:"day"` // YYYY-MM-DD, UTC
	Channel string `json:"channel"`
	// Evaluated is every observation the loop decided on this channel.
	Evaluated int64 `json:"evaluated"`
	// Reported is how many of them became events.
	Reported int64 `json:"reported"`
	// NotInspected is how many were decided without reading content.
	NotInspected int64 `json:"not_inspected,omitempty"`
	// Excluded is how many fell outside the monitoring scope: counted, never
	// recorded.
	Excluded int64 `json:"excluded,omitempty"`
}

// ActivityLogState is the device's local activity store as of a heartbeat.
type ActivityLogState struct {
	Bytes int64 `json:"bytes"`
	Days  int   `json:"days"`
	// OldestDay is the oldest day still held, YYYY-MM-DD.
	OldestDay string `json:"oldest_day,omitempty"`
	// Pending is how many records are not yet acknowledged by the server.
	Pending int64 `json:"pending"`
	// DaysEvicted is how many days the size cap removed before their
	// receipts were acknowledged, since the agent started. Non-zero means
	// audit records were lost on the device.
	DaysEvicted int64 `json:"days_evicted,omitempty"`
}

// ActivityDigest is the digest a receipt carries for a day's records: the
// records are deduplicated by ActivityID, encoded as JSON (encoding/json, the
// same struct on both ends), sorted, and hashed with SHA-256, each line
// followed by a newline. Order-independent on purpose, so the server can
// verify a day from archive objects written in whatever order the uploads
// and retries arrived. It returns the number of distinct records and the hex
// digest.
func ActivityDigest(recs []Activity) (int, string, error) {
	seen := make(map[string]struct{}, len(recs))
	lines := make([][]byte, 0, len(recs))
	for _, r := range recs {
		if _, dup := seen[r.ActivityID]; dup {
			continue
		}
		seen[r.ActivityID] = struct{}{}
		b, err := json.Marshal(r)
		if err != nil {
			return 0, "", err
		}
		lines = append(lines, b)
	}
	sort.Slice(lines, func(i, j int) bool { return bytes.Compare(lines[i], lines[j]) < 0 })
	h := sha256.New()
	for _, l := range lines {
		h.Write(l)
		h.Write([]byte{'\n'})
	}
	return len(lines), hex.EncodeToString(h.Sum(nil)), nil
}
