// Package lake is the optional, off-by-default cold tier for events.
//
// # What it is
//
// Postgres stays the authority for events that matter (incidents, the console's
// event pages, SIEM cursors). The lake is a second, cheaper copy of the raw
// event stream: gzip-compressed NDJSON objects, partitioned by tenant and hour,
// in the same object store that holds evidence and reports (internal/objstore).
// A tenant-scoped query and export API reads them back, and a lake-specific
// retention window (retention_settings.lake_days) expires them.
//
// Two modes, chosen by the operator (-lake-mode):
//
//	mirror  every validated event is also written to the lake, best effort.
//	        Postgres is unchanged and remains authoritative; an object-store
//	        outage costs lake records (counted), never ingest.
//	tiered  events that do not open an incident (allow/log verdicts) go ONLY to
//	        the lake, and the batch is not acknowledged until they are durably
//	        written, so an outage makes the agent retry instead of losing data.
//	        Incident-worthy events still go to Postgres, and to the lake.
//
// # What a lake record contains
//
// The validated protocol event plus tenant_id, device_id and received_at. Never
// the evidence bytes: evidence has its own, shorter retention and its own
// handling, and a cold copy that outlived it would defeat that.
//
// # Isolation
//
// Object storage has no row-level security, so isolation is the key layout
// (tenant=<uuid> is the first partition after the version) plus a second check
// in the reader that drops any record whose tenant_id is not the caller's. A
// planted or misfiled line therefore cannot cross tenants.
//
// # The search seam
//
// Source (reader.go) is the interface a search engine would implement. No
// search engine is wired and none is shipped; ObjectScanner is the only
// implementation, and it is a bounded scan, not an index.
package lake

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Lake modes, the values of -lake-mode.
const (
	ModeMirror = "mirror"
	ModeTiered = "tiered"
)

// ContentType is the object content type. The objects are gzip-compressed, so
// the extension says so and readers must gunzip; the type names the payload.
const ContentType = "application/x-ndjson"

// Codec names the on-disk encoding of the current layout. It is part of the
// "v1" in the key and documented here so that a future zstd or Parquet writer
// adds a new key version (lake/v2/...) rather than changing what v1 means: a
// reader that lists v1 must be able to trust every object under it.
const Codec = "ndjson+gzip"

// keyRoot is the version prefix of every lake object.
const keyRoot = "lake/v1/"

// Record is one stored line.
//
// Field names are the JSON schema of the lake and are therefore a compatibility
// surface: add fields, never rename or retype one within v1.
type Record struct {
	TenantID   uuid.UUID `json:"tenant_id"`
	DeviceID   uuid.UUID `json:"device_id"`
	EventID    string    `json:"event_id"`
	ReceivedAt time.Time `json:"received_at"`
	OccurredAt time.Time `json:"occurred_at"`

	Channel   string `json:"channel"`
	Operation string `json:"operation,omitempty"`

	ActorUser    string `json:"actor_user,omitempty"`
	ActorProcess string `json:"actor_process,omitempty"`

	// UnverifiedMailbox is the sending mailbox the Outlook add-in claimed and
	// nothing verified. Its own field beside actor_user, which an add-in event
	// leaves empty: a cold copy that repopulated the address as the user would
	// re-open the forgery the column exists to close.
	UnverifiedMailbox string `json:"unverified_mailbox,omitempty"`

	ObjectPath   string `json:"object_path,omitempty"`
	ObjectSize   int64  `json:"object_size,omitempty"`
	ObjectSHA256 string `json:"object_sha256,omitempty"`
	DetectedType string `json:"detected_type,omitempty"`

	DestinationKind   string `json:"destination_kind,omitempty"`
	DestinationDetail string `json:"destination_detail,omitempty"`
	DestinationVID    string `json:"destination_vid,omitempty"`
	DestinationPID    string `json:"destination_pid,omitempty"`

	Label       string          `json:"label,omitempty"`
	Confidence  float64         `json:"confidence,omitempty"`
	UserApplied bool            `json:"user_applied,omitempty"`
	Matches     json.RawMessage `json:"matches,omitempty"`
	Datasets    json.RawMessage `json:"datasets,omitempty"`
	// Fingerprints is counts and similarity fractions, never the document.
	Fingerprints json.RawMessage `json:"fingerprints,omitempty"`

	Verdict       string     `json:"verdict"`
	PolicyID      *uuid.UUID `json:"policy_id,omitempty"`
	PolicyVersion *int       `json:"policy_version,omitempty"`
	Enforced      bool       `json:"enforced,omitempty"`
	Redacted      bool       `json:"redacted,omitempty"`
	Sanitized     bool       `json:"sanitized,omitempty"`
	// PrintStamped is set only for the print channel when a print-path
	// plugin confirmed the page watermark.
	PrintStamped bool `json:"print_stamped,omitempty"`
	PrintPages   int  `json:"print_pages,omitempty"`
	PrintVirtual bool `json:"print_virtual,omitempty"`

	AgentVersion  string `json:"agent_version,omitempty"`
	Justification string `json:"justification,omitempty"`
	Declined      bool   `json:"declined,omitempty"`
	Approved      bool   `json:"approved,omitempty"`
	Severity      string `json:"severity,omitempty"`

	// The rest of the common envelope (PRD 50); OS is the agent's word and
	// stays empty here when only the device record knows it.
	EnvelopeSchema  int    `json:"schema,omitempty"`
	CorrelationID   string `json:"correlation_id,omitempty"`
	SourceComponent string `json:"source_component,omitempty"`
	OS              string `json:"os,omitempty"`
	OSVersion       string `json:"os_version,omitempty"`
	Provenance      string `json:"provenance,omitempty"`
}

// FromIncoming builds the stored record from a validated event.
//
// There is deliberately no Evidence field on Record, so this cannot copy it:
// leaving it out of the type is a stronger guarantee than remembering not to
// assign it.
func FromIncoming(tenant uuid.UUID, ev store.IncomingEvent, receivedAt time.Time) Record {
	return Record{
		TenantID:   tenant,
		DeviceID:   ev.DeviceID,
		EventID:    ev.EventID,
		ReceivedAt: receivedAt.UTC(),
		OccurredAt: ev.OccurredAt.UTC(),

		Channel:   ev.Channel,
		Operation: ev.Operation,

		ActorUser:         ev.ActorUser,
		ActorProcess:      ev.ActorProcess,
		UnverifiedMailbox: ev.UnverifiedMailbox,

		ObjectPath:   ev.ObjectPath,
		ObjectSize:   ev.ObjectSize,
		ObjectSHA256: ev.ObjectSHA256,
		DetectedType: ev.DetectedType,

		DestinationKind:   ev.DestinationKind,
		DestinationDetail: ev.DestinationDetail,
		DestinationVID:    ev.DestinationVID,
		DestinationPID:    ev.DestinationPID,

		Label:        ev.Label,
		Confidence:   ev.Confidence,
		UserApplied:  ev.UserApplied,
		Matches:      ev.Matches,
		Datasets:     ev.Datasets,
		Fingerprints: ev.Fingerprints,

		Verdict:       ev.Verdict,
		PolicyID:      ev.PolicyID,
		PolicyVersion: ev.PolicyVersion,
		Enforced:      ev.Enforced,
		Redacted:      ev.Redacted,
		Sanitized:     ev.Sanitized,
		PrintStamped:  ev.PrintStamped,
		PrintPages:    ev.PrintPages,
		PrintVirtual:  ev.PrintVirtual,

		AgentVersion:  ev.AgentVersion,
		Justification: ev.Justification,
		Declined:      ev.Declined,
		Approved:      ev.Approved,
		Severity:      ev.Severity,

		EnvelopeSchema:  ev.EnvelopeSchema,
		CorrelationID:   ev.CorrelationID,
		SourceComponent: ev.SourceComponent,
		OS:              ev.OS,
		OSVersion:       ev.OSVersion,
		Provenance:      ev.Provenance,
	}
}

// approxSize estimates a record's encoded size for buffer accounting. It is an
// estimate on purpose: the point is a bound on memory, not an exact figure, and
// marshalling twice to measure would double the cost of the hot path.
func (r Record) approxSize() int {
	return 256 + len(r.EventID) + len(r.Channel) + len(r.Operation) + len(r.ActorUser) +
		len(r.ActorProcess) + len(r.UnverifiedMailbox) + len(r.ObjectPath) + len(r.ObjectSHA256) +
		len(r.DetectedType) +
		len(r.DestinationDetail) + len(r.Label) + len(r.Matches) + len(r.Datasets) +
		len(r.Fingerprints) + len(r.Justification) + len(r.AgentVersion)
}

// TenantPrefix is the prefix under which every one of a tenant's lake objects
// lives, with the trailing slash that makes it a directory boundary.
func TenantPrefix(tenant uuid.UUID) string {
	return keyRoot + "tenant=" + tenant.String() + "/"
}

// DayPrefix is the prefix for one UTC day of one tenant.
func DayPrefix(tenant uuid.UUID, day time.Time) string {
	return TenantPrefix(tenant) + "dt=" + day.UTC().Format("2006-01-02") + "/"
}

// HourPrefix is the prefix for one UTC hour of one tenant.
func HourPrefix(tenant uuid.UUID, t time.Time) string {
	t = t.UTC()
	return DayPrefix(tenant, t) + fmt.Sprintf("hh=%02d/", t.Hour())
}

// nodeUnsafe matches what is not allowed in the node part of an object name.
var nodeUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// SanitizeNode makes a hostname safe to embed in an object key. Two nodes that
// sanitise to the same string are still distinct objects because a random uuid
// follows it.
func SanitizeNode(node string) string {
	node = strings.Trim(nodeUnsafe.ReplaceAllString(node, "-"), "-.")
	if node == "" {
		return "node"
	}
	if len(node) > 64 {
		node = node[:64]
	}
	return node
}

// Key builds the object key for a batch whose records fall in the UTC hour of
// t: lake/v1/tenant=<uuid>/dt=YYYY-MM-DD/hh=HH/<node>-<uuid>.ndjson.gz
//
// Bucketed by occurred_at, not receipt time, so a query for an hour reads that
// hour's prefix and a late-arriving event lands where a reader looks for it.
func Key(tenant uuid.UUID, t time.Time, node string) string {
	return HourPrefix(tenant, t) + SanitizeNode(node) + "-" + uuid.NewString() + ".ndjson.gz"
}

// ParseDay extracts the UTC day from a key or prefix of the form
// lake/v1/tenant=<uuid>/dt=YYYY-MM-DD/...; ok is false when it does not parse
// or the tenant segment is not the one given. Used by the retention sweep,
// which must never act on a path it cannot read.
func ParseDay(tenant uuid.UUID, keyOrPrefix string) (day time.Time, ok bool) {
	rest, found := strings.CutPrefix(keyOrPrefix, TenantPrefix(tenant))
	if !found {
		return time.Time{}, false
	}
	seg, _, _ := strings.Cut(rest, "/")
	val, found := strings.CutPrefix(seg, "dt=")
	if !found {
		return time.Time{}, false
	}
	d, err := time.Parse("2006-01-02", val)
	if err != nil {
		return time.Time{}, false
	}
	return d.UTC(), true
}

// ParseTenant extracts the tenant uuid from a key or prefix under lake/v1/.
func ParseTenant(keyOrPrefix string) (uuid.UUID, bool) {
	rest, found := strings.CutPrefix(keyOrPrefix, keyRoot+"tenant=")
	if !found {
		return uuid.Nil, false
	}
	seg, _, _ := strings.Cut(rest, "/")
	id, err := uuid.Parse(seg)
	if err != nil {
		return uuid.Nil, false
	}
	return id, true
}
