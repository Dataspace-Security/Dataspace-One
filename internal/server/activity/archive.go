// Package activity is the control plane's archive of the full activity log
// (docs/design/ACTIVITY_LOG.md): every activity record the agents upload,
// written to object storage (the deployment's S3-compatible store, Contabo S3
// in production) before the upload is acknowledged. The archive is the
// system of record; a search index (ClickHouse) is built over it later and can
// be rebuilt from it.
//
// # Layout
//
//	lake/v1/activity/tenant=<uuid>/dt=YYYY-MM-DD/device=<uuid>/<node>-<uuidv7>.ndjson.gz
//
// One object per accepted upload per UTC day it spans, gzip-compressed
// newline-delimited protocol.Activity. Tenant first, so isolation is the key
// layout as it is for the event lake; device under the day, so one device's
// day is one prefix listing. A nightly compaction into one object per device
// per day is a later step and changes no reader: readers list the prefix.
//
// The event lake's own prefix is lake/v1/tenant=..., so neither sweep can see
// the other's objects.
//
// # What it never holds
//
// protocol.Activity has no field for content, matched values, evidence or a
// transcript, so nothing written here can carry them.
package activity

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/google/uuid"
)

const keyRoot = "lake/v1/activity/"

// TenantPrefix is the prefix of one tenant's archive.
func TenantPrefix(tenant uuid.UUID) string { return keyRoot + "tenant=" + tenant.String() + "/" }

// DayPrefix is the prefix of one tenant's UTC day.
func DayPrefix(tenant uuid.UUID, day time.Time) string {
	return TenantPrefix(tenant) + "dt=" + day.UTC().Format("2006-01-02") + "/"
}

// DevicePrefix is the prefix of one device's UTC day.
func DevicePrefix(tenant, device uuid.UUID, day time.Time) string {
	return DayPrefix(tenant, day) + "device=" + device.String() + "/"
}

// Residency is asked before a tenant's records are written; a tenant pinned
// to a region this deployment does not serve is refused rather than written
// somewhere its contract does not allow. objstore.PinGuard satisfies it.
type Residency interface {
	Check(ctx context.Context, tenant uuid.UUID) error
}

// Archive writes activity records to object storage.
type Archive struct {
	store     objstore.Store
	node      string
	residency Residency
	now       func() time.Time
}

// NewArchive builds an archive over st. node names this writer in object keys
// (objects from two replicas never collide). residency may be nil.
func NewArchive(st objstore.Store, node string, residency Residency) *Archive {
	if node == "" {
		node = "node"
	}
	return &Archive{store: st, node: node, residency: residency, now: time.Now}
}

// Put writes recs for one device durably and returns only once every object is
// stored. The caller acknowledges the upload only after Put succeeds.
func (a *Archive) Put(ctx context.Context, tenant, device uuid.UUID, recs []protocol.Activity) error {
	if len(recs) == 0 {
		return nil
	}
	if a.residency != nil {
		if err := a.residency.Check(ctx, tenant); err != nil {
			return err
		}
	}
	byDay := map[string][]protocol.Activity{}
	for _, r := range recs {
		d := r.OccurredAt.UTC().Format("2006-01-02")
		byDay[d] = append(byDay[d], r)
	}
	days := make([]string, 0, len(byDay))
	for d := range byDay {
		days = append(days, d)
	}
	sort.Strings(days)
	for _, d := range days {
		day, _ := time.Parse("2006-01-02", d)
		body, err := encode(byDay[d])
		if err != nil {
			return err
		}
		id, err := uuid.NewV7()
		if err != nil {
			id = uuid.New()
		}
		key := DevicePrefix(tenant, device, day) + lake.SanitizeNode(a.node) + "-" + id.String() + ".ndjson.gz"
		if err := a.store.Put(ctx, key, bytes.NewReader(body), objstore.PutOptions{
			ContentType: "application/gzip",
		}); err != nil {
			return fmt.Errorf("activity: archive %s: %w", key, err)
		}
	}
	return nil
}

func encode(recs []protocol.Activity) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	enc := json.NewEncoder(zw)
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			return nil, fmt.Errorf("activity: encode: %w", err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
