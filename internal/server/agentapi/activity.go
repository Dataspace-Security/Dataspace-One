package agentapi

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// maxActivityCountRows bounds the per-day, per-channel rows one heartbeat may
// add: a device offline for weeks carries a row per day per channel, not more.
const maxActivityCountRows = 2000

// activityFutureSkew and activityMaxAge bound a record's occurred_at. A record
// outside them is dropped, not stored: its day decides which archive prefix
// (and which retention day) it lands in.
const (
	activityFutureSkew = 24 * time.Hour
	activityMaxAge     = 3650 * 24 * time.Hour
)

// ActivityArchive is where accepted activity goes (activity.Archive).
type ActivityArchive interface {
	Put(ctx context.Context, tenant, device uuid.UUID, recs []protocol.Activity) error
}

// SetActivityArchive turns on the activity upload route. Nil, the default,
// leaves it answering 503, which agents read as "keep it on the device".
func (s *Server) SetActivityArchive(a ActivityArchive) { s.activity = a }

// handleActivity takes one batch of a device's activity log and its daily
// receipts (docs/design/ACTIVITY_LOG.md). The records are archived durably
// before the answer: an acknowledged record is in object storage, so the
// agent may advance its upload cursor. Receipts are recorded after; the ack
// names only the days on record exactly as the device stated them.
func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.activity == nil {
		writeError(w, http.StatusServiceUnavailable, "activity archive not configured")
		return
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, protocol.MaxActivityBodyBytes)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "malformed request")
			return
		}
		defer zr.Close()
		// The limit applies to what the body inflates to as well, so a small
		// compressed body cannot expand without bound.
		body = io.LimitReader(zr, protocol.MaxActivityBodyBytes+1)
	}
	var batch protocol.ActivityBatch
	dec := json.NewDecoder(body)
	if err := dec.Decode(&batch); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(batch.Records) > protocol.MaxActivityBatch || len(batch.Receipts) > protocol.MaxActivityReceipts {
		writeError(w, http.StatusRequestEntityTooLarge, "too many records in one batch")
		return
	}

	now := time.Now().UTC()
	devID := device.DeviceID.String()
	recs := make([]protocol.Activity, 0, len(batch.Records))
	for _, a := range batch.Records {
		if !activityAcceptable(a, now) {
			continue
		}
		// The certificate says which device this is, never the body.
		a.DeviceID = devID
		recs = append(recs, a)
	}
	if err := s.activity.Put(r.Context(), device.TenantID, device.DeviceID, recs); err != nil {
		s.log.Error("could not archive activity", "err", err, "device_id", device.DeviceID, "records", len(recs))
		writeError(w, http.StatusBadGateway, "activity archive unavailable")
		return
	}
	var days []string
	if len(batch.Receipts) > 0 {
		days, err = s.db.PutActivityReceipts(r.Context(), device.TenantID, device.DeviceID, batch.Receipts)
		if err != nil {
			// The records are stored; the receipts can come again.
			s.log.Warn("could not record activity receipts", "err", err, "device_id", device.DeviceID)
			days = nil
		}
	}
	if days == nil {
		days = []string{}
	}
	// Accepted counts the batch as taken, including records dropped as
	// unacceptable: they will not become acceptable by being sent again.
	writeJSON(w, http.StatusOK, protocol.ActivityAck{Accepted: len(batch.Records), Receipts: days})
}

// activityAcceptable is the shape check a record must pass to be archived.
func activityAcceptable(a protocol.Activity, now time.Time) bool {
	if a.ActivityID == "" || len(a.ActivityID) > 64 || a.Channel == "" || len(a.Channel) > 64 {
		return false
	}
	if a.OccurredAt.IsZero() || a.OccurredAt.After(now.Add(activityFutureSkew)) ||
		a.OccurredAt.Before(now.Add(-activityMaxAge)) {
		return false
	}
	return true
}
