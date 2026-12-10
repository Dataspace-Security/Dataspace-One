package agentapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// MaxFindingsPerBatch bounds one upload.
const MaxFindingsPerBatch = 1000

// handleFindings records what a discovery scan found.
//
// The device comes from the certificate, never from the body. An agent does not
// get to report an inventory on another device's behalf -- and the retirement
// step below deletes rows, so a forged device id would be a way to wipe another
// endpoint's inventory rather than merely to pollute it.
func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}

	var batch protocol.FindingBatch
	if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(batch.Findings) > MaxFindingsPerBatch {
		writeError(w, http.StatusRequestEntityTooLarge, "too many findings in one batch")
		return
	}
	if batch.Generation == "" {
		writeError(w, http.StatusBadRequest, "a scan generation is required")
		return
	}

	incoming := make([]store.IncomingFinding, 0, len(batch.Findings))
	for _, f := range batch.Findings {
		if f.Path == "" || f.Label == "" {
			continue
		}
		incoming = append(incoming, store.IncomingFinding{
			DeviceID:     device.DeviceID,
			Path:         f.Path,
			SizeBytes:    f.Size,
			ModifiedAt:   nullableTime(f.ModifiedAt),
			Label:        f.Label,
			Matches:      countsOf(f.Matches),
			Datasets:     jsonOf(f.Datasets),
			Fingerprints: fingerprintsOf(f.Fingerprints),
			Truncated:    f.Truncated,
			UserApplied:  f.UserApplied,
			// Both are the agent's word, used only for the data-hygiene
			// view (orphaned, duplicate), never for a verdict. A malformed
			// digest is dropped rather than stored; an owner is bounded.
			Owner:         boundedOwner(f.Owner),
			ContentSHA256: validDigest(f.SHA256),
		})
	}

	accepted, err := s.db.UpsertFindings(r.Context(), device.TenantID, batch.Generation, incoming)
	if err != nil {
		s.log.Error("store findings", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	ack := protocol.FindingAck{Accepted: accepted}

	// Retirement happens only on the final batch of a generation. Doing it per
	// batch would delete the rows the scan has not reached yet and then put
	// them back, so the inventory would flicker for the hours a scan takes.
	if batch.Final {
		retired, err := s.db.RetireStaleFindings(r.Context(), device.TenantID,
			device.DeviceID, batch.Generation, time.Now())
		if err != nil {
			s.log.Error("retire findings", "err", err, "device_id", device.DeviceID)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		ack.Retired = retired
	}

	writeJSON(w, http.StatusOK, ack)
}

func nullableTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// countsOf reduces the match summaries to detector name and count.
//
// Confidence is dropped on purpose: for a file at rest it says nothing an
// analyst can act on, and the inventory is read as "what is where", not "how
// sure were we".
func countsOf(matches []protocol.MatchSummary) json.RawMessage {
	counts := make(map[string]int, len(matches))
	for _, m := range matches {
		counts[m.Detector] = m.Count
	}
	body, err := json.Marshal(counts)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return body
}

func jsonOf(hits []protocol.DatasetHit) json.RawMessage {
	if len(hits) == 0 {
		return json.RawMessage(`[]`)
	}
	body, err := json.Marshal(hits)
	if err != nil {
		return json.RawMessage(`[]`)
	}
	return body
}

func fingerprintsOf(hits []protocol.FingerprintHit) json.RawMessage {
	if len(hits) == 0 {
		return json.RawMessage(`[]`)
	}
	body, err := json.Marshal(hits)
	if err != nil {
		return json.RawMessage(`[]`)
	}
	return body
}
