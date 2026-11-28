package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Quiet file-integrity monitoring: the daily summary.
//
//	GET /api/v1/fim/summary?days=7[&device_id=...]   (fim.view)
//
// Devices report changes to watched files rolled up per file, kind and day,
// with package-manager runs and the agent's own updates set aside, so this is
// a short daily list rather than an alert per change.

const (
	fimDefaultDays = 7
	fimMaxDays     = 90
)

type fimDay struct {
	Day        string           `json:"day"`
	Devices    int              `json:"devices"`
	Changes    int              `json:"changes"`
	Suppressed int              `json:"suppressed"`
	Groups     []store.FIMGroup `json:"groups"`
}

// summarizeFIM folds groups (newest day first) into one entry per day. A
// change counts once per group however many times it happened; Suppressed
// counts the groups made entirely by package updates or the agent itself.
func summarizeFIM(groups []store.FIMGroup) []fimDay {
	out := []fimDay{}
	index := map[string]int{}
	devices := map[string]map[uuid.UUID]bool{}
	for _, g := range groups {
		i, ok := index[g.Day]
		if !ok {
			i = len(out)
			index[g.Day] = i
			out = append(out, fimDay{Day: g.Day, Groups: []store.FIMGroup{}})
			devices[g.Day] = map[uuid.UUID]bool{}
		}
		d := &out[i]
		d.Groups = append(d.Groups, g)
		if g.SuppressedCount >= g.Count {
			d.Suppressed++
			continue
		}
		d.Changes++
		devices[g.Day][g.DeviceID] = true
	}
	for i := range out {
		out[i].Devices = len(devices[out[i].Day])
	}
	return out
}

func (s *Server) handleFIMSummary(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.FIMView)
	if !ok {
		return
	}
	days := fimDefaultDays
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > fimMaxDays {
			writeError(w, r, http.StatusBadRequest, "days must be between 1 and 90")
			return
		}
		days = n
	}
	var device *uuid.UUID
	if v := r.URL.Query().Get("device_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device_id")
			return
		}
		device = &id
	}
	on, err := s.capabilityEnabled(r.Context(), p.TenantID, protocol.CapabilityFIM)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	since := time.Now().UTC().AddDate(0, 0, -(days - 1))
	groups, err := s.db.FIMGroupsSince(r.Context(), p.TenantID, since, device, 2000)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"capability_enabled": on, "days": summarizeFIM(groups),
	})
}
