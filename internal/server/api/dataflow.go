package api

import (
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Where sensitive data actually goes, not just what happened to any one
// incident. The event list has always known the channel, the label, and the
// destination for every row; nothing rolled it up across a window into the
// shape an analyst means by "show me where our data moves." This is that
// rollup, not a new collector.

// dataFlowEdgeRow is one (label, channel, destination) edge in the response.
type dataFlowEdgeRow struct {
	Label           string `json:"label"`
	Channel         string `json:"channel"`
	DestinationKind string `json:"destination_kind,omitempty"`
	Events          int64  `json:"events"`
	Blocked         int64  `json:"blocked"`
	MaxRisk         int    `json:"max_risk"`
	LastSeen        string `json:"last_seen"`
}

// handleDataFlow rolls up labelled events by label, channel, and destination.
//
// GET /api/v1/analytics/data-flow?since=<RFC3339>
//
// Read-only and no more sensitive than the event list it aggregates -- an
// analyst who can already see every one of these events one row at a time can
// see their totals -- so it takes the same authentication and no additional
// role, the same reasoning handleRemovableEstate already applies to its own
// rollup of the same table.
//
// With ?by=group the answer is the team × channel × outcome rollup instead
// (handleDataFlowByGroup, gaps_p6.go).
func (s *Server) handleDataFlow(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("by") == "group" {
		s.handleDataFlowByGroup(w, r)
		return
	}
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Absent means the whole history, the same default handleRemovableEstate
	// uses and for the same reason: a path that carried Aadhaar numbers to a
	// personal mailbox four months ago is still a path this tenant has, and
	// silently defaulting to a recent window would describe recent activity
	// while claiming to describe where the data goes.
	var since time.Time
	if raw := r.URL.Query().Get("since"); raw != "" {
		t, perr := time.Parse(time.RFC3339Nano, raw)
		if perr != nil {
			writeError(w, r, http.StatusBadRequest, "since must be RFC3339")
			return
		}
		since = t
	}

	edges, err := s.db.AggregateDataFlow(r.Context(), tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	rows := make([]dataFlowEdgeRow, 0, len(edges))
	for _, e := range edges {
		rows = append(rows, dataFlowEdgeRow{
			Label: e.Label, Channel: e.Channel, DestinationKind: e.DestinationKind,
			Events: e.Events, Blocked: e.Blocked, MaxRisk: e.MaxRisk,
			LastSeen: e.LastSeen.Format(time.RFC3339Nano),
		})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"edges": rows})
}
