package api

import (
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// The removable-media estate: which USB vendors are in this tenant's fleet.
//
// The event list has been filterable by vendor since 0025, which answers "show
// me everything that went to devices from this vendor" -- a question you can
// only ask once you know the vendor is there. This answers the one that comes
// first. An operator about to write a removable-media rule has no list of
// approved vendors yet; what they have is a fleet, and until now the only way
// to find out what was in it was to scroll an event list reading four-digit ids
// off individual rows.

// vendorRow is one vendor in the response.
//
// No vendor name. Mapping 0781 to a manufacturer needs a sourced table and a
// guessed one is worse than a hex id -- a plausible, wrong manufacturer in the
// evidence for an incident. See store.RemovableEstate.
type vendorRow struct {
	VID       string `json:"vid"`
	Events    int64  `json:"events"`
	Endpoints int    `json:"endpoints"`
	// Products can legitimately be zero -- a vendor whose devices all reported
	// an id and no product -- so it is always present rather than omitempty.
	Products int    `json:"products"`
	LastSeen string `json:"last_seen"`
}

// anonRow is the removable activity with no vendor at all.
//
// A separate shape rather than a vendorRow with the fields left blank: it has
// no vendor id and no meaningful model count, and emitting `"vid": ""` and
// `"products": 0` beside real ones invites a client to treat them as data.
type anonRow struct {
	Events    int64  `json:"events"`
	Endpoints int    `json:"endpoints"`
	LastSeen  string `json:"last_seen"`
}

// handleRemovableEstate rolls up removable destinations for the tenant.
//
// GET /api/v1/events/removable?since=<RFC3339>
//
// Read-only and no different in sensitivity from the event list it aggregates,
// so it takes the same authentication and no additional role: an analyst who
// can see the events can see their totals.
func (s *Server) handleRemovableEstate(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Absent means all of it, which is the right default for "what is in my
	// fleet": a vendor last seen four months ago is still a vendor somebody
	// has, and a window that quietly hid it would make this list describe
	// recent activity while claiming to describe an estate.
	var since time.Time
	if raw := r.URL.Query().Get("since"); raw != "" {
		t, perr := time.Parse(time.RFC3339Nano, raw)
		if perr != nil {
			writeError(w, r, http.StatusBadRequest, "since must be RFC3339")
			return
		}
		since = t
	}

	estate, err := s.db.RemovableEstateSince(r.Context(), tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	vendors := make([]vendorRow, 0, len(estate.Vendors))
	for _, v := range estate.Vendors {
		vendors = append(vendors, vendorRow{
			VID: v.VID, Events: v.Events, Endpoints: v.Endpoints,
			Products: v.Products, LastSeen: v.LastSeen.Format(time.RFC3339Nano),
		})
	}

	body := map[string]any{"vendors": vendors}
	// Only present when there is something anonymous to report, so a client
	// does not have to distinguish a zero from an absence to decide whether to
	// draw the row.
	if estate.Unidentified.Events > 0 {
		body["unidentified"] = anonRow{
			Events:    estate.Unidentified.Events,
			Endpoints: estate.Unidentified.Endpoints,
			LastSeen:  estate.Unidentified.LastSeen.Format(time.RFC3339Nano),
		}
	}
	writeJSON(w, r, http.StatusOK, body)
}
