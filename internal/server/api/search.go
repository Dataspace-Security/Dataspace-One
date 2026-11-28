package api

import (
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// searchMaxPerGroup is the most rows one group returns. The palette shows
// five and a request asking for more is capped, not refused: a client that
// drifts out of step with the server should get the same five, not a 400.
const searchMaxPerGroup = 5

type searchDeviceRow struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	User     string `json:"user"`
	Status   string `json:"status"`
}

type searchUserRow struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
}

type searchIncidentRow struct {
	ID string `json:"id"`
	// Number is the record number the console prints as INC-0006; absent
	// for an incident that has none.
	Number int64 `json:"number,omitempty"`
	// Summary is what the palette prints on the row: severity and channel,
	// the two facts that say what kind of incident this is without reaching
	// for anything the events hold.
	Summary   string `json:"summary"`
	RiskScore int    `json:"risk_score"`
	Status    string `json:"status"`
	User      string `json:"user"`
}

type searchPolicyRow struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Enabled  bool   `json:"enabled"`
}

type searchDatasetRow struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Records int    `json:"records"`
}

type searchResponse struct {
	Query     string              `json:"query"`
	Exact     bool                `json:"exact"`
	Devices   []searchDeviceRow   `json:"devices"`
	Users     []searchUserRow     `json:"users"`
	Incidents []searchIncidentRow `json:"incidents"`
	Policies  []searchPolicyRow   `json:"policies"`
	Datasets  []searchDatasetRow  `json:"datasets"`
}

// handleSearch answers the console's command palette: one query, a handful
// of hits per kind of thing, all from the caller's own tenant.
//
// Open to every role, because every role has somewhere to go: an auditor
// types a hostname to reach the device the same as an analyst does. Scoped
// by role in one place -- console accounts are only searched for owners and
// admins, since the Settings page a user result opens is theirs alone, and
// the palette's footer promises that what it lists can be opened.
//
// Nothing an event holds is searched. Matches and evidence sit behind the
// may_view_evidence grant, and a search box that found them would be that
// grant's bypass. Only identifying fields are consulted: hostnames, emails,
// names, an incident's actor and channel. See store.Search.
func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeError(w, r, http.StatusBadRequest, "q is required")
		return
	}
	if len(q) > maxFilterText {
		writeError(w, r, http.StatusBadRequest, "query too long")
		return
	}
	limit := queryLimit(r)
	if limit <= 0 || limit > searchMaxPerGroup {
		limit = searchMaxPerGroup
	}

	res, err := s.db.Search(r.Context(), p.TenantID, store.SearchQuery{
		Text: q, Limit: limit, Users: p.IsAdmin(),
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}

	out := searchResponse{
		Query:     q,
		Exact:     res.Exact,
		Devices:   make([]searchDeviceRow, 0, len(res.Devices)),
		Users:     make([]searchUserRow, 0, len(res.Users)),
		Incidents: make([]searchIncidentRow, 0, len(res.Incidents)),
		Policies:  make([]searchPolicyRow, 0, len(res.Policies)),
		Datasets:  make([]searchDatasetRow, 0, len(res.Datasets)),
	}
	// Users are shown the way every list shows them. With pseudonyms on, an
	// incident found only because its user's name matched is left out:
	// listing it beside its pseudonym would answer "who is User 7F3A2C".
	view := s.peopleView(r)
	var revealed map[uuid.UUID]bool
	if view.Pseudonymous() {
		ids := make([]uuid.UUID, len(res.Incidents))
		for i, inc := range res.Incidents {
			ids[i] = inc.ID
		}
		if revealed, err = s.db.RevealedIncidents(r.Context(), p.TenantID, ids); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	for _, d := range res.Devices {
		user, _ := view.User(d.User, false)
		out.Devices = append(out.Devices, searchDeviceRow{
			ID: d.ID.String(), Hostname: d.Hostname, User: user, Status: d.Status,
		})
	}
	for _, u := range res.Users {
		out.Users = append(out.Users, searchUserRow{
			ID: u.ID.String(), Email: u.Email, DisplayName: u.DisplayName, Role: u.Role,
		})
	}
	for _, i := range res.Incidents {
		user, hidden := view.User(i.User, revealed[i.ID])
		if hidden && !matchesBesidesUser(i, q) {
			continue
		}
		out.Incidents = append(out.Incidents, searchIncidentRow{
			ID: i.ID.String(), Number: i.Number, Summary: incidentSummary(i.Severity, i.Channel),
			RiskScore: i.RiskScore, Status: i.Status, User: user,
		})
	}
	for _, pol := range res.Policies {
		out.Policies = append(out.Policies, searchPolicyRow{
			ID: pol.ID.String(), Name: pol.Name, Severity: pol.Severity, Enabled: pol.Enabled,
		})
	}
	for _, d := range res.Datasets {
		out.Datasets = append(out.Datasets, searchDatasetRow{
			ID: d.ID.String(), Name: d.Name, Records: d.Records,
		})
	}
	writeJSON(w, r, http.StatusOK, out)
}

// incidentSummary is "High · usb", or just the severity when the incident
// has no channel recorded.
func incidentSummary(severity, channel string) string {
	sev := severity
	if sev != "" {
		sev = strings.ToUpper(sev[:1]) + sev[1:]
	}
	if channel == "" {
		return sev
	}
	if sev == "" {
		return channel
	}
	return sev + " · " + channel
}

// matchesBesidesUser reports whether a search hit an incident on something
// other than its user: its id prefix, channel or severity (store.Search's
// other three conditions), or its record number (INC-0006).
func matchesBesidesUser(i store.SearchIncident, q string) bool {
	if n, ok := store.IncidentNumberQuery(q); ok && n == i.Number {
		return true
	}
	q = strings.ToLower(strings.TrimSpace(q))
	return strings.HasPrefix(i.ID.String(), q) ||
		strings.HasPrefix(strings.ToLower(i.Channel), q) ||
		strings.HasPrefix(strings.ToLower(i.Severity), q)
}
