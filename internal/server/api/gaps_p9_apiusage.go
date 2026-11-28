package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// API usage metrics (GC9): how much each API key is used and how its calls
// are answered. Counted for API keys (service-account tokens) only, in the
// authenticate middleware, after the answer is known; console sessions are
// people and are not counted.
//
//	GET /api/v1/api-keys/usage?range=24h|7d   owners and admins, like the key list

// usageWriter remembers the status the rest of the chain answered with.
type usageWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (u *usageWriter) WriteHeader(code int) {
	if !u.wrote {
		u.status, u.wrote = code, true
	}
	u.ResponseWriter.WriteHeader(code)
}

func (u *usageWriter) Write(b []byte) (int, error) {
	u.wrote = true
	return u.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the real writer.
func (u *usageWriter) Unwrap() http.ResponseWriter { return u.ResponseWriter }

// recordAPIKeyCall counts one key call off the request path. A counter that
// cannot be written is logged, never surfaced: the call already happened.
func (s *Server) recordAPIKeyCall(r *http.Request, tenantID, tokenID uuid.UUID, uw *usageWriter) {
	class := store.ClassifyAPIStatus(uw.status)
	client := strings.TrimSpace(r.UserAgent())
	ctx := context.WithoutCancel(r.Context())
	now := time.Now()
	go func() {
		if err := s.db.RecordAPIKeyCall(ctx, tenantID, tokenID, now, class, client); err != nil {
			s.log.Warn("could not count an API key call", "err", err)
		}
	}()
}

type apiUsageKeyJSON struct {
	store.APIUsageKey
	Name string `json:"name"`
	// Share is this key's part of all calls in the window, 0-100.
	Share int `json:"share"`
}

type apiUsageResponse struct {
	Range        string               `json:"range"`
	Since        time.Time            `json:"since"`
	Total        int                  `json:"total"`
	OK           int                  `json:"ok"`
	ClientErrors int                  `json:"client_errors"`
	RateLimited  int                  `json:"rate_limited"`
	ServerErrors int                  `json:"server_errors"`
	Hours        []store.APIUsageHour `json:"hours"`
	Keys         []apiUsageKeyJSON    `json:"keys"`
	// MonthCalls counts every key call since the first of this month (UTC),
	// for Billing's monthly meter. There is no monthly API quota: the only
	// limit is the per-caller rate limit (GET /api-keys/limits).
	MonthCalls int64     `json:"month_calls"`
	MonthStart time.Time `json:"month_start"`
}

func (s *Server) handleAPIKeyUsage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	now := time.Now().UTC()
	rng := r.URL.Query().Get("range")
	var since time.Time
	switch rng {
	case "", "7d":
		rng = "7d"
		// The last 7 x 24 hours, ending with the current hour; the console
		// regroups the hours into the reader's own days.
		since = now.Truncate(time.Hour).Add(-7*24*time.Hour + time.Hour)
	case "24h":
		since = now.Truncate(time.Hour).Add(-23 * time.Hour)
	default:
		writeError(w, r, http.StatusBadRequest, "range must be 24h or 7d")
		return
	}
	usage, err := s.db.APIKeyUsageSince(r.Context(), p.TenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	keys, err := s.db.ListAPIKeys(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names := make(map[uuid.UUID]string, len(keys))
	for _, k := range keys {
		names[k.ID] = k.Name
	}
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	month, err := s.db.APIKeyCallsSince(r.Context(), p.TenantID, monthStart)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := apiUsageResponse{
		Range: rng, Since: since, Hours: usage.Hours, Keys: make([]apiUsageKeyJSON, 0, len(usage.Keys)),
		MonthCalls: month, MonthStart: monthStart,
	}
	for _, k := range usage.Keys {
		out.Total += k.Calls
		out.OK += k.OK
		out.ClientErrors += k.ClientErrors
		out.RateLimited += k.RateLimited
		out.ServerErrors += k.ServerErrors
	}
	for _, k := range usage.Keys {
		name, ok := names[k.TokenID]
		if !ok {
			name = "Deleted key"
		}
		share := 0
		if out.Total > 0 {
			share = (k.Calls*100 + out.Total/2) / out.Total
		}
		out.Keys = append(out.Keys, apiUsageKeyJSON{APIUsageKey: k, Name: name, Share: share})
	}
	writeJSON(w, r, http.StatusOK, out)
}
