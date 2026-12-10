package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/flags"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/releases"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Release management (PRD 31): the workspace's release channel, and API
// deprecation with Deprecation / Sunset headers.

func (s *Server) releaseMgmtRoutes() {
	s.mux.Handle("GET /api/v1/release-channel", s.authenticated(s.handleGetReleaseChannel))
	s.mux.Handle("PUT /api/v1/release-channel", s.authenticated(s.handlePutReleaseChannel))
	// The deprecation list, for a client that wants to check before the
	// headers start arriving. Public: it describes the API, not a tenant.
	s.mux.HandleFunc("GET /api/v1/deprecations", s.handleListDeprecations)
}

func (s *Server) handleGetReleaseChannel(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	channel, err := s.db.ReleaseChannel(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"channel":        channel,
		"beta_available": s.flags.Enabled(r.Context(), tenantID, flags.BetaReleaseChannel),
	})
}

type releaseChannelBody struct {
	Channel string `json:"channel"`
}

// handlePutReleaseChannel: PUT /api/v1/release-channel {channel}. Needs
// rollout.manage, because it changes which agent builds the workspace can
// roll out; beta needs the operator's flag as well. Moving back to stable is
// always allowed: getting off beta must never wait on anyone.
func (s *Server) handlePutReleaseChannel(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	var body releaseChannelBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	channel := strings.TrimSpace(body.Channel)
	if !releases.ValidChannel(channel) {
		writeError(w, r, http.StatusBadRequest, "channel must be stable or beta")
		return
	}
	if channel == releases.ChannelBeta && !s.flags.Enabled(r.Context(), p.TenantID, flags.BetaReleaseChannel) {
		writeErrorCode(w, r, http.StatusForbidden, "beta_not_offered",
			"The beta channel is not offered to this workspace. Ask your account team to enable it.", nil)
		return
	}
	before, err := s.db.ReleaseChannel(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.SetReleaseChannel(r.Context(), p.TenantID, channel, p.Email); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "release_channel.set", "tenant", p.TenantID.String(), map[string]any{
		"from": before, "to": channel,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"channel": channel})
}

// --- API deprecation -------------------------------------------------------

// Deprecation is one deprecated route. Listed in docs/RELEASES.md under
// "API deprecations" as well; TestDeprecationsAreDocumented keeps the two
// in step.
type Deprecation struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	// Since is when the route was deprecated: the Deprecation header.
	Since time.Time `json:"deprecated_since"`
	// Sunset is the date after which the route may stop answering.
	Sunset time.Time `json:"sunset"`
	// Successor is what to call instead.
	Successor string `json:"successor"`
	Note      string `json:"note"`
}

// deprecations is the list. A route is added here when its replacement
// ships, and removed (with the route) after its sunset date.
var deprecations = []Deprecation{
	{
		Method: http.MethodPost, Path: "/api/v1/account/suspend",
		Since:     time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
		Sunset:    time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC),
		Successor: "/api/v1/platform/tenants/{slug}/suspend",
		Note:      "The shared-token account operations moved to the platform operator plane, which names the workspace in the path and records the operator.",
	},
	{
		Method: http.MethodPost, Path: "/api/v1/account/unsuspend",
		Since:     time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
		Sunset:    time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC),
		Successor: "/api/v1/platform/tenants/{slug}/unsuspend",
		Note:      "As for /api/v1/account/suspend.",
	},
}

// Deprecations lists the deprecated routes.
func Deprecations() []Deprecation { return append([]Deprecation(nil), deprecations...) }

func (s *Server) handleListDeprecations(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, r, http.StatusOK, map[string]any{"deprecations": deprecations})
}

// deprecationHeaders marks responses from deprecated routes (RFC 9745
// Deprecation, RFC 8594 Sunset, and Link rel="successor-version" and
// rel="deprecation"), and counts the calls so an operator can see who still
// uses a route before its sunset. The route still works: a header warns, it
// does not refuse.
func deprecationHeaders(reg *metrics.Registry, next http.Handler) http.Handler {
	byRoute := map[string]Deprecation{}
	for _, d := range deprecations {
		byRoute[d.Method+" "+d.Path] = d
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d, ok := byRoute[r.Method+" "+r.URL.Path]; ok {
			h := w.Header()
			h.Set("Deprecation", fmt.Sprintf("@%d", d.Since.Unix()))
			h.Set("Sunset", d.Sunset.UTC().Format(http.TimeFormat))
			h.Add("Link", fmt.Sprintf(`<%s>; rel="successor-version"`, d.Successor))
			h.Add("Link", `</api/v1/deprecations>; rel="deprecation"; type="application/json"`)
			reg.Counter(metrics.DeprecatedAPICalls, "Calls to deprecated API routes, by route.",
				map[string]string{"route": d.Method + " " + d.Path}, 1)
		}
		next.ServeHTTP(w, r)
	})
}
