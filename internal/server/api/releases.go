package api

import (
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/releases"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// The console's "What changed" panel.
//
// The notes come from docs/RELEASES.md embedded in this binary, so they
// describe the build that is serving them. The only thing stored is how far
// each person has read, on their own user row -- which is why these two
// endpoints are authenticated and the status page's are not.

// handleListReleases returns the embedded notes, newest first, and the
// version the sidebar prints. Readable by every role: what changed in the
// console is news for whoever uses it.
func (s *Server) handleListReleases(w http.ResponseWriter, r *http.Request) {
	entries, err := releases.Embedded()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// A workspace on the stable channel does not see beta entries (PRD 31).
	channel := releases.ChannelStable
	if tenantID, err := tenancy.TenantID(r.Context()); err == nil {
		if c, err := s.db.ReleaseChannel(r.Context(), tenantID); err == nil {
			channel = c
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"current":  releases.Latest(),
		"channel":  channel,
		"releases": releases.ForChannel(entries, channel),
	})
}

// handleGetReleasesSeen reports the version this user last marked read, or
// "" when they never did.
func (s *Server) handleGetReleasesSeen(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	seen, err := s.db.LastSeenRelease(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]string{"last_seen_release": seen})
}

type releasesSeenRequest struct {
	Version string `json:"version"`
}

// handleSetReleasesSeen is "mark all read". Not audited: it is a per-person
// reading position, not a change to anything the tenant owns.
func (s *Server) handleSetReleasesSeen(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	var req releasesSeenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Version = strings.TrimSpace(req.Version)
	if req.Version == "" || len(req.Version) > 64 {
		writeError(w, r, http.StatusBadRequest, "version is required")
		return
	}
	if err := s.db.SetLastSeenRelease(r.Context(), p.TenantID, p.UserID, req.Version); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]string{"last_seen_release": req.Version})
}
