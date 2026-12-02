package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/enrolcode"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// maxTokenLifetime caps how long an enrollment token can be valid for.
//
// An enrollment token is a bearer credential that ends up in imaging scripts and
// MDM payloads, where it long outlives the rollout it was made for. Operators
// asked for "never expires" will ask again in a year when it leaks; a hard
// ceiling means the worst case is bounded without anyone having to remember.
const maxTokenLifetime = 90 * 24 * time.Hour

// maxTokenUses caps a token's seat count. Zero still means "no cap"; this is
// the ceiling on a cap that is stated. The column is a 32-bit integer, so a
// number past it used to reach the database and come back as a 500, and no
// rollout enrols a million endpoints on one token.
const maxTokenUses = 1_000_000

// maxTokenLabel caps the label, in characters. It is a name for a row in a
// list, and an unbounded one pushes every other column off the page.
const maxTokenLabel = 80

type createTokenRequest struct {
	Label          string      `json:"label"`
	MaxUses        int         `json:"max_uses"`
	ExpiresInDays  int         `json:"expires_in_days"`
	DeviceGroupID  *uuid.UUID  `json:"device_group_id,omitempty"`
	DeviceGroupIDs []uuid.UUID `json:"device_group_ids,omitempty"`
	Site           string      `json:"site,omitempty"`
}

type createTokenResponse struct {
	ID uuid.UUID `json:"id"`
	// Token is returned here and never again. The console must say so.
	Token          string      `json:"token"`
	Label          string      `json:"label"`
	MaxUses        int         `json:"max_uses"`
	ExpiresAt      time.Time   `json:"expires_at"`
	DeviceGroupID  *uuid.UUID  `json:"device_group_id,omitempty"`
	DeviceGroupIDs []uuid.UUID `json:"device_group_ids,omitempty"`
	Site           string      `json:"site,omitempty"`
	// AgentURL is what an endpoint should be pointed at, so the console can
	// render a command that is ready to run rather than one with placeholders
	// in it. Empty when the deployment has not configured it; the console then
	// shows the placeholder and says why.
	//
	// Returned beside the token rather than from a settings endpoint because
	// this is the one moment both halves exist at once: the token is shown here
	// and never again, so a command assembled later cannot include it.
	AgentURL string `json:"agent_url,omitempty"`
	// EnrolmentCode is the address and the token as one string, so a machine is
	// enrolled with `install -token <code>` and nothing else. Present only when
	// AgentURL is, and, like the token, only in this response: it contains the
	// token and is as secret as it is.
	EnrolmentCode string `json:"enrolment_code,omitempty"`
	// InstallerURL is the origin that serves the agent installer scripts, so the
	// console can show one line that downloads, verifies and enrols. Present only
	// when the deployment hosts the agent, and only beside an enrolment code: a
	// line without a code would install an agent that enrols nothing.
	InstallerURL string `json:"installer_url,omitempty"`

	// ExtensionUpdateURL is the browser extension's update manifest on that
	// origin, present only beside InstallerURL and only when the deployment
	// serves the extension, for the MSI's EXTENSION_UPDATE_URL. The one-line
	// scripts carry it themselves.
	ExtensionUpdateURL string `json:"extension_update_url,omitempty"`
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !p.IsAdmin() {
		// Minting an enrollment token is granting the ability to add endpoints
		// to the tenant. That is an administrative act, not an analyst one.
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	if s.enrollment == nil {
		writeError(w, r, http.StatusServiceUnavailable, "enrollment is not configured")
		return
	}

	var req createTokenRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.MaxUses < 0 {
		writeError(w, r, http.StatusBadRequest, "max_uses cannot be negative")
		return
	}
	if req.MaxUses > maxTokenUses {
		writeError(w, r, http.StatusBadRequest, "max_uses exceeds the 1,000,000 maximum; use 0 for no limit")
		return
	}
	// Trimmed, so a label of spaces is no label rather than an invisible one.
	req.Label = strings.TrimSpace(req.Label)
	if utf8.RuneCountInString(req.Label) > maxTokenLabel {
		writeError(w, r, http.StatusBadRequest, "the label is limited to 80 characters")
		return
	}

	lifetime := time.Duration(req.ExpiresInDays) * 24 * time.Hour
	if lifetime <= 0 {
		lifetime = 7 * 24 * time.Hour
	}
	if lifetime > maxTokenLifetime {
		writeError(w, r, http.StatusBadRequest, "expires_in_days exceeds the 90 day maximum")
		return
	}

	plaintext, saved, err := s.enrollment.CreateToken(r.Context(), store.EnrollmentToken{
		TenantID:       p.TenantID,
		DeviceGroupID:  req.DeviceGroupID,
		DeviceGroupIDs: req.DeviceGroupIDs,
		Site:           strings.TrimSpace(req.Site),
		Label:          req.Label,
		MaxUses:        req.MaxUses,
		ExpiresAt:      time.Now().Add(lifetime),
		CreatedBy:      &p.UserID,
	}, p.Email)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// A malformed -agent-url is refused at start (cmd/dssone-server), so this
	// should not happen; if it somehow does, no code is returned rather than a
	// failed request, because the token is already minted and must not be lost.
	var code string
	if s.agentURL != "" {
		code, _ = enrolcode.Encode(s.agentURL, plaintext)
	}

	var installer, extension string
	if code != "" {
		installer = s.installerURL
	}
	if installer != "" {
		extension = s.extensionUpdateURL
	}

	writeJSON(w, r, http.StatusCreated, createTokenResponse{
		ExtensionUpdateURL: extension,

		EnrolmentCode:  code,
		InstallerURL:   installer,
		ID:             saved.ID,
		Token:          plaintext,
		Label:          saved.Label,
		MaxUses:        saved.MaxUses,
		ExpiresAt:      saved.ExpiresAt,
		DeviceGroupID:  saved.DeviceGroupID,
		DeviceGroupIDs: saved.DeviceGroupIDs,
		Site:           saved.Site,
		AgentURL:       s.agentURL,
	})
}

type tokenSummary struct {
	ID             uuid.UUID   `json:"id"`
	Label          string      `json:"label"`
	MaxUses        int         `json:"max_uses"`
	Uses           int         `json:"uses"`
	ExpiresAt      time.Time   `json:"expires_at"`
	RevokedAt      *time.Time  `json:"revoked_at,omitempty"`
	Usable         bool        `json:"usable"`
	DeviceGroupID  *uuid.UUID  `json:"device_group_id,omitempty"`
	DeviceGroupIDs []uuid.UUID `json:"device_group_ids,omitempty"`
	Site           string      `json:"site,omitempty"`
}

// handleListEnrollmentTokens never returns token material, only metadata. There
// is no endpoint that can show an existing token's value, because none is
// stored.
func (s *Server) handleListEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	tokens, err := s.db.ListEnrollmentTokens(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	now := time.Now()
	out := make([]tokenSummary, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, tokenSummary{
			ID: t.ID, Label: t.Label, MaxUses: t.MaxUses, Uses: t.Uses,
			ExpiresAt: t.ExpiresAt, RevokedAt: t.RevokedAt, Usable: t.Usable(now),
			DeviceGroupID: t.DeviceGroupID, DeviceGroupIDs: t.DeviceGroupIDs, Site: t.Site,
		})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"tokens": out})
}

func (s *Server) handleRevokeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !p.IsAdmin() {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}

	// The id names a row within the caller's tenant; RLS makes another tenant's
	// id find nothing, so this is a 404 rather than a leak.
	tokenID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed token id")
		return
	}

	if err := s.db.RevokeEnrollmentToken(r.Context(), p.TenantID, tokenID, time.Now()); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{"revoked": true})
}
