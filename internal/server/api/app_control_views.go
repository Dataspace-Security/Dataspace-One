package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// App control's console views (0570): what the fleet runs while learning,
// privileged and portable launches, local administrators, how each device
// enforces, unauthorized software, and temporary authorizations. All are
// behind app_control.manage, the permission that already edits the list:
// who may decide what runs may see what runs.

const appViewLimit = 1000

func (s *Server) handleAppLearning(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.AppControlManage)
	if !ok {
		return
	}
	apps, err := s.db.ListLearnedApps(r.Context(), p.TenantID, appViewLimit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rules, err := s.db.ListAppRules(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Mark what an allow rule already covers, so the page shows what is
	// left to decide.
	type learned struct {
		store.LearnedApp
		Covered bool `json:"covered"`
	}
	out := make([]learned, 0, len(apps))
	for _, a := range apps {
		out = append(out, learned{LearnedApp: a, Covered: coveredByAllow(a, rules)})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"apps": out})
}

// coveredByAllow is a server-side approximation of the agent's allow match
// for the learning view (hash, team id, package, publisher, name and path
// rules; the operating system's own programs are not marked).
func coveredByAllow(a store.LearnedApp, rules []store.AppRule) bool {
	base := a.Path
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	for _, r := range rules {
		if r.Action != protocol.AppRuleAllow {
			continue
		}
		switch r.Match {
		case "sha256":
			if a.SHA256 != "" && r.Value == a.SHA256 {
				return true
			}
		case "team_id":
			if a.TeamID != "" && r.Value == a.TeamID {
				return true
			}
		case "name":
			if strings.EqualFold(r.Value, base) {
				return true
			}
		case "path":
			if r.Value == a.Path || (strings.HasSuffix(r.Value, "*") && strings.HasPrefix(a.Path, strings.TrimSuffix(r.Value, "*"))) {
				return true
			}
		case "publisher":
			if a.Publisher != "" && wildcardFold(r.Value, a.Publisher) {
				return true
			}
		case "package":
			if a.Package != "" && wildcardFold(r.Value, a.Package) {
				return true
			}
		}
	}
	return false
}

// wildcardFold matches '*' wildcards case-insensitively.
func wildcardFold(pattern, s string) bool {
	pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i, part := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(s, part)
		}
		j := strings.Index(s, part)
		if j < 0 {
			return false
		}
		s = s[j+len(part):]
	}
	return true
}

func (s *Server) handleAppLaunches(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.AppControlManage)
	if !ok {
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind != protocol.LaunchPrivileged && kind != protocol.LaunchPortable {
		writeError(w, r, http.StatusBadRequest, "kind must be privileged or portable")
		return
	}
	rows, err := s.db.ListLaunches(r.Context(), p.TenantID, kind, appViewLimit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"launches": rows})
}

func (s *Server) handleLocalAdmins(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.AppControlManage)
	if !ok {
		return
	}
	devices, changes, err := s.db.ListLocalAdmins(r.Context(), p.TenantID, 500)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"devices": devices, "changes": changes})
}

func (s *Server) handleAppControlStatus(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.AppControlManage)
	if !ok {
		return
	}
	rows, err := s.db.ListAppControlStatus(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"devices": rows})
}

func (s *Server) handleUnauthorizedSoftware(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.AppControlManage)
	if !ok {
		return
	}
	approvedOnly := r.URL.Query().Get("approved_only") == "true"
	rows, err := s.db.ListUnauthorizedSoftware(r.Context(), p.TenantID, approvedOnly, appViewLimit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"software": rows, "approved_only": approvedOnly})
}

type appAuthorizationRequest struct {
	DeviceID string `json:"device_id"`
	// RuleID authorizes what one rule blocks; SHA256 one executable (the
	// way to let one program through an allow list).
	RuleID   string `json:"rule_id"`
	SHA256   string `json:"sha256"`
	Duration string `json:"duration"`
	Reason   string `json:"reason"`
}

// handleCreateAppAuthorization lets a blocked program run on one device for
// an hour, a day or a week: an exception grant on the app_launch channel,
// signed into the device's exceptions document and revoked like any other
// (DELETE /api/v1/exceptions/grants/{id}).
func (s *Server) handleCreateAppAuthorization(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.AppControlManage)
	if !ok {
		return
	}
	var req appAuthorizationRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	deviceID, err := uuid.Parse(req.DeviceID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" || len(reason) > 500 {
		writeError(w, r, http.StatusBadRequest, "a reason is required (at most 500 characters)")
		return
	}
	if _, ok := store.ExceptionDuration(req.Duration); !ok {
		writeError(w, r, http.StatusBadRequest, "duration must be 1h, 1d or 1w")
		return
	}
	in := store.AppAuthorization{DeviceID: deviceID, Duration: req.Duration, By: p.UserID}
	switch {
	case req.RuleID != "" && req.SHA256 == "":
		id, err := uuid.Parse(req.RuleID)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed rule id")
			return
		}
		rules, err := s.db.ListAppRules(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for _, rule := range rules {
			if rule.ID == id {
				in.PolicyID, in.Label = id, "App control: "+rule.Match+" "+rule.Value
			}
		}
		if in.PolicyID == uuid.Nil {
			writeError(w, r, http.StatusNotFound, "no such rule")
			return
		}
	case req.SHA256 != "" && req.RuleID == "":
		sum := strings.ToLower(strings.TrimSpace(req.SHA256))
		if len(sum) != 64 || strings.Trim(sum, "0123456789abcdef") != "" {
			writeError(w, r, http.StatusBadRequest, "a SHA-256 is 64 hexadecimal characters")
			return
		}
		in.PolicyID = uuid.MustParse(protocol.AppAuthorizationID(sum))
		in.Label = "App control: program " + sum[:12]
	default:
		writeError(w, r, http.StatusBadRequest, "name either a rule_id or a sha256")
		return
	}
	if _, err := s.db.DeviceGroupOf(r.Context(), p.TenantID, deviceID); errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no such device")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	g, err := s.db.CreateAppAuthorization(r.Context(), p.TenantID, in, time.Now().UTC())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "app_control.authorization.create", "exception_grant", g.ID.String(), map[string]any{
		"device_id": deviceID.String(), "rule_id": req.RuleID, "sha256": req.SHA256,
		"duration": req.Duration, "reason": reason, "expires_at": g.ExpiresAt,
	})
	writeJSON(w, r, http.StatusCreated, g)
}
