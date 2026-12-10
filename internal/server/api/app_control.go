package api

import (
	"encoding/hex"
	"errors"
	"net/http"
	"path"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

type appRuleRequest struct {
	Match string `json:"match"`
	Value string `json:"value"`
	Note  string `json:"note"`
	// Action is block (the default) or allow.
	Action string `json:"action"`
}

// normaliseAppRule checks a rule and puts it in the form the agent matches:
// a lower-case SHA-256, an absolute path or glob, or a bare file name.
func normaliseAppRule(req appRuleRequest) (store.AppRule, string) {
	v := strings.TrimSpace(req.Value)
	note := strings.TrimSpace(req.Note)
	if len(note) > 500 {
		return store.AppRule{}, "the note is too long (at most 500 characters)"
	}
	if v == "" || len(v) > 1024 || strings.ContainsAny(v, "\x00\n\r") {
		return store.AppRule{}, "a value is required (at most 1,024 characters, one line)"
	}
	switch req.Match {
	case "sha256":
		v = strings.ToLower(v)
		if b, err := hex.DecodeString(v); err != nil || len(b) != 32 {
			return store.AppRule{}, "a SHA-256 is 64 hexadecimal characters"
		}
	case "path":
		if !strings.HasPrefix(v, "/") && !(len(v) > 2 && v[1] == ':' && (v[2] == '\\' || v[2] == '/')) {
			return store.AppRule{}, "a path must be absolute (it may use * and ? as wildcards)"
		}
		if _, err := path.Match(v, ""); err != nil {
			return store.AppRule{}, "the path pattern is malformed"
		}
	case "name":
		if strings.ContainsAny(v, `/\`) {
			return store.AppRule{}, "a name is the file name alone, like \"nc\" or \"anydesk.exe\""
		}
	case "publisher":
		// A Windows signer ("Contoso Ltd", or the full subject
		// "O=CONTOSO LTD, L=..., C=US" for AppLocker), a macOS developer
		// name, or a Linux package vendor or maintainer; '*' wildcards.
		if len(v) > 300 {
			return store.AppRule{}, "a publisher is at most 300 characters"
		}
	case "thumbprint":
		v = strings.ToUpper(strings.ReplaceAll(v, " ", ""))
		if b, err := hex.DecodeString(v); err != nil || len(b) != 20 {
			return store.AppRule{}, "a certificate thumbprint is 40 hexadecimal characters (SHA-1)"
		}
	case "team_id":
		v = strings.ToUpper(v)
		if len(v) != 10 || strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
			return store.AppRule{}, "an Apple team id is 10 letters and digits"
		}
	case "package":
		if len(v) > 200 || strings.ContainsAny(v, `/\ `) {
			return store.AppRule{}, "a package is a package name like \"netcat-openbsd\", or * for any packaged program"
		}
	default:
		return store.AppRule{}, "match must be sha256, path, name, publisher, thumbprint, team_id or package"
	}
	action := req.Action
	switch action {
	case "":
		action = "block"
	case "block", "allow":
	default:
		return store.AppRule{}, "action must be block or allow"
	}
	return store.AppRule{Match: req.Match, Value: v, Note: note, Action: action}, ""
}

func (s *Server) handleListAppRules(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.AppControlManage)
	if !ok {
		return
	}
	rules, err := s.db.ListAppRules(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"rules": rules, "max": store.MaxAppRules})
}

func (s *Server) handleAddAppRule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.AppControlManage)
	if !ok {
		return
	}
	var req appRuleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	rule, why := normaliseAppRule(req)
	if why != "" {
		writeError(w, r, http.StatusBadRequest, why)
		return
	}
	rule.CreatedBy = p.Email
	out, err := s.db.AddAppRule(r.Context(), p.TenantID, rule)
	switch {
	case errors.Is(err, store.ErrAppRuleExists):
		writeError(w, r, http.StatusConflict, "that rule already exists")
		return
	case errors.Is(err, store.ErrTooManyAppRule):
		writeError(w, r, http.StatusConflict, err.Error())
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "app_control.rule.add", "app_rule", out.ID.String(), map[string]any{
		"match": out.Match, "value": out.Value, "note": out.Note, "action": out.Action,
	})
	writeJSON(w, r, http.StatusCreated, out)
}

func (s *Server) handleDeleteAppRule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.AppControlManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rule id")
		return
	}
	out, err := s.db.DeleteAppRule(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrAppRuleMissing) {
		writeError(w, r, http.StatusNotFound, "no such rule")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "app_control.rule.delete", "app_rule", out.ID.String(), map[string]any{
		"match": out.Match, "value": out.Value,
	})
	w.WriteHeader(http.StatusNoContent)
}
