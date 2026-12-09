package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/enrolcode"
	"github.com/dataspace-security/dssone/internal/server/agentpush"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Installing the agent over SSH from the console (agentpush). Off unless the
// server runs with -agent-push. Two steps: probe reads the machine's host key
// for the administrator to confirm; push sends the credential only to a host
// presenting that key. Credentials are used for the one connection and never
// stored, logged or audited.

type agentPushRequest struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	PrivateKey    string `json:"private_key"`
	Passphrase    string `json:"passphrase"`
	HostKeySHA256 string `json:"host_key_sha256"`
	Reason        string `json:"reason"`
	// OS is "linux" (default) or "windows" (its built-in OpenSSH server).
	OS string `json:"os"`
}

var (
	pushUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	// Windows: user, DOMAIN\user or user@domain.
	pushWinUserRe = regexp.MustCompile(`^(?:[A-Za-z0-9._-]{1,63}\\)?[A-Za-z0-9._ -]{1,64}(?:@[A-Za-z0-9.-]{1,253})?$`)
)

func (s *Server) agentPushGate(w http.ResponseWriter, r *http.Request) (tenancy.Principal, agentPushRequest, bool) {
	var req agentPushRequest
	p, ok := s.adminOr403(w, r)
	if !ok {
		return p, req, false
	}
	if !s.agentPush {
		writeError(w, r, http.StatusNotFound, "pushing the agent is not enabled on this server (start it with -agent-push)")
		return p, req, false
	}
	if p.Partner {
		writeError(w, r, http.StatusForbidden, "partner staff cannot push the agent")
		return p, req, false
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return p, req, false
	}
	req.Host = strings.TrimSpace(req.Host)
	if req.Port == 0 {
		req.Port = 22
	}
	if req.Host == "" || len(req.Host) > 253 {
		writeError(w, r, http.StatusBadRequest, "a host is required")
		return p, req, false
	}
	return p, req, true
}

func pushError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, agentpush.ErrHostRefused):
		writeError(w, r, http.StatusBadRequest, "that address may not be pushed to (loopback, link-local and metadata addresses are refused)")
	case errors.Is(err, agentpush.ErrHostKey):
		writeError(w, r, http.StatusConflict, "the machine presented a different host key than the one confirmed; nothing was sent to it")
	case errors.Is(err, agentpush.ErrNoCredential):
		writeError(w, r, http.StatusBadRequest, "a password or a private key is required")
	default:
		writeError(w, r, http.StatusBadGateway, err.Error())
	}
}

// handleAgentPushProbe returns the host key fingerprint to confirm.
func (s *Server) handleAgentPushProbe(w http.ResponseWriter, r *http.Request) {
	_, req, ok := s.agentPushGate(w, r)
	if !ok {
		return
	}
	fp, kt, err := agentpush.Probe(r.Context(), req.Host, req.Port)
	if err != nil {
		pushError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"host_key_sha256": fp, "key_type": kt})
}

func (s *Server) handleAgentPush(w http.ResponseWriter, r *http.Request) {
	p, req, ok := s.agentPushGate(w, r)
	if !ok {
		return
	}
	if !s.requireStepUp(w, r, p, "devices.push") {
		return
	}
	switch req.OS {
	case "", "linux":
		req.OS = "linux"
	case "windows":
	default:
		writeError(w, r, http.StatusBadRequest, "os must be linux or windows")
		return
	}
	if (req.OS == "linux" && !pushUserRe.MatchString(req.Username)) ||
		(req.OS == "windows" && !pushWinUserRe.MatchString(req.Username)) {
		writeError(w, r, http.StatusBadRequest, "a valid user name is required")
		return
	}
	if !strings.HasPrefix(req.HostKeySHA256, "SHA256:") {
		writeError(w, r, http.StatusBadRequest, "confirm the machine's host key first")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" || len(reason) > 500 {
		writeError(w, r, http.StatusBadRequest, "a reason is required (at most 500 characters)")
		return
	}
	if req.Password == "" && req.PrivateKey == "" {
		writeError(w, r, http.StatusBadRequest, "a password or a private key is required")
		return
	}
	if s.installerURL == "" || s.agentURL == "" || s.enrollment == nil {
		writeError(w, r, http.StatusServiceUnavailable, "this server does not serve the agent packages, so it has nothing to install")
		return
	}

	// A code for exactly this machine: one use, one hour.
	plaintext, tok, err := s.enrollment.CreateToken(r.Context(), store.EnrollmentToken{
		TenantID: p.TenantID, Label: "pushed to " + req.Host, MaxUses: 1,
		ExpiresAt: time.Now().Add(time.Hour), CreatedBy: &p.UserID,
	}, p.Email)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	code, err := enrolcode.Encode(s.agentURL, plaintext)
	if err != nil || !regexp.MustCompile(`^[A-Za-z0-9._~:-]+$`).MatchString(code) {
		_ = s.db.RevokeEnrollmentToken(r.Context(), p.TenantID, tok.ID, time.Now())
		writeError(w, r, http.StatusInternalServerError, "could not make an enrolment code")
		return
	}
	command, script := agentpush.LinuxShell, agentpush.Script(s.installerURL, code)
	if req.OS == "windows" {
		command, script = agentpush.WindowsShell, agentpush.WindowsScript(s.installerURL, code)
	}
	res, runErr := agentpush.RunWith(r.Context(), agentpush.Target{
		Host: req.Host, Port: req.Port, User: req.Username,
		Password: req.Password, PrivateKey: req.PrivateKey, Passphrase: req.Passphrase,
		HostKeySHA256: req.HostKeySHA256,
	}, command, script)
	if runErr != nil || res.ExitCode != 0 {
		// The code must not outlive a failed push.
		_ = s.db.RevokeEnrollmentToken(r.Context(), p.TenantID, tok.ID, time.Now())
	}
	s.auditOn(r, p, "device.push", "host", req.Host, map[string]any{
		"port": req.Port, "os": req.OS, "username": req.Username, "host_key_sha256": req.HostKeySHA256,
		"reason": reason, "token_id": tok.ID.String(), "exit_code": res.ExitCode,
		"error": errString(runErr), "auth": map[bool]string{true: "key", false: "password"}[req.PrivateKey != ""],
	})
	if runErr != nil {
		pushError(w, r, runErr)
		return
	}
	status := http.StatusOK
	if res.ExitCode != 0 {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, r, status, map[string]any{"exit_code": res.ExitCode, "output": res.Output})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
