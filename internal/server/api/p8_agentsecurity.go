package api

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// gaps-p8, GC5: agent security detail.
//
//	GET /api/v1/security/agent/detail   admins and auditors
//	    device certificate expiry and renewal, the rotation clocks, the
//	    rotation schedule, the agent update mode and the server certificate.
//	PUT /api/v1/security/agent/policy   {auto_rotate?, rotate_every_days?, update_mode?}
//	    the schedule: the owner, with step-up, and behind a second person
//	    when agent.secrets.rotate needs one; the update mode: rollout.manage,
//	    the permission that halts an update by hand.
//
// Rotating one kind of secret is POST /api/v1/security/agent/rotate with
// {"scope": "codes" | "certificates"} (tamper.go).

func (s *Server) p8AgentSecurityRoutes() {
	s.mux.Handle("GET /api/v1/security/agent/detail", s.authenticated(s.handleAgentSecurityDetail))
	s.mux.Handle("PUT /api/v1/security/agent/policy", s.authenticated(s.handlePutAgentSecurityPolicy))
}

// p8ServerCerts holds each Server's agent listener certificate, kept beside
// the Server rather than in it so this package's additions stay in its own
// files.
var p8ServerCerts sync.Map

// agentServerCert is the agent listener's certificate, when this process
// loaded it.
type agentServerCert struct {
	cert     *x509.Certificate
	agentURL string
}

// SetAgentServerCertificate records the agent listener's certificate so
// Security controls can say what it covers and when it expires. A process
// without the agent listener's certificate leaves it unset, and the page
// says so.
func (s *Server) SetAgentServerCertificate(cert *x509.Certificate, agentURL string) {
	if cert == nil {
		return
	}
	p8ServerCerts.Store(s, &agentServerCert{cert: cert, agentURL: agentURL})
}

// serverCertJSON is the Server certificate row.
type serverCertJSON struct {
	// Host is the agent address's host; Names the names the certificate
	// covers.
	Host      string    `json:"host,omitempty"`
	Subject   string    `json:"subject"`
	Names     []string  `json:"names"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	// SelfSigned is a certificate that signed itself: agents trust it only
	// because it is pinned, not through a public CA.
	SelfSigned bool `json:"self_signed"`
	// Source is where it comes from: the deployment's own certificate file.
	// DSS ONE does not renew it.
	Source string `json:"source"`
	// CoversHost says the certificate names the agent address's host.
	CoversHost bool `json:"covers_host"`
}

func (s *Server) serverCertStatus() *serverCertJSON {
	raw, ok := p8ServerCerts.Load(s)
	if !ok {
		return nil
	}
	v := raw.(*agentServerCert)
	c := v.cert
	out := &serverCertJSON{
		Subject: c.Subject.CommonName, Names: append([]string{}, c.DNSNames...),
		Issuer: c.Issuer.CommonName, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		SelfSigned: c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil,
		Source:     "deployment",
	}
	for _, ip := range c.IPAddresses {
		out.Names = append(out.Names, ip.String())
	}
	if u, err := url.Parse(v.agentURL); err == nil && u.Hostname() != "" {
		out.Host = u.Hostname()
		out.CoversHost = c.VerifyHostname(out.Host) == nil
	}
	return out
}

// handleAgentSecurityDetail is the certificate and schedule picture.
func (s *Server) handleAgentSecurityDetail(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	now := time.Now()
	policy, err := s.db.GetAgentSecurityPolicy(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	clocks, err := s.db.GetRotationClocks(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	certs, err := s.db.DeviceCertSummaryFor(r.Context(), p.TenantID, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := map[string]any{
		"policy":                    policy,
		"rotation":                  clocks,
		"certificates":              certs,
		"device_cert_validity_days": int(pki.DeviceCertValidity / (24 * time.Hour)),
		"server_certificate":        s.serverCertStatus(),
		"available":                 s.tamper.Ready(),
	}
	if next := store.NextAutoRotation(policy, clocks.SecretsRotatedAt); next != nil {
		body["next_auto_rotation"] = next
	}
	writeJSON(w, r, http.StatusOK, body)
}

type agentPolicyRequest struct {
	AutoRotate      *bool   `json:"auto_rotate"`
	RotateEveryDays *int    `json:"rotate_every_days"`
	UpdateMode      *string `json:"update_mode"`
	Reason          string  `json:"reason"`
}

// handlePutAgentSecurityPolicy changes the schedule or the update mode.
func (s *Server) handlePutAgentSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	var req agentPolicyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if req.AutoRotate == nil && req.RotateEveryDays == nil && req.UpdateMode == nil {
		writeError(w, r, http.StatusBadRequest, "nothing to change")
		return
	}
	if req.RotateEveryDays != nil && !store.ValidRotateEvery(*req.RotateEveryDays) {
		writeError(w, r, http.StatusBadRequest, "rotate_every_days must be 30, 90, 180 or 365")
		return
	}
	if req.UpdateMode != nil && *req.UpdateMode != store.AgentUpdateAutomatic && *req.UpdateMode != store.AgentUpdateHoldAtPilot {
		writeError(w, r, http.StatusBadRequest, "update_mode must be automatic or hold_at_pilot")
		return
	}
	schedule := req.AutoRotate != nil || req.RotateEveryDays != nil
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	if req.UpdateMode != nil {
		// The permission that halts an update by hand.
		var ok bool
		if p, ok = s.require(w, r, rbac.RolloutManage); !ok {
			return
		}
	}
	if schedule {
		// The schedule rotates every agent secret on its own: the same bar
		// as a rotation by hand.
		var ok bool
		if p, ok = s.requireRole(w, r, "owner"); !ok {
			return
		}
		if !s.tamper.Ready() {
			writeError(w, r, http.StatusServiceUnavailable, "rotating agent secrets needs a key encryption key on this deployment")
			return
		}
		if !s.requireStepUp(w, r, p, "agent.secrets.rotate") {
			return
		}
		if req.AutoRotate != nil && *req.AutoRotate {
			every := 0
			if req.RotateEveryDays != nil {
				every = *req.RotateEveryDays
			}
			// Turning the schedule on is a standing rotation: when the
			// workspace puts rotation behind a second person, so is this --
			// whatever else the request carries. An approval replays only
			// the schedule, so a request that also changes the update mode
			// is refused rather than half-applied (gaps security H1).
			if req.UpdateMode != nil {
				mode, err := s.changes.Mode(r.Context(), p.TenantID, store.ChangeActionAgentSecretsRotate)
				if err != nil {
					s.fail(w, r, err)
					return
				}
				if mode == store.ChangeModeTwoPerson {
					writeError(w, r, http.StatusBadRequest,
						"Turning on automatic rotation needs a second person in this workspace. "+
							"Change the update mode in its own request.")
					return
				}
			}
			if s.gateChange(w, r, p, store.ChangeActionAgentSecretsRotate,
				rotateParams{Scope: rotateScopeSchedule, EveryDays: every}, strings.TrimSpace(req.Reason)) {
				return
			}
		}
	}
	_, after, err := s.db.SetAgentSecurityPolicy(r.Context(), p.TenantID, store.AgentSecurityPolicyChange{
		AutoRotate: req.AutoRotate, RotateEveryDays: req.RotateEveryDays, UpdateMode: req.UpdateMode,
	}, p.UserID, func(before, after store.AgentSecurityPolicy) store.AuditEntry {
		return s.p8AuditEntry(r, p, "agent.security_policy", "tenant", p.TenantID.String(), map[string]any{
			"reason": strings.TrimSpace(req.Reason),
		}, agentPolicyView(before), agentPolicyView(after))
	}, time.Now())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"policy": after})
}

// agentPolicyView is the part of the policy the Audit log diffs.
func agentPolicyView(p store.AgentSecurityPolicy) map[string]any {
	return map[string]any{
		"auto_rotate": p.AutoRotate, "rotate_every_days": p.RotateEveryDays, "update_mode": p.UpdateMode,
	}
}

// p8AuditEntry builds an audit row with before/after for a store function
// that appends it inside its own transaction.
func (s *Server) p8AuditEntry(r *http.Request, p tenancy.Principal, action, targetType, target string,
	detail map[string]any, before, after any) store.AuditEntry {
	if detail == nil {
		detail = map[string]any{}
	}
	if p.ElevationGrantID != uuid.Nil {
		detail["elevation_grant"] = p.ElevationGrantID.String()
	}
	if stepUp := stepUpAuditDetail(r.Context()); stepUp != nil {
		detail["step_up"] = stepUp
	}
	body, _ := json.Marshal(detail)
	b, _ := json.Marshal(before)
	a, _ := json.Marshal(after)
	uid := p.UserID
	return store.AuditEntry{
		ActorID: &uid, ActorEmail: p.Email, Action: action, TargetType: targetType,
		TargetID: target, Detail: body, Before: b, After: a,
	}
}
