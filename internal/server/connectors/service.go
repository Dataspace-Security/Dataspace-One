package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Service is what the API and the worker share: the store, the sealer that
// holds the credentials, the outbound address policy, and the mail relay
// for owner notices.
type Service struct {
	DB     *store.DB
	Sealer pki.Sealer
	Env    *Env
	// Mail sends owner notices; nil makes notify_owner unsupported.
	Mail mailer.Sender
	// Registry is the detection engine; nil is the built-in detectors.
	Registry *detection.Registry
	// NewProvider builds a provider; nil is New. Tests replace it.
	NewProvider func(kind string, cfg Config, secret []byte, env *Env) (Provider, error)
}

// ErrMonitorOnly is a remediation asked of a connector whose remediate
// switch is off.
var ErrMonitorOnly = errors.New("connectors: this connector is monitor-only; turn on remediation to act on findings")

// Open builds the provider for a stored connector.
func (s *Service) Open(ctx context.Context, c store.Connector) (Provider, Config, error) {
	var cfg Config
	if err := json.Unmarshal(c.Config, &cfg); err != nil {
		return nil, Config{}, errors.New("connectors: the stored settings are unreadable")
	}
	if err := cfg.Validate(c.Kind); err != nil {
		return nil, Config{}, err
	}
	if s.Sealer == nil {
		return nil, Config{}, errors.New("connectors: no key encryption key is configured")
	}
	secret, err := s.Sealer.Open(ctx, c.SecretSealed)
	if err != nil {
		return nil, Config{}, errors.New("connectors: the stored credential could not be unsealed")
	}
	build := s.NewProvider
	if build == nil {
		build = New
	}
	p, err := build(c.Kind, cfg, secret, s.Env)
	if err != nil {
		return nil, Config{}, err
	}
	return p, cfg, nil
}

// Test checks a stored connector's credential and scope.
func (s *Service) Test(ctx context.Context, c store.Connector) error {
	p, _, err := s.Open(ctx, c)
	if err != nil {
		return err
	}
	return p.Test(ctx)
}

// Target is the finding an action is applied to.
type Target struct {
	FindingID *uuid.UUID
	Ref       string
	Path      string
	Label     string
	Owner     string
	Exposure  string
}

// Actor is who asked: a console user, or nobody (the schedule).
type Actor struct {
	ID    *uuid.UUID
	Email string
}

// Remediate applies one action to a finding from the console. It refuses
// when the connector is monitor-only; otherwise the attempt -- done,
// failed or unsupported -- is recorded and audited either way.
func (s *Service) Remediate(ctx context.Context, c store.Connector, f store.ConnectorFinding, action string, by Actor) (store.ConnectorAction, error) {
	if !ValidAction(action) {
		return store.ConnectorAction{}, fmt.Errorf("connectors: %q is not an action", action)
	}
	if !c.Remediate {
		return store.ConnectorAction{}, ErrMonitorOnly
	}
	p, cfg, err := s.Open(ctx, c)
	if err != nil {
		return store.ConnectorAction{}, err
	}
	id := f.ID
	return s.act(ctx, p, cfg, c, Target{FindingID: &id, Ref: f.ItemRef, Path: f.Path, Label: f.Label,
		Owner: f.Owner, Exposure: f.Exposure}, action, "console", by)
}

// act carries out an action and records it. The returned record says how
// it went; the error is only for failing to record it.
func (s *Service) act(ctx context.Context, p Provider, cfg Config, c store.Connector, t Target, action, origin string, by Actor) (store.ConnectorAction, error) {
	status, detail := s.perform(ctx, p, cfg, t, action)
	rec, err := s.DB.RecordConnectorAction(ctx, store.ConnectorAction{
		TenantID: c.TenantID, ConnectorID: c.ID, FindingID: t.FindingID, ItemRef: t.Ref, Path: t.Path,
		Action: action, Status: status, Detail: detail, Origin: origin, RequestedBy: by.ID,
	})
	if err != nil {
		return store.ConnectorAction{}, err
	}
	result := "success"
	if status != "done" {
		result = "failed"
	}
	auditDetail, _ := json.Marshal(map[string]any{
		"connector": c.Name, "kind": c.Kind, "action": action, "status": status, "detail": detail,
		"path": t.Path, "label": t.Label, "exposure": t.Exposure, "origin": origin,
	})
	if _, err := s.DB.AppendAudit(ctx, store.AuditEntry{
		TenantID: c.TenantID, ActorID: by.ID, ActorEmail: by.Email,
		Action: "connector.remediate", TargetType: "connector_finding", TargetID: t.Ref,
		Detail: auditDetail, Result: result,
	}); err != nil {
		return rec, fmt.Errorf("connectors: audit the action: %w", err)
	}
	return rec, nil
}

func (s *Service) perform(ctx context.Context, p Provider, cfg Config, t Target, action string) (status, detail string) {
	if action == ActionNotifyOwner {
		return s.notifyOwner(ctx, t)
	}
	rem, ok := p.(Remediator)
	if !ok {
		return "unsupported", "this kind of connector cannot change sharing or labels"
	}
	switch action {
	case ActionRemovePublicLink, ActionRestrictExternal:
		want := ExposurePublic
		if action == ActionRestrictExternal {
			want = ExposureExternal
		}
		// Read the sharing now rather than trust the finding's copy: it may
		// have changed since the sync, and the ids are not stored.
		shares, err := p.Shares(ctx, t.Ref, t.Owner)
		if err != nil {
			return "failed", PublicError(err)
		}
		var targets []Share
		for _, sh := range shares {
			if sh.Scope == want {
				targets = append(targets, sh)
			}
		}
		if len(targets) == 0 {
			return "done", "nothing to remove: no " + want + " sharing found"
		}
		if err := rem.RemoveShares(ctx, t.Ref, targets); err != nil {
			if errors.Is(err, ErrUnsupported) {
				return "unsupported", PublicError(err)
			}
			return "failed", PublicError(err)
		}
		return "done", fmt.Sprintf("removed %d %s grant(s)", len(targets), want)
	case ActionApplyLabel:
		labelID := cfg.Labels[t.Label]
		if labelID == "" {
			return "unsupported", "no provider label is mapped for " + t.Label
		}
		if err := rem.ApplyLabel(ctx, t.Ref, labelID); err != nil {
			if errors.Is(err, ErrUnsupported) {
				return "unsupported", PublicError(err)
			}
			return "failed", PublicError(err)
		}
		return "done", "applied the provider label mapped for " + t.Label
	}
	return "unsupported", "unknown action"
}

func (s *Service) notifyOwner(ctx context.Context, t Target) (string, string) {
	if s.Mail == nil {
		return "unsupported", "no mail relay is configured"
	}
	if !isEmail(t.Owner) {
		return "unsupported", "the owner has no email address in the provider's metadata"
	}
	exposure := t.Exposure
	if exposure == "" {
		exposure = "not known"
	}
	body := strings.Join([]string{
		"A data protection scan found sensitive information in a file you own.",
		"",
		"File: " + t.Path,
		"Classification: " + t.Label,
		"Sharing: " + exposure,
		"",
		"Please check that it needs to be kept, and that it is shared only with people who need it.",
		"Your security team can see this finding; no file content was copied.",
	}, "\n")
	if err := s.Mail.Send(ctx, t.Owner, "Sensitive data found in a file you own", body); err != nil {
		return "failed", "the mail relay did not accept the notice"
	}
	return "done", "notice sent to " + t.Owner
}

// autoActionsFor is the configured auto actions a finding matches.
func autoActionsFor(cfg Config, label, exposure string) []string {
	rank, ok := labelRank(label)
	if !ok {
		// A custom label: compare by the engine's rank via name only when
		// built in; custom labels match nothing automatically.
		return nil
	}
	var out []string
	for _, a := range cfg.AutoActions {
		min, _ := labelRank(a.MinLabel)
		if rank < min {
			continue
		}
		if a.Exposure != "" && exposureRank(exposure) < exposureRank(a.Exposure) {
			continue
		}
		out = append(out, a.Action)
	}
	return out
}
