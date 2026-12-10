package api

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/connectors"
	"github.com/dataspace-security/dssone/internal/server/remediation"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Discovery remediation for cloud and database findings (PRD 39 with the
// connectors of PRD 2.7).
//
// Discovery remediation acts through the endpoint agent: encrypt, move,
// quarantine or delete a file on a device's own disk. A finding a cloud or
// database connector made (source "connector") has no device; what can be
// done about it is the connector's own provider actions -- remove a public
// link, restrict external sharing, apply the provider's label, tell the
// owner -- and only when that connector's remediate switch is on. So the
// remediation preview and run, given connector findings, route them to the
// connector (s.connectors.Remediate) instead of planning device commands,
// and a finding's remediation history is the connector's record of what it
// did. Endpoint and connector findings are not mixed in one run: what each
// can do differs, and the preview has to say what will happen.

// maxConnectorRun bounds one run over connector findings: each is a call to
// the provider made while the request waits.
const maxConnectorRun = 200

// connectorRemediationAction is the connector action a remediation action
// means for a cloud or database finding, if any.
func connectorRemediationAction(action string) (string, bool) {
	switch action {
	case connectors.ActionRemovePublicLink, connectors.ActionRestrictExternal,
		connectors.ActionApplyLabel, connectors.ActionNotifyOwner:
		return action, true
	case store.RemediateLabel:
		return connectors.ActionApplyLabel, true
	}
	return "", false
}

// errMixedSources is a run naming endpoint and connector findings together.
var errMixedSources = errors.New("remediate endpoint findings and cloud or database findings in separate runs: what each can do differs")

// errConnectorAction is a device action asked of a connector finding.
var errConnectorAction = errors.New("a cloud or database finding can have its public link removed, its external sharing restricted, the provider label applied, or its owner told -- not a device action")

// connectorTarget is one connector finding a run would act on.
type connectorTarget struct {
	finding   store.ConnectorFinding
	connector store.Connector
}

// ConnectorCount is how many files of a run are in one connector.
type ConnectorCount struct {
	ConnectorID uuid.UUID `json:"connector_id"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Remediate   bool      `json:"remediate"`
	Files       int       `json:"files"`
}

// connectorPreview is the dry run of a connector run, shaped like the
// endpoint preview so the console draws both the same way.
type connectorPreview struct {
	remediation.Preview
	Source          string           `json:"source"`
	ConnectorAction string           `json:"connector_action"`
	Connectors      []ConnectorCount `json:"connectors"`
}

// connectorFindingIDs splits a request's named findings: ok is true when
// they are all connector findings, false when none are, and an error when
// they are mixed. A filter that names no findings is the endpoint path.
func (s *Server) connectorFindingIDs(ctx context.Context, tenantID uuid.UUID, req remediation.Request) ([]uuid.UUID, bool, error) {
	if len(req.Filter.FindingIDs) == 0 {
		return nil, false, nil
	}
	found, err := s.db.FindingsByID(ctx, tenantID, req.Filter.FindingIDs)
	if err != nil {
		return nil, false, err
	}
	var conn []uuid.UUID
	endpoint := 0
	for _, f := range found {
		if f.Source == "connector" {
			conn = append(conn, f.ID)
		} else {
			endpoint++
		}
	}
	switch {
	case len(conn) == 0:
		return nil, false, nil
	case endpoint > 0:
		return nil, false, errMixedSources
	}
	return conn, true, nil
}

// planConnectorRun previews a run over connector findings.
func (s *Server) planConnectorRun(ctx context.Context, tenantID uuid.UUID, req remediation.Request, ids []uuid.UUID) (connectorPreview, []connectorTarget, error) {
	action, ok := connectorRemediationAction(req.Action)
	if !ok {
		return connectorPreview{}, nil, errConnectorAction
	}
	pv := connectorPreview{
		Preview: remediation.Preview{Action: req.Action, Matched: len(ids), MaxTargets: maxConnectorRun,
			OverLimit: len(ids) > maxConnectorRun, SamplePaths: []string{}, Devices: []remediation.DeviceCount{},
			Skipped: []remediation.Skip{}},
		Source: "connector", ConnectorAction: action, Connectors: []ConnectorCount{},
	}
	conns := map[uuid.UUID]store.Connector{}
	counts := map[uuid.UUID]*ConnectorCount{}
	skipped := map[string]int{}
	var chosen []connectorTarget
	for _, id := range ids {
		if len(chosen) >= maxConnectorRun {
			break
		}
		f, err := s.db.ConnectorFindingByID(ctx, tenantID, id)
		if errors.Is(err, store.ErrNoConnectorFinding) {
			continue
		}
		if err != nil {
			return connectorPreview{}, nil, err
		}
		c, ok := conns[f.ConnectorID]
		if !ok {
			if c, err = s.db.GetConnector(ctx, tenantID, f.ConnectorID); err != nil {
				return connectorPreview{}, nil, err
			}
			conns[f.ConnectorID] = c
		}
		cc, ok := counts[c.ID]
		if !ok {
			cc = &ConnectorCount{ConnectorID: c.ID, Name: c.Name, Kind: c.Kind, Remediate: c.Remediate}
			counts[c.ID] = cc
		}
		switch {
		case !c.Remediate:
			// The connector's remediate switch: off means it never writes
			// to the provider, from here or from its schedule.
			skipped["the connector is monitor-only; turn on remediation on the connector to act"]++
			continue
		case action == connectors.ActionNotifyOwner && s.connectorOwner(ctx, tenantID, f.Owner) == "":
			skipped["the provider names no owner who can be reached by email"]++
			continue
		case action == connectors.ActionRemovePublicLink && f.Exposure != connectors.ExposurePublic:
			skipped["not shared by public link"]++
			continue
		}
		cc.Files++
		chosen = append(chosen, connectorTarget{finding: f, connector: c})
		if len(pv.SamplePaths) < remediation.SampleSize {
			pv.SamplePaths = append(pv.SamplePaths, f.Path)
		}
	}
	for _, cc := range counts {
		pv.Connectors = append(pv.Connectors, *cc)
	}
	for why, n := range skipped {
		pv.Skipped = append(pv.Skipped, remediation.Skip{Reason: why, Files: n})
	}
	pv.Eligible = len(chosen)
	return pv, chosen, nil
}

// connectorOwner resolves a connector finding's owner to an address the
// owner notice can go to. A provider usually names the owner by address; a
// database or a provider that gives a logon name is matched to one of the
// workspace's accounts the way clean-up tasks match a device's user
// (store.AccountForUserRef: one account or nobody). "" is nobody.
func (s *Server) connectorOwner(ctx context.Context, tenantID uuid.UUID, owner string) string {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return ""
	}
	if a, err := mail.ParseAddress(owner); err == nil && a.Address == owner {
		return owner
	}
	acct, err := s.db.AccountForUserRef(ctx, tenantID, owner)
	if err != nil || acct.SubjectEmail == "" {
		return ""
	}
	return acct.SubjectEmail
}

// runConnectorRemediation carries out a previewed connector run. Each
// action is recorded and audited by the connector service
// (connector.remediate); the run itself is audited once here.
func (s *Server) runConnectorRemediation(r *http.Request, p tenancy.Principal, req remediation.Request, ids []uuid.UUID) (map[string]any, error) {
	ctx := r.Context()
	req.Reason = strings.TrimSpace(req.Reason)
	if len([]rune(req.Reason)) < 10 {
		return nil, remediation.ErrReason
	}
	pv, targets, err := s.planConnectorRun(ctx, p.TenantID, req, ids)
	if err != nil {
		return nil, err
	}
	switch {
	case pv.OverLimit:
		return nil, remediation.ErrTooMany
	case pv.Eligible == 0:
		return nil, remediation.ErrNothingToDo
	case req.ExpectCount != pv.Eligible:
		return nil, remediation.ErrCountChanged
	}
	if s.connectors == nil {
		return nil, remediation.ErrNotConfigured
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	by := p.UserID
	results := make([]store.ConnectorAction, 0, len(targets))
	done, failed := 0, 0
	for _, t := range targets {
		f := t.finding
		if pv.ConnectorAction == connectors.ActionNotifyOwner {
			f.Owner = s.connectorOwner(rctx, p.TenantID, f.Owner)
		}
		rec, err := s.connectors.Remediate(rctx, t.connector, f, pv.ConnectorAction, connectors.Actor{ID: &by, Email: p.Email})
		if err != nil {
			// Monitor-only since the preview, or the provider could not be
			// opened: recorded as a failed result for this file, and the
			// run goes on.
			fid := f.ID
			rec = store.ConnectorAction{ConnectorID: t.connector.ID, FindingID: &fid, ItemRef: f.ItemRef, Path: f.Path,
				Action: pv.ConnectorAction, Status: "failed", Detail: connectors.PublicError(err)}
		}
		if rec.Status == "done" {
			done++
		} else {
			failed++
		}
		results = append(results, rec)
	}
	s.auditOn(r, p, "discovery.remediate.connector", "remediation_batch", "", map[string]any{
		"action": req.Action, "connector_action": pv.ConnectorAction, "files": len(targets),
		"done": done, "not_done": failed, "reason": req.Reason,
	})
	return map[string]any{
		"preview": pv, "status": "done", "source": "connector", "connector_actions": results,
		"done": done, "not_done": failed,
	}, nil
}

// connectorRemediationError answers the routing errors; anything else is
// the endpoint path's.
func (s *Server) connectorRemediationError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errMixedSources), errors.Is(err, errConnectorAction):
		writeError(w, r, http.StatusBadRequest, err.Error())
	default:
		s.remediationError(w, r, err)
	}
}

// connectorFindingRemediation answers GET /api/v1/findings/{id}/remediation
// for a connector finding: what the connector did about it, what it can do,
// and whether its remediate switch allows it. handled is false for an
// endpoint finding.
func (s *Server) connectorFindingRemediation(w http.ResponseWriter, r *http.Request, p tenancy.Principal, id uuid.UUID) bool {
	f, err := s.db.ConnectorFindingByID(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrNoConnectorFinding) {
		return false
	}
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	c, err := s.db.GetConnector(r.Context(), p.TenantID, f.ConnectorID)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	history, err := s.db.ConnectorActionsForFinding(r.Context(), p.TenantID, id, 100)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	available := []string{}
	if c.Remediate {
		available = append(available, connectors.ActionApplyLabel, connectors.ActionNotifyOwner, connectors.ActionRestrictExternal)
		if f.Exposure == connectors.ExposurePublic {
			available = append(available, connectors.ActionRemovePublicLink)
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"source": "connector", "actions": []store.RemediationAction{}, "connector_actions": history,
		"connector":         map[string]any{"id": c.ID, "name": c.Name, "kind": c.Kind, "remediate": c.Remediate},
		"available_actions": available, "owner": s.connectorOwner(r.Context(), p.TenantID, f.Owner),
	})
	return true
}

// notifyConnectorOwner is the owner workflow for one connector finding:
// the connector's notify_owner to the owner the provider names, resolved by
// connectorOwner. Writing to a person on the workspace's behalf through a
// connector is the connector's remediation, so it is an administrator's act
// (as on the connector's own findings page) and needs the remediate switch;
// otherwise the returned record says why nothing was sent.
func (s *Server) notifyConnectorOwner(r *http.Request, p tenancy.Principal, findingID uuid.UUID) store.ConnectorAction {
	fid := findingID
	rec := store.ConnectorAction{FindingID: &fid, Action: connectors.ActionNotifyOwner, Status: "unsupported"}
	f, err := s.db.ConnectorFindingByID(r.Context(), p.TenantID, findingID)
	if err != nil {
		rec.Detail = "the finding could not be read"
		return rec
	}
	rec.ConnectorID, rec.ItemRef, rec.Path = f.ConnectorID, f.ItemRef, f.Path
	if !p.IsAdmin() {
		rec.Detail = "an administrator asks the owner of a cloud or database finding"
		return rec
	}
	c, err := s.db.GetConnector(r.Context(), p.TenantID, f.ConnectorID)
	if err != nil || s.connectors == nil {
		rec.Detail = "the connector could not be read"
		return rec
	}
	if f.Owner = s.connectorOwner(r.Context(), p.TenantID, f.Owner); f.Owner == "" {
		rec.Detail = "the provider names no owner who can be reached by email"
		return rec
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	by := p.UserID
	out, err := s.connectors.Remediate(ctx, c, f, connectors.ActionNotifyOwner, connectors.Actor{ID: &by, Email: p.Email})
	if err != nil {
		rec.Detail = connectors.PublicError(err)
		return rec
	}
	return out
}
