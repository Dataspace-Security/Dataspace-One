package infrapatch

import (
	"context"
	"errors"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/scripts"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// HostRunner runs a host step: one script from the tenant's library on one
// device, signed and delivered like any script run.
type HostRunner interface {
	// Script reads a library script (its current version) so a change can
	// be checked against it before approval.
	Script(ctx context.Context, tenantID, scriptID uuid.UUID) (ScriptInfo, error)
	// StartScript runs it on the device and returns the run id.
	StartScript(ctx context.Context, tenantID uuid.UUID, req HostStep) (uuid.UUID, error)
	// ScriptOutcome reads the device's result: done once it answered (or
	// the job expired), ok when it succeeded.
	ScriptOutcome(ctx context.Context, tenantID, runID, deviceID uuid.UUID) (done, ok bool, detail string, err error)
}

// ScriptInfo is what a change checks about a script.
type ScriptInfo struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	Version int       `json:"version"`
	Digest  string    `json:"digest"`
	Shell   string    `json:"shell"`
	Tier    string    `json:"tier"`
	Body    string    `json:"-"`
}

// HostStep is one script run a change starts.
type HostStep struct {
	ScriptID uuid.UUID
	// Version and Digest pin what was approved: a script revised after the
	// change was approved does not run in its place.
	Version  int
	Digest   string
	DeviceID uuid.UUID
	Reason   string
	// The change's requester and approver, carried into the run and its
	// audit row.
	Requester Actor
	Approver  Actor
	ChangeID  uuid.UUID
}

// ScriptHosts is the HostRunner backed by the script library.
type ScriptHosts struct {
	Svc *scripts.Service
	// Capability reports whether the workspace has scripts switched on
	// (Settings, Security controls); nil reads as off, as for the console.
	Capability func(ctx context.Context, tenantID uuid.UUID) (bool, error)
}

func (h ScriptHosts) Script(ctx context.Context, tenantID, scriptID uuid.UUID) (ScriptInfo, error) {
	if h.Svc == nil {
		return ScriptInfo{}, ErrNotConfigured
	}
	sc, err := h.Svc.DB().GetScript(ctx, tenantID, scriptID)
	if errors.Is(err, store.ErrScriptNotFound) {
		return ScriptInfo{}, errf(ErrInvalid, "script %s is not in the library", scriptID)
	}
	if err != nil {
		return ScriptInfo{}, err
	}
	if sc.ArchivedAt != nil {
		return ScriptInfo{}, errf(ErrInvalid, "script %q is archived", sc.Name)
	}
	if sc.Kind != store.ScriptKindSingle {
		return ScriptInfo{}, errf(ErrInvalid, "script %q is a detect/fix pair; a change step runs a single script", sc.Name)
	}
	v := sc.Current
	return ScriptInfo{ID: sc.ID, Name: sc.Name, Version: v.Version, Digest: v.Digest, Shell: v.Shell, Tier: v.Tier, Body: v.Body}, nil
}

func (h ScriptHosts) StartScript(ctx context.Context, tenantID uuid.UUID, req HostStep) (uuid.UUID, error) {
	if h.Svc == nil || !h.Svc.Ready() {
		return uuid.Nil, ErrNotConfigured
	}
	if h.Capability == nil {
		return uuid.Nil, errf(ErrForbidden, "scripts are switched off for this workspace (Settings, Security controls)")
	}
	on, err := h.Capability(ctx, tenantID)
	if err != nil {
		return uuid.Nil, err
	}
	if !on {
		return uuid.Nil, errf(ErrForbidden, "scripts are switched off for this workspace (Settings, Security controls)")
	}
	actor := func(a Actor) *scripts.Actor {
		out := &scripts.Actor{Email: a.Email}
		if a.UserID != uuid.Nil {
			id := a.UserID
			out.UserID = &id
		}
		return out
	}
	req1 := scripts.RunRequest{
		Actor:    *actor(req.Requester),
		ScriptID: req.ScriptID, Version: req.Version, Digest: req.Digest,
		DeviceIDs: []uuid.UUID{req.DeviceID}, Reason: req.Reason,
		Source: "infrapatch:" + req.ChangeID.String(), MaxDevices: 1,
		ApprovedBy: actor(req.Approver),
	}
	req1.Actor.AuditExtra = map[string]any{"infra_change": req.ChangeID.String()}
	run, err := h.Svc.Start(ctx, tenantID, req1)
	if err != nil {
		return uuid.Nil, fmt.Errorf("start script: %w", err)
	}
	return run.ID, nil
}

func (h ScriptHosts) ScriptOutcome(ctx context.Context, tenantID, runID, deviceID uuid.UUID) (bool, bool, string, error) {
	ts, err := h.Svc.DB().ScriptRunTargets(ctx, tenantID, runID, &deviceID)
	if err != nil {
		return false, false, "", err
	}
	if len(ts) == 0 {
		return true, false, "the run has no target for this device", nil
	}
	t := ts[0]
	detail := t.Error
	if t.ExitCode != nil {
		detail = fmt.Sprintf("exit %d %s", *t.ExitCode, t.Error)
	}
	switch t.Outcome {
	case store.ScriptOutcomeQueued:
		return false, false, "", nil
	case store.ScriptOutcomeOK, store.ScriptOutcomeFixed, store.ScriptOutcomeCompliant:
		return true, true, detail, nil
	}
	return true, false, t.Outcome + ": " + detail, nil
}
