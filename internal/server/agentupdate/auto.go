package agentupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Automatic agent updates (0634).
//
// A workspace with "Automatic agent updates" on starts an update by itself
// when the server has a release newer than the fleet's that no update has
// been started with: at standard speed, so it enters the pilot ring and
// widens ring by ring on the soak, reporting floor and health gates that a
// started-by-hand update has, inside the promotion window, and halts itself
// when the devices that took it fail. Each release is started once: a halted
// or rolled-back version is never started again by the updater, and a person
// can always start, promote, halt or roll back by hand.
//
// A device set to always automatic is offered the newest release on its own
// as soon as the server has it (unless that version was halted or rolled
// back), and does not wait for its ring; a held device is offered nothing by
// its ring. "Update now" on the device page offers one device a version
// immediately whatever its mode.

// AutoInterval is how often the automatic updater looks for new releases.
const AutoInterval = 5 * time.Minute

// AutoStartedBy is the actor recorded for an update the updater started.
const AutoStartedBy = "automatic agent updates"

// AutoInput is what the decision to start an update by itself rests on.
type AutoInput struct {
	// Workspace is the workspace's setting.
	Workspace bool
	// Latest is the newest release the workspace may start ("" for none).
	Latest string
	// General is the version the fleet is on (the general ring's, or the
	// most common one reported).
	General string
	// History is what earlier rollouts say about Latest.
	History store.AgentVersionHistory
	// WindowOK, WindowWhy: whether the promotion window allows a change now.
	WindowOK  bool
	WindowWhy string
}

// AutoStartDecision says whether to start Latest now, and why not.
func AutoStartDecision(in AutoInput) (bool, string) {
	switch {
	case !in.Workspace:
		return false, "automatic agent updates are off for this workspace"
	case in.Latest == "":
		return false, "the server has no agent release this workspace can start"
	case in.History.Bad:
		return false, in.Latest + " was halted or rolled back here, so it is not started again automatically"
	case in.History.Started:
		return false, in.Latest + " has already been started"
	case in.General != "" && !agentversion.Older(in.General, in.Latest):
		return false, "the fleet is already on " + in.General
	case !in.WindowOK:
		return false, "waiting for the promotion window: " + in.WindowWhy
	}
	return true, ""
}

// LatestRelease is the newest release this workspace may start: on its
// channel, and verified against its SHA256SUMS. ok false when there is none.
func (s *Service) LatestRelease(ctx context.Context, tenantID uuid.UUID) (Release, bool, error) {
	if !s.Configured() {
		return Release{}, false, nil
	}
	rels, err := s.catalog.Releases()
	if err != nil {
		return Release{}, false, err
	}
	channel, err := s.db.ReleaseChannel(ctx, tenantID)
	if err != nil {
		return Release{}, false, err
	}
	for _, r := range rels {
		if r.Channel == ChannelBeta && channel != ChannelBeta {
			continue
		}
		return r, true, nil
	}
	return Release{}, false, nil
}

// AutoUpdate runs one pass of the automatic updater over every workspace
// that has it on or has an always-automatic device.
func (s *Service) AutoUpdate(ctx context.Context, log *slog.Logger) {
	if !s.Configured() {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	tenants, err := s.db.AgentAutoUpdateTenants(ctx)
	if err != nil {
		log.Warn("could not read the workspaces with automatic agent updates", "err", err)
		return
	}
	for _, t := range tenants {
		if ctx.Err() != nil {
			return
		}
		if _, err := s.AutoUpdateTenant(ctx, t); err != nil {
			log.Warn("automatic agent update failed", "tenant", t.TenantID, "err", err)
		}
	}
}

// AutoResult is what one workspace's pass did.
type AutoResult struct {
	Started *store.AgentUpdateRollout
	// Reason is why nothing was started, when nothing was.
	Reason string
	// Offered is how many always-automatic devices were offered the release.
	Offered int
}

// AutoUpdateTenant is the pass for one workspace.
func (s *Service) AutoUpdateTenant(ctx context.Context, t store.AutoUpdateTenant) (AutoResult, error) {
	var res AutoResult
	rel, ok, err := s.LatestRelease(ctx, t.TenantID)
	if err != nil || !ok {
		res.Reason = "the server has no agent release this workspace can start"
		return res, err
	}
	hist, err := s.db.AgentVersionHistoryOf(ctx, t.TenantID, rel.Version)
	if err != nil {
		return res, err
	}
	if t.Workspace {
		general, _, err := s.generalVersion(ctx, t.TenantID)
		if err != nil {
			return res, err
		}
		w, err := s.db.GetRolloutWindow(ctx, t.TenantID)
		if err != nil {
			return res, err
		}
		okWin, why, _ := w.Allows(s.now())
		start, reason := AutoStartDecision(AutoInput{Workspace: true, Latest: rel.Version, General: general,
			History: hist, WindowOK: okWin, WindowWhy: why})
		res.Reason = reason
		if start {
			u, err := s.Start(ctx, t.TenantID, rel.Version, rollout.SpeedStandard, nil)
			switch {
			case errors.Is(err, ErrAlreadyEverywhere), errors.Is(err, ErrDowngrade):
				res.Reason = err.Error()
			case err != nil:
				return res, err
			default:
				res.Started = &u
				hist.Started = true
				if err := s.auditAuto(ctx, t.TenantID, "agent_update.auto_start", "agent_update", u.ID.String(),
					map[string]any{"version": u.Version, "previous_version": u.PreviousVersion, "speed": u.Speed}); err != nil {
					return res, err
				}
			}
		}
	}
	if t.AutoDevices && !hist.Bad {
		n, err := s.offerAutoDevices(ctx, t.TenantID, rel)
		res.Offered = n
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

// offerAutoDevices offers rel to every always-automatic device behind it,
// under one signed descriptor.
func (s *Service) offerAutoDevices(ctx context.Context, tenantID uuid.UUID, rel Release) (int, error) {
	ids, err := s.db.AutoDevicesBehind(ctx, tenantID, rel.Version)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	var behind []uuid.UUID
	for _, id := range ids {
		d, err := s.db.DeviceAgentUpdateOf(ctx, tenantID, id)
		if err != nil {
			return 0, err
		}
		// Never offered as an update to a device already on something newer.
		if d.AgentVersion == "" || agentversion.Older(d.AgentVersion, rel.Version) {
			behind = append(behind, id)
		}
	}
	if len(behind) == 0 {
		return 0, nil
	}
	if err := rel.Verify(); err != nil {
		return 0, err
	}
	descriptor, signature, seq, err := s.sign(ctx, tenantID, rel.Version, false, rel.Files)
	if err != nil {
		return 0, err
	}
	for _, id := range behind {
		if err := s.db.PutDeviceAgentUpdateOffer(ctx, store.DeviceAgentUpdateOffer{
			TenantID: tenantID, DeviceID: id, Version: rel.Version, Seq: seq, Files: rel.Files,
			Descriptor: descriptor, Signature: signature, Reason: "auto",
		}); err != nil {
			return 0, err
		}
	}
	return len(behind), s.auditAuto(ctx, tenantID, "agent_update.auto_device_offer", "agent_update", rel.Version,
		map[string]any{"version": rel.Version, "devices": len(behind), "seq": seq})
}

// ErrDeviceNewer refuses Update now with a version older than the device runs.
var ErrDeviceNewer = errors.New("agentupdate: the device already runs a newer version; roll back from Publish & rollout instead")

// PrepareDeviceOffer signs an offer of version (the newest startable release
// when empty) to one device, for Update now, without writing it: the handler
// lands it and its audit row in one transaction.
func (s *Service) PrepareDeviceOffer(ctx context.Context, tenantID, deviceID uuid.UUID, version string, by *uuid.UUID) (store.DeviceAgentUpdateOffer, error) {
	if !s.Configured() {
		return store.DeviceAgentUpdateOffer{}, ErrNotConfigured
	}
	var rel Release
	if version == "" {
		r, ok, err := s.LatestRelease(ctx, tenantID)
		if err != nil {
			return store.DeviceAgentUpdateOffer{}, err
		}
		if !ok {
			return store.DeviceAgentUpdateOffer{}, ErrUnknownRelease
		}
		rel = r
	} else {
		r, err := s.catalog.Release(version)
		if err != nil {
			return store.DeviceAgentUpdateOffer{}, err
		}
		if r.Channel == ChannelBeta {
			channel, err := s.db.ReleaseChannel(ctx, tenantID)
			if err != nil {
				return store.DeviceAgentUpdateOffer{}, err
			}
			if channel != ChannelBeta {
				return store.DeviceAgentUpdateOffer{}, ErrBetaOnStable
			}
		}
		rel = r
	}
	if err := rel.Verify(); err != nil {
		return store.DeviceAgentUpdateOffer{}, err
	}
	d, err := s.db.DeviceAgentUpdateOf(ctx, tenantID, deviceID)
	if err != nil {
		return store.DeviceAgentUpdateOffer{}, err
	}
	if d.AgentVersion == rel.Version {
		return store.DeviceAgentUpdateOffer{}, fmt.Errorf("%w: it already runs %s", ErrAlreadyEverywhere, rel.Version)
	}
	if d.AgentVersion != "" && agentversion.Older(rel.Version, d.AgentVersion) {
		return store.DeviceAgentUpdateOffer{}, ErrDeviceNewer
	}
	descriptor, signature, seq, err := s.sign(ctx, tenantID, rel.Version, false, rel.Files)
	if err != nil {
		return store.DeviceAgentUpdateOffer{}, err
	}
	return store.DeviceAgentUpdateOffer{TenantID: tenantID, DeviceID: deviceID, Version: rel.Version, Seq: seq,
		Files: rel.Files, Descriptor: descriptor, Signature: signature, Reason: "now", CreatedBy: by,
		CreatedAt: s.now()}, nil
}

func (s *Service) auditAuto(ctx context.Context, tenantID uuid.UUID, action, targetType, targetID string, detail map[string]any) error {
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenantID, OccurredAt: s.now(), ActorEmail: AutoStartedBy,
		Action: action, TargetType: targetType, TargetID: targetID, Detail: b,
	})
	return err
}
