package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/failclass"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Server half of the two-phase delivery state machine. The device syncs here
// (POST /api/agent/v1/patch/sync): it registers itself as a patch endpoint,
// reports what happened to each assignment it holds, and gets back what to
// drop and which tickets to refresh.
//
// Everything a device says is validated against the persisted state machine
// (allowedTransition) and the deployment's policy. A stale, out-of-order or
// illegal report changes nothing and is returned in SyncResponse.Reject. Tenant
// and device always come from the caller's certificate, never from the body,
// and every read and write runs inside db.InTenant, so a device can only ever
// touch its own tenant's targets.

// Sync limits: a device sends one row per assignment it holds, so these are
// generous.
const (
	maxSyncTargets   = 500
	maxSyncInventory = 20000
	maxDetailLen     = 500
)

// cancelDetail marks a target the server told the device to drop, so the same
// cancellation is not repeated on every later sync.
const cancelDetail = "cancelled by server: deployment or package withdrawn"

// ReportTarget is the device's report on one assignment.
type ReportTarget struct {
	DeploymentID string `json:"deployment_id"`
	PackageID    string `json:"package_id"`
	// State is what the device says it is now: downloading, staged, installing,
	// installed, pending_reboot, failed or deferred.
	State       string `json:"state"`
	Detail      string `json:"detail,omitempty"`
	ExitCode    int    `json:"exit_code,omitempty"`
	Interrupted bool   `json:"interrupted,omitempty"`
	// FromSite accompanies State "staged" when the bytes came from the
	// device's site mirror; it feeds the site-fetch counter (G6).
	FromSite bool `json:"from_site,omitempty"`
	// DeferredUntil (RFC 3339) accompanies State "deferred".
	DeferredUntil string `json:"deferred_until,omitempty"`
	DeferCount    int    `json:"defer_count,omitempty"`
	// Trigger is what started the install: user, deadline, admin or window.
	Trigger    string `json:"trigger,omitempty"`
	BytesDone  int64  `json:"bytes_done,omitempty"`
	BytesTotal int64  `json:"bytes_total,omitempty"`
	// TicketID is the ticket the device holds for this assignment.
	TicketID string `json:"ticket_id,omitempty"`
	// FailureClass is the agent's own failclass.Class for a failed report;
	// older agents leave it out and the server classifies the detail.
	FailureClass string `json:"failure_class,omitempty"`
	// Scripts are the pre/post-install script outcomes (prepost.go).
	Scripts []protocol.PatchScriptOutcome `json:"scripts,omitempty"`
}

// SyncRequest is a device's periodic patch check-in.
type SyncRequest struct {
	Hostname      string          `json:"hostname,omitempty"`
	OS            string          `json:"os,omitempty"`
	OSVersion     string          `json:"os_version,omitempty"`
	Build         int             `json:"build,omitempty"`
	Arch          string          `json:"arch,omitempty"`
	AgentVersion  string          `json:"agent_version,omitempty"`
	RebootPending bool            `json:"reboot_pending,omitempty"`
	Inventory     []InventoryItem `json:"inventory,omitempty"`
	Targets       []ReportTarget  `json:"targets,omitempty"`
	// KeyRotationSeq is the last patch-key rotation the device has applied.
	KeyRotationSeq int64 `json:"key_rotation_seq,omitempty"`
	// NoPatchKeys: the device pins no patch signing key and asks for a
	// bootstrap (keybootstrap.go). Older agents omit it.
	NoPatchKeys bool `json:"no_patch_keys,omitempty"`
	// Reboot state under the tenant's reboot policy (protocol.PatchSyncRequest).
	RebootPendingSince string `json:"reboot_pending_since,omitempty"`
	RebootDeferrals    int    `json:"reboot_deferrals,omitempty"`
	RebootForcedAt     string `json:"reboot_forced_at,omitempty"`
	// LenientTickets is true when this agent accepts a ticket field it does
	// not know. Older agents omit it. The version string is not a substitute:
	// a 1.x build from main still decodes tickets strictly.
	LenientTickets bool `json:"lenient_tickets,omitempty"`
	// NativeSources: the native sources this agent installs from
	// (protocol.PatchSyncRequest). Older agents omit it.
	NativeSources []string `json:"native_sources,omitempty"`
	// NICs and Source: Wake-on-LAN addresses and the nearest-source
	// measurement (distribution.go).
	NICs   []protocol.PatchNIC          `json:"nics,omitempty"`
	Source *protocol.PatchSourceMeasure `json:"source,omitempty"`
	// PrestageCapable: this agent takes prestage (download before approval)
	// tickets; Prestaged are its reports on them (prestage.go).
	PrestageCapable bool                           `json:"prestage_capable,omitempty"`
	Prestaged       []protocol.PatchPrestageReport `json:"prestaged,omitempty"`
}

// SyncResponse tells the device what to do next.
type SyncResponse struct {
	// Cancel lists deployments that are no longer active or whose package was
	// revoked: the device purges what it staged for them.
	Cancel []string `json:"cancel"`
	// Tickets are re-issued where the deployment's delivery policy changed.
	Tickets []protocol.SignedPatchTicket `json:"tickets"`
	// Reject maps a deployment id to why its report was ignored.
	Reject map[string]string `json:"reject,omitempty"`
	// KeyRotations are signed patch-key rotation documents newer than the
	// device's KeyRotationSeq, in ascending order.
	KeyRotations []protocol.SignedPatchKeyRotation `json:"key_rotations,omitempty"`
	// KeyBootstrap is the current patch keys signed by the tenant's bundle
	// key, sent only to a device that reported NoPatchKeys (keybootstrap.go).
	KeyBootstrap *protocol.SignedPatchKeyBootstrap `json:"key_bootstrap,omitempty"`
	// RebootPolicy is the tenant's reboot policy (settings.go), nil when none.
	RebootPolicy *protocol.PatchRebootPolicy `json:"reboot_policy,omitempty"`
	// ApprovalPolicy is the tenant's package-approval configuration.
	ApprovalPolicy *protocol.ApprovalPolicyWire `json:"approval_policy,omitempty"`
	// RestartRequested tells the device an admin asked it to restart (G-56).
	RestartRequested bool `json:"restart_requested,omitempty"`
	// Blocked is every package the device must not install, including one
	// whose ticket was signed before the block. Rollback is still allowed.
	Blocked []string `json:"blocked,omitempty"`
	// Prestage are download-only tickets for deployments waiting for
	// approval; DiscardPrestage the deployments whose pre-downloaded payload
	// the device must delete (prestage.go).
	Prestage        []protocol.SignedPatchTicket `json:"prestage,omitempty"`
	DiscardPrestage []string                     `json:"discard_prestage,omitempty"`
}

// reportable are the states a device may report. pending, assigned, verified
// and the rest are server-owned.
var reportable = map[string]bool{
	StateDownloading:   true,
	StateStaged:        true,
	StateInstalling:    true,
	StateInstalled:     true,
	StateFailed:        true,
	StateDeferred:      true,
	StatePendingReboot: true,
	// P10: reported only from installing (transitions), when the installer
	// says the package does not apply to the machine.
	StateNotApplicable: true,
}

// truncate bounds device-supplied text and makes it safe for a Postgres text
// column: valid UTF-8, no NUL bytes, cut on a rune boundary.
func truncate(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	s = strings.ToValidUTF8(s, "")
	return strings.ReplaceAll(s, "\x00", "")
}

// Sync registers the device as a patch endpoint, applies its reports, confirms
// installs by inventory evidence and answers with cancellations and refreshed
// tickets, all in one tenant transaction.
func (s *Service) Sync(ctx context.Context, tenantID, deviceID uuid.UUID, req SyncRequest) (SyncResponse, error) {
	if len(req.Targets) > maxSyncTargets || len(req.Inventory) > maxSyncInventory || len(req.Prestaged) > maxSyncPrestaged {
		return SyncResponse{}, errf(ErrInvalid, "sync report too large")
	}
	resp := SyncResponse{Cancel: []string{}, Tickets: []protocol.SignedPatchTicket{}, Reject: map[string]string{}}
	epID := deviceID.String()

	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		resp = SyncResponse{Cancel: []string{}, Tickets: []protocol.SignedPatchTicket{}, Reject: map[string]string{}}
		if err := s.upsertEndpoint(ctx, tx, tenantID, deviceID, req); err != nil {
			return err
		}
		// Wake-on-LAN addresses and the nearest-source measurement
		// (distribution.go).
		if err := s.recordDistribution(ctx, tx, tenantID, deviceID, req); err != nil {
			return err
		}
		// The device is here, so it is not lost. Clear that mark before reports
		// are applied, so a repeat of "installed" is a same-state no-op.
		if err := s.recoverLostAfterInstall(ctx, tx, tenantID, epID); err != nil {
			return err
		}
		for _, r := range req.Targets {
			why, err := s.applyReport(ctx, tx, tenantID, deviceID, r)
			if err != nil {
				return err
			}
			if why != "" {
				resp.Reject[r.DeploymentID] = why
			}
		}
		if len(req.Inventory) > 0 {
			if err := s.verifyInstalled(ctx, tx, tenantID, deviceID, req); err != nil {
				return err
			}
			if err := s.noteDrift(ctx, tx, tenantID, deviceID, req); err != nil {
				return err
			}
		}
		blocked, err := blockedPackageIDs(ctx, tx)
		if err != nil {
			return err
		}
		resp.Blocked = blocked
		cancel, err := s.cancellations(ctx, tx, tenantID, epID)
		if err != nil {
			return err
		}
		resp.Cancel = cancel
		rs, err := rebootSettingsTx(ctx, tx)
		if err != nil {
			return err
		}
		resp.RebootPolicy = rs.wire()
		var reqRestartAt string
		if err := tx.QueryRow(ctx, `select reboot_requested_at from patch_endpoints where endpoint_id = $1`, epID).Scan(&reqRestartAt); err == nil && reqRestartAt != "" {
			resp.RestartRequested = true
			_, _ = tx.Exec(ctx, `update patch_endpoints set reboot_requested_at = '' where endpoint_id = $1`, epID)
		}
		// Pre-downloads of deployments waiting for approval (prestage.go).
		if err := s.syncPrestage(ctx, tx, tenantID, deviceID, req, &resp); err != nil {
			return err
		}
		return s.refreshTickets(ctx, tx, tenantID, deviceID, &resp)
	})
	if err != nil {
		return SyncResponse{}, err
	}
	// Rotation documents are deployment-wide (no tenant), read in the system
	// context after the tenant transaction. A failure here must not fail the
	// sync: the device asks again next time and keeps its current keys.
	// A keyless device first gets the bootstrap; the rotations then start
	// after the sequence its keys reflect. A failure leaves the device
	// keyless until its next sync, like a failed rotation read.
	afterSeq := req.KeyRotationSeq
	if req.NoPatchKeys {
		if b, seq, berr := s.KeyBootstrap(ctx, tenantID, deviceID); berr == nil {
			resp.KeyBootstrap = &b
			afterSeq = seq
		}
	}
	if rots, rerr := s.PendingRotations(ctx, afterSeq); rerr == nil {
		resp.KeyRotations = rots
	}
	return resp, nil
}

// upsertEndpoint registers (or refreshes) the device as a patch endpoint. The
// endpoint id is the device uuid string, and the groups come from the device's
// device group so ring targeting works. A device that syncs is not retired.
func (s *Service) upsertEndpoint(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, req SyncRequest) error {
	var host, osName, osVer, agent, group string
	err := tx.QueryRow(ctx, `
		select d.hostname, d.os, coalesce(d.os_version, ''), coalesce(d.agent_version, ''), coalesce(g.name, '')
		from devices d
		  left join device_groups g on g.tenant_id = d.tenant_id and g.id = d.device_group_id
		where d.id = $1`, deviceID).Scan(&host, &osName, &osVer, &agent, &group)
	if noRows(err) {
		return errf(ErrNotFound, "device")
	}
	if err != nil {
		return err
	}
	groups := []string{}
	if group != "" {
		groups = append(groups, group)
	}
	now := s.nowStr()
	inv, invAt := "[]", ""
	if len(req.Inventory) > 0 {
		inv, invAt = string(mustJSON(req.Inventory)), now
	}
	reboot := 0
	if req.RebootPending {
		reboot = 1
	}
	// The reboot detail only means something while a restart is pending; a
	// device that restarted clears it by reporting no restart pending.
	since, forced, deferrals := "", "", 0
	if req.RebootPending {
		if t, ok := parseStamp(req.RebootPendingSince); ok {
			since = t.UTC().Format(time.RFC3339)
		}
		if t, ok := parseStamp(req.RebootForcedAt); ok {
			forced = t.UTC().Format(time.RFC3339)
		}
		deferrals = max(0, min(req.RebootDeferrals, 1000))
	}
	_, err = tx.Exec(ctx, `
		insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch, groups,
			site, last_seen, inventory_at, reboot_pending, agent_version, enrolled_at, secret_hash, inventory,
			reboot_pending_since, reboot_deferrals, reboot_forced_at, lenient_tickets, native_sources)
		values ($1,$2,$3,$4,$5,$6,$7,$8,$9,'',$10,$11,$12,$13,$10,$14,$15,$16,$17,$18,$19,$20)
		on conflict (tenant_id, endpoint_id) do update set
			hostname = excluded.hostname, os = excluded.os, os_version = excluded.os_version,
			build = excluded.build, arch = excluded.arch, groups = excluded.groups,
			last_seen = excluded.last_seen, reboot_pending = excluded.reboot_pending,
			reboot_pending_since = excluded.reboot_pending_since, reboot_deferrals = excluded.reboot_deferrals,
			reboot_forced_at = excluded.reboot_forced_at,
			agent_version = excluded.agent_version,
			lenient_tickets = excluded.lenient_tickets,
			native_sources = excluded.native_sources,
			inventory_at = case when excluded.inventory_at <> '' then excluded.inventory_at else patch_endpoints.inventory_at end,
			inventory = case when excluded.inventory_at <> '' then excluded.inventory else patch_endpoints.inventory end,
			retired_at = '', retired_reason = ''`,
		store.NewID(), tenantID, deviceID.String(),
		truncate(firstNonEmpty(req.Hostname, host), 255), strings.ToLower(truncate(firstNonEmpty(req.OS, osName), 64)),
		truncate(firstNonEmpty(req.OSVersion, osVer), 255), req.Build, truncate(req.Arch, 32), string(mustJSON(groups)),
		now, invAt, reboot, truncate(firstNonEmpty(req.AgentVersion, agent), 64), "device:"+deviceID.String(), inv,
		since, deferrals, forced, req.LenientTickets, string(mustJSON(knownNativeSources(req.NativeSources))))
	return err
}

// recoverLostAfterInstall puts this device's lost-after-install targets back
// to installed. The sweep marks a target lost when the device stays silent
// after reporting an install; a sync is the device coming back, so the mark
// is no longer true. The restored state is installed, not verified: inventory
// on this same sync still has to prove the install. A failed target is left
// alone. An auto-pause caused by the loss is left alone too; an operator
// resumes the deployment.
func (s *Service) recoverLostAfterInstall(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, endpointID string) error {
	rows, err := tx.Query(ctx, `
		select deployment_id, detail from patch_targets
		where endpoint_id = $1 and state = $2
		for update`, endpointID, StateLostAfterInstall)
	if err != nil {
		return err
	}
	type lostRow struct{ dep, detail string }
	var lost []lostRow
	for rows.Next() {
		var r lostRow
		if err := rows.Scan(&r.dep, &r.detail); err != nil {
			rows.Close()
			return err
		}
		lost = append(lost, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	now := s.nowStr()
	for _, r := range lost {
		restored := strings.TrimPrefix(r.detail, lostAfterInstallDetail)
		detail := "recovered: " + restored
		tag, err := tx.Exec(ctx, `
			update patch_targets
			set state = $1, detail = $2, updated_at = $3
			where deployment_id = $4 and endpoint_id = $5 and state = $6`,
			StateInstalled, detail, now, r.dep, endpointID, StateLostAfterInstall)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		if err := s.audit(ctx, tx, tenantID, ev{
			Actor:      "device:" + endpointID,
			Action:     "target.recovered_after_install",
			ObjectType: "deployment",
			ObjectID:   r.dep + "/" + endpointID,
			Details: map[string]any{
				"endpoint_id": endpointID,
				"deployment":  r.dep,
				"detail":      detail,
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

// targetRow is the persisted part of a target that a report is judged against.
type targetRow struct {
	ring          int
	packageID     string
	state         string
	attempts      int
	stagedAt      string
	installingAt  string
	installedAt   string
	deferredUntil string
	deferCount    int
	trigger       string
	bytesDone     int64
	bytesTotal    int64
	ticketID      string
}

// applyReport applies one device report. It returns a non-empty reason when
// the report was ignored (illegal, stale, rejected by policy) and an error only
// for a database failure.
func (s *Service) applyReport(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, r ReportTarget) (string, error) {
	epID := deviceID.String()
	// Device-supplied text is bound into SQL: keep it valid for a text column.
	r.DeploymentID, r.PackageID, r.TicketID = truncate(r.DeploymentID, 256), truncate(r.PackageID, 256), truncate(r.TicketID, 128)
	to := canonicalState(r.State)
	if !reportable[to] {
		return fmt.Sprintf("state %q cannot be reported by a device", r.State), nil
	}

	var cur targetRow
	err := tx.QueryRow(ctx, `
		select ring, package_id, state, attempts, staged_at, installing_at, installed_at, deferred_until,
		       defer_count, trigger, bytes_done, bytes_total, ticket_id
		from patch_targets
		where deployment_id = $1 and endpoint_id = $2
		for update`, r.DeploymentID, epID).Scan(&cur.ring, &cur.packageID, &cur.state, &cur.attempts,
		&cur.stagedAt, &cur.installingAt, &cur.installedAt, &cur.deferredUntil, &cur.deferCount, &cur.trigger,
		&cur.bytesDone, &cur.bytesTotal, &cur.ticketID)
	if noRows(err) {
		return "no such assignment", nil
	}
	if err != nil {
		return "", err
	}
	if r.PackageID != "" && r.PackageID != cur.packageID {
		return "package does not match the assignment", nil
	}
	d, err := getDeployment(ctx, tx, r.DeploymentID)
	if err != nil {
		return "", err
	}
	if d.State != "active" && d.State != "paused" {
		return "deployment is " + d.State, nil
	}

	from := canonicalState(cur.state)
	actor := "device:" + epID
	objID := r.DeploymentID + "/" + epID
	nowT := s.now().UTC()
	now := s.nowStr()

	if from == to {
		// A repeat of the current state is idempotent; only download progress
		// carries data worth keeping.
		if to == StateDownloading {
			_, err := tx.Exec(ctx, `
				update patch_targets set bytes_done = $3, bytes_total = $4, updated_at = $5
				where deployment_id = $1 and endpoint_id = $2`,
				r.DeploymentID, epID, nonNeg(r.BytesDone), nonNeg(r.BytesTotal), now)
			return "", err
		}
		return "", nil
	}
	if !allowedTransition(from, to) {
		return fmt.Sprintf("stale or illegal transition %s -> %s", from, to), nil
	}

	// Server-side enforcement of the defer rules: a device cannot postpone an
	// install past the deadline, nor at all when the deployment is admin-only.
	deferredUntil := cur.deferredUntil
	deferCount := cur.deferCount
	restartWait := false
	if to == StateDeferred {
		if restartWait, err = s.restartWait(ctx, tx, from, cur.packageID, r.DeferredUntil); err != nil {
			return "", err
		}
	}
	if restartWait {
		// P10: waiting for a restart is not a user's deferral; it has no
		// time, uses no deferral and no retry.
		deferredUntil = ""
	} else if to == StateDeferred {
		du, why := checkDefer(d, r.DeferredUntil, nowT)
		if why != "" {
			if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.defer_rejected", ObjectType: "target", ObjectID: objID,
				PackageID: cur.packageID, Failure: true,
				Details: map[string]any{"deployment": r.DeploymentID, "device": epID, "requested": r.DeferredUntil,
					"deadline": d.Deadline, "admin_only": d.AdminOnly, "reason": why}}); err != nil {
				return "", err
			}
			return "defer rejected: " + why, nil
		}
		deferredUntil = du.UTC().Format(time.RFC3339)
		deferCount++
	}

	newState := to
	attempts := cur.attempts
	stagedAt, installingAt, installedAt := cur.stagedAt, cur.installingAt, cur.installedAt
	bytesDone, bytesTotal := cur.bytesDone, cur.bytesTotal
	trigger := cur.trigger
	ticketID := cur.ticketID
	requeued, exhausted := false, false
	retryHeld := to == StateFailed && (r.Interrupted || r.Detail == protocol.PatchInterruptedDetail)
	var class failclass.Class
	var nextAttempt, deadLettered *time.Time

	switch to {
	case StateDownloading:
		bytesDone, bytesTotal = nonNeg(r.BytesDone), nonNeg(r.BytesTotal)
	case StateStaged:
		if stagedAt == "" {
			stagedAt = now
			// Count a completed site fetch once per staging, not per grant
			// (N11). A device with no distribution point is not an error.
			if r.FromSite {
				if err := s.noteSiteFetch(ctx, tx, deviceID); err != nil && !errors.Is(err, ErrInvalid) {
					return "", err
				}
			}
		}
		deferredUntil = ""
		if bytesTotal > 0 {
			bytesDone = bytesTotal
		}
	case StateInstalling:
		installingAt = now
		if t := cleanTrigger(r.Trigger); t != "" {
			trigger = t
		}
	case StateInstalled:
		installedAt = now
	case StateFailed:
		attempts++
		class = failclass.Classify(r.FailureClass, r.Detail, r.ExitCode)
		if retryHeld {
			class = failclass.Interrupted
		}
		if class.Retryable() && attempts <= d.MaxRetries {
			// Same rule evaluate() uses: retry while attempts <= max_retries,
			// after an exponential backoff (failures.go).
			newState, requeued = StatePending, true
			at := nowT.Add(retryBackoff(attempts))
			nextAttempt = &at
		} else {
			// Out of retries, or a failure that would only fail again:
			// into the dead-letter queue for a person.
			exhausted = true
			deadLettered = &nowT
		}
	}
	if r.TicketID != "" {
		ticketID = r.TicketID
	}
	if requeued {
		stagedAt, installingAt, installedAt, deferredUntil = "", "", "", ""
		bytesDone, bytesTotal, ticketID = 0, 0, ""
	}

	if _, err := tx.Exec(ctx, `
		update patch_targets set state = $3, detail = $4, exit_code = $5, updated_at = $6, attempts = $7,
			staged_at = $8, installing_at = $9, installed_at = $10, deferred_until = $11, defer_count = $12,
			trigger = $13, bytes_done = $14, bytes_total = $15, ticket_id = $16, retry_held = $17,
			failure_class = $18, next_attempt_at = $19, dead_lettered_at = $20, abandoned_at = null, abandoned_by = ''
		where deployment_id = $1 and endpoint_id = $2`,
		r.DeploymentID, epID, newState, truncate(r.Detail, maxDetailLen), r.ExitCode, now, attempts,
		stagedAt, installingAt, installedAt, deferredUntil, deferCount, trigger, bytesDone, bytesTotal, ticketID, retryHeld,
		string(class), nextAttempt, deadLettered); err != nil {
		return "", err
	}
	if len(r.Scripts) > 0 {
		if err := recordScriptOutcomes(ctx, tx, r.DeploymentID, epID, r.Scripts); err != nil {
			return "", err
		}
	}
	if requeued {
		if _, err := tx.Exec(ctx, `
			update patch_targets set command_id = null, assigned_at = '', ticket_not_after = ''
			where deployment_id = $1 and endpoint_id = $2`, r.DeploymentID, epID); err != nil {
			return "", err
		}
	}

	// Record the transition in history.
	if err := recordEndpointHistory(ctx, tx, tenantID, epID, r.DeploymentID, cur.packageID, newState, r.ExitCode, truncate(r.Detail, maxDetailLen)); err != nil {
		return "", err
	}

	details := map[string]any{"deployment": r.DeploymentID, "device": epID, "from": from, "to": to,
		"detail": truncate(r.Detail, maxDetailLen), "attempts": attempts}
	switch to {
	case StateFailed:
		details["exit_code"] = r.ExitCode
		details["requeued"] = requeued
		details["failure_class"] = string(class)
		if nextAttempt != nil {
			details["next_attempt_at"] = nextAttempt.Format(time.RFC3339)
		}
		if deadLettered != nil {
			details["dead_lettered"] = true
		}
		if retryHeld {
			details["retry_held"] = true
		}
		if !requeued {
			kind := "patch.install_failure"
			title := "Patch install failed"
			if strings.HasPrefix(r.Detail, "health_check_failed:") {
				kind = "patch.health_check_failure"
				title = "Post-install health check failed"
			}
			s.emitAlert(ctx, tenantID, kind, title,
				fmt.Sprintf("Device %s failed %s on deployment %s: %s", epID, cur.packageID, r.DeploymentID, truncate(r.Detail, 200)),
				"/patches/deployments")
			// A failure that will not be retried starts the tenant's
			// patch_failed workflows, once per attempt (the event id).
			s.emitEvent(ctx, tenantID, "patch_failed", map[string]any{
				"event_id":      fmt.Sprintf("patch_failed:%s:%s:%d", r.DeploymentID, epID, attempts),
				"deployment_id": r.DeploymentID, "device_id": epID, "package_id": cur.packageID,
				"exit_code": r.ExitCode, "health_check": kind == "patch.health_check_failure",
				"attempts": attempts,
			})
		}
	case StateDeferred:
		details["deferred_until"] = deferredUntil
		details["defer_count"] = deferCount
		if restartWait {
			details["restart_wait"] = true
		}
	case StateInstalling:
		details["trigger"] = trigger
	}
	if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "target." + to, ObjectType: "target", ObjectID: objID,
		PackageID: cur.packageID, Failure: to == StateFailed, Details: details}); err != nil {
		return "", err
	}

	failRing := -1
	if exhausted {
		failRing = cur.ring
	}
	return "", s.evaluate(ctx, tx, tenantID, r.DeploymentID, failRing)
}

// restartWait decides whether a deferral report is a wait for a restart
// (P10): one with no deferred_until. From installing, the installer (wusa
// 0x80070BC9) asked for it; from staged, only an MSU may ask, because an
// earlier MSU's restart is pending. Anything else is judged by checkDefer.
func (s *Service) restartWait(ctx context.Context, tx pgx.Tx, from, packageID, until string) (bool, error) {
	if until != "" {
		if t, err := time.Parse(time.RFC3339, until); err != nil || !t.IsZero() {
			return false, nil // a user's deferral
		}
	}
	switch from {
	case StateInstalling:
		return true, nil
	case StateStaged:
		p, err := getPackage(ctx, tx, packageID)
		if err != nil {
			return false, err
		}
		return p.Kind == "msu", nil
	}
	return false, nil
}

func nonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

// cleanTrigger keeps only the trigger values the system knows.
func cleanTrigger(t string) string {
	switch t {
	case "user", "deadline", "admin", "window":
		return t
	}
	return ""
}

// checkDefer decides a deferral request. It returns the accepted time (clamped
// to now + defer_step_minutes) or the reason it was refused. A deferral is
// refused when the deployment is admin-only, has no deadline, the deadline has
// passed, the request is not in the future, or it runs past the deadline.
func checkDefer(d Deployment, requested string, now time.Time) (time.Time, string) {
	if d.AdminOnly {
		return time.Time{}, "this deployment is installed by an administrator; users cannot defer it"
	}
	if d.Deadline == "" {
		return time.Time{}, "this deployment has no deadline, so it cannot be deferred"
	}
	deadline, err := time.Parse(time.RFC3339, d.Deadline)
	if err != nil {
		return time.Time{}, "this deployment's deadline is unreadable"
	}
	if !now.Before(deadline) {
		return time.Time{}, "the deadline has passed"
	}
	du, err := time.Parse(time.RFC3339, requested)
	if err != nil {
		return time.Time{}, "deferred_until must be RFC 3339"
	}
	if !du.After(now) {
		return time.Time{}, "deferred_until must be in the future"
	}
	if du.After(deadline) {
		return time.Time{}, "deferred_until is after the deadline"
	}
	step := d.DeferStepMinutes
	if step <= 0 {
		step = DefaultDeferStepMinutes
	}
	if maxDU := now.Add(time.Duration(step) * time.Minute); du.After(maxDU) {
		du = maxDU
	}
	return du, ""
}

// verifyInstalled confirms installs by evidence: an installed target becomes
// verified when this inventory shows the package (or, for a rollback, no longer
// shows it). An install the inventory never confirms is handled by
// SweepUnverified. Only runs when the report carried an inventory.
func (s *Service) verifyInstalled(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, req SyncRequest) error {
	epID := deviceID.String()
	type ref struct{ dep, pkg, op string }
	rows, err := tx.Query(ctx, `
		select t.deployment_id, t.package_id, d.operation
		from patch_targets t join patch_deployments d on d.deployment_id = t.deployment_id
		where t.endpoint_id = $1 and t.state = 'installed' and d.state in ('active','paused')`, epID)
	if err != nil {
		return err
	}
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.dep, &r.pkg, &r.op); err != nil {
			rows.Close()
			return err
		}
		refs = append(refs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(refs) == 0 {
		return nil
	}
	var osVer string
	var build int
	var arch string
	if err := tx.QueryRow(ctx, `select os_version, build, arch from patch_endpoints where endpoint_id = $1`, epID).Scan(&osVer, &build, &arch); err != nil {
		return err
	}
	facts := osFacts(osVer, build)
	facts.Arch = arch

	for _, r := range refs {
		p, err := getPackage(ctx, tx, r.pkg)
		if err != nil {
			return err
		}
		sup, err := supersedingKBs(ctx, tx, p.KB)
		if err != nil {
			return err
		}
		present, why, evidence := presentOn(req.Inventory, facts, p, sup)
		confirmed := present
		if r.op == "rollback" {
			confirmed = !present
			why, evidence = "inventory no longer shows the package", ""
		}
		if !confirmed {
			continue
		}
		tag, err := tx.Exec(ctx, `
			update patch_targets set state = 'verified', detail = $3, evidence = $4, updated_at = $5
			where deployment_id = $1 and endpoint_id = $2 and state = 'installed'`,
			r.dep, epID, truncate(why, maxDetailLen), evidence, s.nowStr())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:verify", Action: "target.verified", ObjectType: "target",
			ObjectID: r.dep + "/" + epID, PackageID: r.pkg,
			Details: map[string]any{"deployment": r.dep, "device": epID, "evidence": evidence}}); err != nil {
			return err
		}
		if err := s.evaluate(ctx, tx, tenantID, r.dep, -1); err != nil {
			return err
		}
	}
	return nil
}

// cancellations lists this endpoint's open assignments whose deployment is no
// longer active or whose package is no longer approved (a revoked package may
// still be rolled back), and marks each so it is told only once. In-flight
// installs are never cancelled.
func (s *Service) cancellations(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, epID string) ([]string, error) {
	rows, err := tx.Query(ctx, `
		select t.deployment_id, t.package_id
		from patch_targets t
		  join patch_deployments d on d.deployment_id = t.deployment_id
		  join patch_packages p on p.package_id = t.package_id
		where t.endpoint_id = $1 and t.detail <> $2
		  and ((t.state in ('assigned','downloading','staged','downloaded','deferred')
		        and (d.state not in ('active','paused')
		             or (p.state <> 'approved' and not (d.operation = 'rollback' and p.state = 'revoked'))))
		       -- pulled back from an outer ring after the device was told
		       or (t.state in ('assigned','downloading','staged','downloaded','deferred')
		           and d.operation <> 'rollback'
		           and exists (select 1 from patch_blocklist b where b.package_id = t.package_id))
		       or (t.state = 'cancelled' and t.assigned_at <> ''))`,
		epID, cancelDetail)
	if err != nil {
		return nil, err
	}
	type ref struct{ dep, pkg string }
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.dep, &r.pkg); err != nil {
			rows.Close()
			return nil, err
		}
		refs = append(refs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []string{}
	for _, r := range refs {
		if _, err := tx.Exec(ctx, `
			update patch_targets set detail = $3, updated_at = $4 where deployment_id = $1 and endpoint_id = $2`,
			r.dep, epID, cancelDetail, s.nowStr()); err != nil {
			return nil, err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "target.cancel_sent", ObjectType: "target",
			ObjectID: r.dep + "/" + epID, PackageID: r.pkg,
			Details: map[string]any{"deployment": r.dep, "device": epID}}); err != nil {
			return nil, err
		}
		out = append(out, r.dep)
	}
	return out, nil
}

// refreshTickets re-issues the ticket of every open assignment whose
// deployment policy is newer than the one the ticket was issued under, and
// any ticket signed in a shape this agent cannot decode.
func (s *Service) refreshTickets(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, resp *SyncResponse) error {
	epID := deviceID.String()
	var lenient bool
	if err := tx.QueryRow(ctx, `select lenient_tickets from patch_endpoints where endpoint_id = $1`, epID).Scan(&lenient); err != nil && !noRows(err) {
		return err
	}
	rows, err := tx.Query(ctx, `
		select t.deployment_id, t.package_id, d.policy_rev
		from patch_targets t
		join patch_deployments d on d.deployment_id = t.deployment_id
		where t.endpoint_id = $1 and t.state in ('assigned','downloading','staged','downloaded','deferred')
		  and d.state = 'active'
		  and (t.policy_rev < d.policy_rev or t.ticket_lenient is distinct from $2)`, epID, lenient)
	if err != nil {
		return err
	}
	type ref struct {
		dep, pkg string
		rev      int
	}
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.dep, &r.pkg, &r.rev); err != nil {
			rows.Close()
			return err
		}
		refs = append(refs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range refs {
		d, err := getDeployment(ctx, tx, r.dep)
		if err != nil {
			return err
		}
		st, err := s.ticketFor(ctx, tx, tenantID, deviceID, d, r.pkg, "")
		if err != nil {
			// Fail-safe: no ticket is better than a wrong one. Say why.
			resp.Reject["ticket:"+r.dep] = err.Error()
			continue
		}
		id, notAfter := ticketMeta(st)
		if _, err := tx.Exec(ctx, `
			update patch_targets set policy_rev = $3, ticket_id = $4, ticket_not_after = $5, ticket_lenient = $6
			where deployment_id = $1 and endpoint_id = $2`, r.dep, epID, r.rev, id, notAfter, lenient); err != nil {
			return err
		}
		resp.Tickets = append(resp.Tickets, st)
	}
	return nil
}

// ticketFor mints the ticket for one (deployment, package, device), merging the
// package and deployment approvers as the approval evidence.
func (s *Service) ticketFor(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, d Deployment, packageID, site string) (protocol.SignedPatchTicket, error) {
	p, err := s.loadPackage(ctx, tx, packageID)
	if err != nil {
		return protocol.SignedPatchTicket{}, err
	}
	if blocked, berr := packageBlocked(ctx, tx, packageID); berr != nil {
		return protocol.SignedPatchTicket{}, berr
	} else if blocked && d.Operation != protocol.PatchOpRollback {
		return protocol.SignedPatchTicket{}, errf(ErrForbidden, "package %s is blocked", packageID)
	}
	if err := s.fillApprovals(ctx, tx, &d); err != nil {
		return protocol.SignedPatchTicket{}, err
	}
	if err := fillTicketScripts(ctx, tx, &d); err != nil {
		return protocol.SignedPatchTicket{}, err
	}
	d.BandwidthKbps = effectiveBandwidthTx(ctx, tx, tenantID, site, d.BandwidthKbps)
	// G-50: read the group's effective maintenance window so the ticket carries
	// the window schedule and restart_allowed flag to the agent.
	restartAllowed := true
	var groupID uuid.UUID
	var groupIDStr string
	if err := tx.QueryRow(ctx, `
		select coalesce(dv.device_group_id::text, '00000000-0000-0000-0000-000000000000')
		from devices dv where dv.tenant_id = $1 and dv.id = $2`, tenantID, deviceID).Scan(&groupIDStr); err == nil {
		if gid, parseErr := uuid.Parse(groupIDStr); parseErr == nil {
			groupID = gid
		}
	}
	if mw, mwErr := effectiveMaintenanceWindowTx(ctx, tx, tenantID, groupID); mwErr == nil && mw.ID != uuid.Nil {
		restartAllowed = mw.RestartAllowed
		if d.WindowStart == "" && d.WindowEnd == "" {
			d.WindowStart = mw.WindowStart
			d.WindowEnd = mw.WindowEnd
			d.WindowDays = mw.Days
			d.WindowTZ = mw.Timezone
		}
	}
	approvals := make([]Approval, 0, len(p.Approvals)+len(d.Approvals))
	approvals = append(approvals, p.Approvals...)
	approvals = append(approvals, d.Approvals...)
	lenient, err := endpointLenient(ctx, tx, deviceID)
	if err != nil {
		return protocol.SignedPatchTicket{}, err
	}
	return s.IssueTicket(ctx, tenantID, deviceID, d, p, approvals, restartAllowed, lenient)
}

// effectiveBandwidthTx applies the network bandwidth cap and per-site speed
// limit to a deployment's own cap (G-51), choosing the tighter non-zero one.
// Read through tx, never a second pool connection: a nested acquire while
// this transaction holds one deadlocks when concurrent syncs hold them all.
func effectiveBandwidthTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, site string, kbps int) int {
	for _, fn := range []func(context.Context, pgx.Tx, uuid.UUID, string) (int, error){
		effectiveDownloadCapTx,
		effectiveSpeedLimitTx,
	} {
		if lim, lerr := fn(ctx, tx, tenantID, site); lerr == nil && lim > 0 {
			if kbps == 0 || lim < kbps {
				kbps = lim
			}
		}
	}
	return kbps
}

// endpointLenient reports whether this device's agent accepts ticket fields
// it does not know. No row, or a sync that did not say so, means it does not.
func endpointLenient(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (bool, error) {
	var on bool
	err := tx.QueryRow(ctx, `select lenient_tickets from patch_endpoints where endpoint_id = $1`, deviceID.String()).Scan(&on)
	if noRows(err) {
		return false, nil
	}
	return on, err
}

// ticketMeta reads the id and expiry out of a signed ticket for bookkeeping.
func ticketMeta(st protocol.SignedPatchTicket) (id, notAfter string) {
	var t protocol.PatchTicket
	if json.Unmarshal(st.Ticket, &t) != nil {
		return "", ""
	}
	return t.TicketID, t.NotAfter.UTC().Format(time.RFC3339)
}

// FailAssignment records a device's refusal of an assignment. A device that
// refuses a ticket (not entitled, bad signature, expired) never stages
// anything, so its sync has no target to report on, and the only trace of the
// refusal is the error on the command it was dispatched in. Without this the
// target sat in "assigned" with no reason until the dispatcher decided, a day
// later, that the device "did not respond" and sent the same ticket again.
//
// It goes through applyReport, so the target follows the same retry and
// failure-threshold rules as any other failed attempt, and the refusal is
// audited as target.failed with the device's reason. A command that is not a
// patch assignment, or whose target has since moved on, is not an error: it
// simply matches nothing.
func (s *Service) FailAssignment(ctx context.Context, tenantID, deviceID, commandID uuid.UUID, reason string) error {
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var dep, pkg string
		err := tx.QueryRow(ctx, `
			select deployment_id, package_id from patch_targets
			where endpoint_id = $1 and command_id = $2 and state = 'assigned'
			for update`, deviceID.String(), commandID).Scan(&dep, &pkg)
		if noRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		_, err = s.applyReport(ctx, tx, tenantID, deviceID, ReportTarget{
			DeploymentID: dep, PackageID: pkg, State: StateFailed,
			Detail: "the device refused the assignment: " + reason,
		})
		return err
	})
}
