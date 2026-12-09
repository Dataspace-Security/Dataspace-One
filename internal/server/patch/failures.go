package patch

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/failclass"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Failure handling (PRD 22).
//
// Every failed report is classified (internal/patch/failclass): the agent
// sends the class it saw, and for an older agent the server reads it from
// the detail and the exit code. The class decides what happens next:
//
//   - a retryable failure (network, disk, installer busy, a restart in the
//     way, an unexplained exit code...) goes back to pending with an
//     exponential backoff per task: retryBase after the first failure,
//     doubling each time, never more than retryCap. The dispatcher leaves it
//     alone until next_attempt_at;
//   - a failure that would only happen again (a signature or hash refusal,
//     a missing dependency, a pre-install script that refused, a health check
//     after the install, a policy block, not applicable), or any failure once
//     the deployment's retries are used, is dead-lettered: it stays failed
//     and waits in the console's dead-letter queue, where a person reads it,
//     asks the device for a diagnostics bundle, retries it once more, or
//     abandons it. An interrupted install (the agent stopped mid-install)
//     is dead-lettered too, as it was held before.
//
// A dead-lettered task still counts as a failure for the deployment's
// auto-pause threshold, exactly as before.

const (
	retryBase = 15 * time.Minute
	retryCap  = 24 * time.Hour
)

// retryBackoff is the wait before attempt n+1 after n failures (n >= 1).
func retryBackoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	d := retryBase
	for i := 1; i < attempts; i++ {
		d *= 2
		if d >= retryCap {
			return retryCap
		}
	}
	return d
}

// DeadLetter is one task in the dead-letter queue.
type DeadLetter struct {
	DeploymentID   string    `json:"deployment_id"`
	DeploymentName string    `json:"deployment_name"`
	PackageID      string    `json:"package_id"`
	EndpointID     string    `json:"endpoint_id"`
	Hostname       string    `json:"hostname"`
	Attempts       int       `json:"attempts"`
	FailureClass   string    `json:"failure_class"`
	FailureLabel   string    `json:"failure_label"`
	Retryable      bool      `json:"retryable"`
	Detail         string    `json:"detail"`
	ExitCode       int       `json:"exit_code"`
	DeadLetteredAt time.Time `json:"dead_lettered_at"`
	// Scripts are the pre/post script outcomes, when there were any.
	Scripts []protocol.PatchScriptOutcome `json:"scripts"`
}

// ListDeadLetters returns the queue, newest first.
func (s *Service) ListDeadLetters(ctx context.Context, tenantID uuid.UUID) ([]DeadLetter, error) {
	out := []DeadLetter{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select t.deployment_id, d.name, t.package_id, t.endpoint_id, coalesce(e.hostname, ''), t.attempts,
			       t.failure_class, t.detail, t.exit_code, t.dead_lettered_at, t.script_results
			from patch_targets t
			join patch_deployments d on d.deployment_id = t.deployment_id
			left join patch_endpoints e on e.endpoint_id = t.endpoint_id
			where t.dead_lettered_at is not null and t.abandoned_at is null and t.state = 'failed'
			order by t.dead_lettered_at desc limit 500`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x DeadLetter
			var scripts []byte
			if err := rows.Scan(&x.DeploymentID, &x.DeploymentName, &x.PackageID, &x.EndpointID, &x.Hostname, &x.Attempts,
				&x.FailureClass, &x.Detail, &x.ExitCode, &x.DeadLetteredAt, &scripts); err != nil {
				return err
			}
			c := failclass.Class(x.FailureClass)
			if x.FailureClass == "" {
				c = failclass.Classify("", x.Detail, x.ExitCode)
				x.FailureClass = string(c)
			}
			x.FailureLabel, x.Retryable = c.Label(), c.Retryable()
			_ = json.Unmarshal(scripts, &x.Scripts)
			if x.Scripts == nil {
				x.Scripts = []protocol.PatchScriptOutcome{}
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// RetryDeadLetter sends one dead-lettered task again, now: back to pending
// with its attempts reset. The workspace and platform stops still apply.
func (s *Service) RetryDeadLetter(ctx context.Context, tenantID uuid.UUID, actor, depID, endpointID, reason string) error {
	if err := requireReason(reason); err != nil {
		return err
	}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := refuseIfInstallHalted(ctx, tx); err != nil {
			return err
		}
		d, err := getDeployment(ctx, tx, depID)
		if err != nil {
			return err
		}
		if d.State != "active" && d.State != "paused" {
			return errf(ErrConflict, "the deployment is %s; only an active or paused deployment can retry", d.State)
		}
		var class, pkg string
		err = tx.QueryRow(ctx, `select failure_class, package_id from patch_targets
			where deployment_id = $1 and endpoint_id = $2 and state = 'failed' and dead_lettered_at is not null
			  and abandoned_at is null for update`, depID, endpointID).Scan(&class, &pkg)
		if noRows(err) {
			return errf(ErrNotFound, "no dead-lettered task for %s on %s", depID, endpointID)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			update patch_targets set state = 'pending', attempts = 0, retry_held = false, detail = '', exit_code = 0,
				assigned_at = '', command_id = null, next_attempt_at = null, dead_lettered_at = null,
				failure_class = '', updated_at = $3
			where deployment_id = $1 and endpoint_id = $2`, depID, endpointID, s.nowStr()); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.dead_letter_retried", ObjectType: "target",
			ObjectID: depID + "/" + endpointID, PackageID: pkg,
			Details: map[string]any{"deployment": depID, "device": endpointID, "failure_class": class, "reason": strings.TrimSpace(reason)}})
	})
	if err == nil {
		go func() { _, _ = s.DispatchPending(context.WithoutCancel(ctx)) }()
	}
	return err
}

// AbandonDeadLetter takes a task out of the queue for good: it stays
// failed (and counted as failed), with who gave up on it and why.
func (s *Service) AbandonDeadLetter(ctx context.Context, tenantID uuid.UUID, actor, depID, endpointID, reason string) error {
	if err := requireReason(reason); err != nil {
		return err
	}
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var class, pkg string
		err := tx.QueryRow(ctx, `select failure_class, package_id from patch_targets
			where deployment_id = $1 and endpoint_id = $2 and state = 'failed' and dead_lettered_at is not null
			  and abandoned_at is null for update`, depID, endpointID).Scan(&class, &pkg)
		if noRows(err) {
			return errf(ErrNotFound, "no dead-lettered task for %s on %s", depID, endpointID)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update patch_targets set abandoned_at = now(), abandoned_by = $3, updated_at = $4
			where deployment_id = $1 and endpoint_id = $2`, depID, endpointID, actor, s.nowStr()); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.dead_letter_abandoned", ObjectType: "target",
			ObjectID: depID + "/" + endpointID, PackageID: pkg,
			Details: map[string]any{"deployment": depID, "device": endpointID, "failure_class": class, "reason": strings.TrimSpace(reason)}})
	})
}

// --- Diagnostics bundles ------------------------------------------------

// Diagnostics is one diagnostics request and, once received, its bundle's
// size. The bundle itself is only returned by OpenDiagnostics.
type Diagnostics struct {
	ID           uuid.UUID  `json:"id"`
	DeviceID     uuid.UUID  `json:"device_id"`
	DeploymentID string     `json:"deployment_id,omitempty"`
	RequestedBy  string     `json:"requested_by"`
	Reason       string     `json:"reason"`
	State        string     `json:"state"`
	Size         int        `json:"size"`
	Error        string     `json:"error,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	ReceivedAt   *time.Time `json:"received_at,omitempty"`
}

// RequestDiagnostics asks a device for a diagnostics bundle: the agent's
// own install records, the OS installer and servicing logs, disk and power
// state. The device seals it to a key made for this request; the private
// half is kept sealed under the deployment's key encryption key.
func (s *Service) RequestDiagnostics(ctx context.Context, tenantID uuid.UUID, actor string, deviceID uuid.UUID, deploymentID, reason string) (Diagnostics, error) {
	if err := requireReason(reason); err != nil {
		return Diagnostics{}, err
	}
	if s.sealer == nil {
		return Diagnostics{}, errf(ErrConflict, "this server has no key encryption key, so a bundle could not be kept sealed")
	}
	pub, priv, err := protocol.NewSealKey()
	if err != nil {
		return Diagnostics{}, err
	}
	sealedKey, err := s.sealer.Seal(ctx, append(append([]byte{}, pub...), priv...))
	if err != nil {
		return Diagnostics{}, err
	}
	out := Diagnostics{ID: store.NewID(), DeviceID: deviceID, DeploymentID: truncate(deploymentID, 128),
		RequestedBy: actor, Reason: truncate(strings.TrimSpace(reason), 500), State: "requested"}
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from devices where id = $1)`, deviceID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errf(ErrNotFound, "device %s", deviceID)
		}
		payload, err := json.Marshal(protocol.DiagnosticsPayload{RequestID: out.ID.String(), PublicKey: pub, DeploymentID: out.DeploymentID})
		if err != nil {
			return err
		}
		cmdID, err := insertCommandTx(ctx, tx, tenantID, deviceID, protocol.CommandKindPatchDiagnostics, payload)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			insert into patch_diagnostics (id, tenant_id, device_id, deployment_id, command_id, requested_by, reason, sealed_key)
			values ($1,$2,$3,$4,$5,$6,$7,$8) returning created_at`,
			out.ID, tenantID, deviceID, out.DeploymentID, cmdID, actor, out.Reason, sealedKey).Scan(&out.CreatedAt); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.diagnostics_requested", ObjectType: "device",
			ObjectID: deviceID.String(), Details: map[string]any{"request_id": out.ID.String(), "deployment": out.DeploymentID, "reason": out.Reason}})
	})
	if err != nil {
		return Diagnostics{}, err
	}
	if s.notify != nil {
		s.notify(tenantID, deviceID)
	}
	return out, nil
}

// ListDiagnostics returns a device's requests (all devices when nil).
func (s *Service) ListDiagnostics(ctx context.Context, tenantID uuid.UUID, deviceID *uuid.UUID) ([]Diagnostics, error) {
	out := []Diagnostics{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := `select id, device_id, deployment_id, requested_by, reason, state, bundle_size, error, created_at, received_at
			from patch_diagnostics`
		args := []any{}
		if deviceID != nil {
			q += ` where device_id = $1`
			args = append(args, *deviceID)
		}
		rows, err := tx.Query(ctx, q+` order by created_at desc limit 200`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Diagnostics
			if err := rows.Scan(&d.ID, &d.DeviceID, &d.DeploymentID, &d.RequestedBy, &d.Reason, &d.State, &d.Size,
				&d.Error, &d.CreatedAt, &d.ReceivedAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// OpenDiagnostics returns a received bundle (a gzip tar) in the clear. The
// caller has checked patch.diagnostics.read; every opening is audited with
// the reason given.
func (s *Service) OpenDiagnostics(ctx context.Context, tenantID uuid.UUID, actor string, id uuid.UUID, reason string) ([]byte, Diagnostics, error) {
	if err := requireReason(reason); err != nil {
		return nil, Diagnostics{}, err
	}
	if s.sealer == nil {
		return nil, Diagnostics{}, errf(ErrConflict, "this server has no key encryption key")
	}
	var d Diagnostics
	var sealedKey, bundle []byte
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select id, device_id, deployment_id, requested_by, reason, state, bundle_size, error,
				created_at, received_at, sealed_key, bundle
			from patch_diagnostics where id = $1`, id).Scan(&d.ID, &d.DeviceID, &d.DeploymentID, &d.RequestedBy, &d.Reason,
			&d.State, &d.Size, &d.Error, &d.CreatedAt, &d.ReceivedAt, &sealedKey, &bundle)
		if noRows(err) {
			return errf(ErrNotFound, "diagnostics %s", id)
		}
		if err != nil {
			return err
		}
		if d.State != "received" || len(bundle) == 0 {
			return errf(ErrConflict, "the bundle has not arrived")
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.diagnostics_opened", ObjectType: "device",
			ObjectID: d.DeviceID.String(), Details: map[string]any{"request_id": id.String(), "reason": strings.TrimSpace(reason)}})
	})
	if err != nil {
		return nil, Diagnostics{}, err
	}
	keys, err := s.sealer.Open(ctx, sealedKey)
	if err != nil || len(keys) != 64 {
		return nil, Diagnostics{}, errf(ErrConflict, "the request key could not be opened")
	}
	plain, err := protocol.OpenSealed(keys[:32], keys[32:], bundle)
	if err != nil {
		return nil, Diagnostics{}, errf(ErrConflict, "the bundle does not open with its request key")
	}
	return plain, d, nil
}

// settleDiagnostics stores the device's sealed bundle, when commandID was a
// diagnostics request. The bundle stays sealed to the request key.
func (s *Service) settleDiagnostics(ctx context.Context, tx pgx.Tx, tenantID, deviceID, commandID uuid.UUID, res protocol.CommandResult) (bool, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `select id from patch_diagnostics where command_id = $1 and device_id = $2 and state = 'requested'
		for update`, commandID, deviceID).Scan(&id)
	if noRows(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var r protocol.DiagnosticsResult
	failure := res.Error
	if failure == "" {
		if err := json.Unmarshal(res.Result, &r); err != nil || len(r.Sealed) == 0 {
			failure = "the device sent no bundle"
		}
	}
	if failure != "" {
		_, err := tx.Exec(ctx, `update patch_diagnostics set state = 'failed', error = $2, received_at = now() where id = $1`,
			id, truncate(failure, 500))
		if err != nil {
			return true, err
		}
		return true, s.audit(ctx, tx, tenantID, ev{Actor: "device:" + deviceID.String(), Action: "patch.diagnostics_failed",
			ObjectType: "device", ObjectID: deviceID.String(), Failure: true,
			Details: map[string]any{"request_id": id.String(), "error": truncate(failure, 500)}})
	}
	if _, err := tx.Exec(ctx, `update patch_diagnostics set state = 'received', bundle = $2, bundle_size = $3, received_at = now()
		where id = $1`, id, r.Sealed, max(0, min(r.Size, protocol.MaxDiagnosticsBundle))); err != nil {
		return true, err
	}
	return true, s.audit(ctx, tx, tenantID, ev{Actor: "device:" + deviceID.String(), Action: "patch.diagnostics_received",
		ObjectType: "device", ObjectID: deviceID.String(), Details: map[string]any{"request_id": id.String(), "size": r.Size}})
}

// CommandAnswered settles a device's answer to a command the patch plane
// sent: a wake, a diagnostics request or an encryption request. Any other
// command is left alone. The device comes from its certificate.
func (s *Service) CommandAnswered(ctx context.Context, tenantID, deviceID, commandID uuid.UUID, res protocol.CommandResult) error {
	var followUp bool
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if done, err := s.settleWake(ctx, tx, tenantID, deviceID, commandID, res); done || err != nil {
			return err
		}
		if done, err := s.settleDiagnostics(ctx, tx, tenantID, deviceID, commandID, res); done || err != nil {
			return err
		}
		var err error
		followUp, err = s.settleEncryption(ctx, tx, tenantID, deviceID, commandID, res)
		return err
	})
	if err == nil && followUp && s.notify != nil {
		s.notify(tenantID, deviceID)
	}
	return err
}
