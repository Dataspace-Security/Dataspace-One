package patch

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The dispatcher turns pending targets into `update` commands on the existing
// per-device command channel. The command carries a signed ticket; the device
// then downloads (through AuthorizeDownload), verifies and stages the package
// and reports back through Sync. Nothing here streams package bytes.
//
// Each assignment is one tenant transaction that locks the target row (skip
// locked), writes the command, flips the target to `assigned` and audits it, so
// a crash leaves either all of it or none of it: there is no half-dispatched
// state to revert, and two replicas can never assign the same target twice. The
// advisory lock in RunDispatcher only stops the replicas doing the same scan
// at once.

// dispatchLockKey serialises dispatch passes across replicas. Any fixed value
// works; this one is the ASCII of "PATCHDSP" so it is recognisable in pg_locks.
const dispatchLockKey int64 = 0x5041544348445350

// AssignmentExpiry is how long an assigned target may wait for its device
// before it returns to pending (the command is superseded and sent again).
const AssignmentExpiry = 24 * time.Hour

// dispatchBatch bounds the targets one tenant pass assigns.
const dispatchBatch = 500

// dispatchTenants lists tenants that have a pending target in an active
// deployment. Cross-tenant and read-only, so it runs on the system pool.
func dispatchTenants(ctx context.Context, tx pgx.Tx) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `
		select distinct t.tenant_id
		from patch_targets t join patch_deployments d on d.deployment_id = t.deployment_id and d.tenant_id = t.tenant_id
		where t.state = 'pending' and d.state = 'active' and t.ring <= d.current_ring`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DispatchPending assigns every dispatchable pending target in every tenant and
// returns how many it assigned. It is safe to call concurrently from several
// replicas (see the package comment); RunDispatcher adds the advisory lock.
func (s *Service) DispatchPending(ctx context.Context) (int, error) {
	var tenants []uuid.UUID
	if err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		tenants, err = dispatchTenants(ctx, tx)
		return err
	}); err != nil {
		return 0, err
	}
	return s.dispatchAll(ctx, tenants)
}

func (s *Service) dispatchAll(ctx context.Context, tenants []uuid.UUID) (int, error) {
	total := 0
	for _, t := range tenants {
		n, err := s.dispatchTenant(ctx, t)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// dispatchCandidate is one pending target read for assignment.
type dispatchCandidate struct {
	depID, endpointID, packageID string
	maxConcurrent                int
	// Device group and site for maintenance window and network limit checks.
	deviceGroupID uuid.UUID
	site          string
}

// dispatchTenant assigns pending targets for one tenant, then wakes the devices
// once the transaction has committed.
func (s *Service) dispatchTenant(ctx context.Context, tenantID uuid.UUID) (int, error) {
	var woken []uuid.UUID
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		woken = nil
		halted, err := installHalted(ctx, tx)
		if err != nil {
			return err
		}
		if halted {
			// Pending targets stay pending. Assigned and installing targets
			// are not in this query, so an install already running continues.
			return nil
		}
		if stopped, err := globalStopTx(ctx, tx); err != nil || stopped {
			return err // the platform operator's stop: same as a halt
		}
		rows, err := tx.Query(ctx, `
			select t.deployment_id, t.endpoint_id, t.package_id, d.max_concurrent,
			       coalesce(dv.device_group_id, '00000000-0000-0000-0000-000000000000'), coalesce(e.site, '')
			from patch_targets t
			  join patch_deployments d on d.deployment_id = t.deployment_id
			  join patch_endpoints e on e.endpoint_id = t.endpoint_id
			  left join devices dv on dv.id::text = t.endpoint_id
			where t.state = 'pending' and d.state = 'active' and t.ring <= d.current_ring
			  and e.retired_at = ''
			  and exists (select 1 from devices dv where dv.id::text = t.endpoint_id)
			  -- A retried target waits out its backoff (failures.go).
			  and (t.next_attempt_at is null or t.next_attempt_at <= $2)
			order by d.emergency desc, t.ring, t.deployment_id, t.endpoint_id
			limit $1
			for update of t skip locked`, dispatchBatch, s.now())
		if err != nil {
			return err
		}
		var cands []dispatchCandidate
		for rows.Next() {
			var c dispatchCandidate
			if err := rows.Scan(&c.depID, &c.endpointID, &c.packageID, &c.maxConcurrent, &c.deviceGroupID, &c.site); err != nil {
				rows.Close()
				return err
			}
			cands = append(cands, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		inflight := map[string]int{}
		deps := map[string]Deployment{}
		toldBlocked := false
		for _, c := range cands {
			if skip, err := s.skipBlocked(ctx, tx, tenantID, c.packageID, c.depID, &toldBlocked); err != nil {
				return err
			} else if skip {
				continue
			}
			deviceID, err := uuid.Parse(c.endpointID)
			if err != nil {
				continue // not a device-backed endpoint
			}
			if c.maxConcurrent > 0 {
				n, ok := inflight[c.depID]
				if !ok {
					if err := tx.QueryRow(ctx, `
						select count(*) from patch_targets
						where deployment_id = $1 and state in ('assigned','downloading','installing')`,
						c.depID).Scan(&n); err != nil {
						return err
					}
				}
				if n >= c.maxConcurrent {
					inflight[c.depID] = n
					continue
				}
				inflight[c.depID] = n + 1
			}
			d, ok := deps[c.depID]
			if !ok {
				if d, err = getDeployment(ctx, tx, c.depID); err != nil {
					return err
				}
				deps[c.depID] = d
			}
			// Maintenance-window gate: if the device's group has a window and
			// we are outside it, leave the target pending for the next pass.
			mw, mwErr := effectiveMaintenanceWindowTx(ctx, tx, tenantID, c.deviceGroupID) // in this tx: no second pool connection
			if mwErr != nil {
				return mwErr
			}
			if holdOutsideWindow(mw, s.now(), d.Emergency) || d.windowHold(s.now()) {
				continue
			}
			// A device stop or a blackout leaves it pending (stops.go,
			// blackouts.go); so does a package it depends on that is not
			// installed on this device yet (selfservice.go).
			if why, err := installGateTx(ctx, tx, c.endpointID, s.now(), d.Emergency); err != nil {
				return err
			} else if why != "" {
				continue
			}
			if missing, err := missingDependencyTx(ctx, tx, c.endpointID, c.packageID); err != nil {
				return err
			} else if missing != "" {
				continue
			}
			// Fail-safe: a package that is no longer approved, or a missing
			// signer, simply leaves the target pending. Nothing is sent.
			st, err := s.ticketFor(ctx, tx, tenantID, deviceID, d, c.packageID, c.site)
			if err != nil {
				continue
			}
			if err := s.assign(ctx, tx, tenantID, deviceID, d, c, st); err != nil {
				return err
			}
			woken = append(woken, deviceID)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if s.notify != nil {
		for _, dev := range woken {
			s.notify(tenantID, dev)
		}
	}
	return len(woken), nil
}

// assign writes the update command and moves the target pending -> assigned.
func (s *Service) assign(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, d Deployment, c dispatchCandidate, st protocol.SignedPatchTicket) error {
	var kb string
	if err := tx.QueryRow(ctx, `select kb from patch_packages where package_id = $1`, c.packageID).Scan(&kb); err != nil {
		return err
	}
	payload, err := json.Marshal(protocol.UpdatePayload{PackageID: c.packageID, KB: kb, Ticket: &st})
	if err != nil {
		return err
	}
	cmdID, err := insertCommandTx(ctx, tx, tenantID, deviceID, protocol.CommandKindUpdate, payload)
	if err != nil {
		return err
	}
	ticketID, notAfter := ticketMeta(st)
	lenient, err := endpointLenient(ctx, tx, deviceID)
	if err != nil {
		return err
	}
	now := s.nowStr()
	tag, err := tx.Exec(ctx, `
		update patch_targets set state = 'assigned', assigned_at = $3, command_id = $4, ticket_id = $5,
			ticket_not_after = $6, policy_rev = $7, detail = '', updated_at = $3,
			grants_issued = 0, ticket_lenient = $8
		where deployment_id = $1 and endpoint_id = $2 and state = 'pending'`,
		c.depID, c.endpointID, now, cmdID, ticketID, notAfter, d.PolicyRev, lenient)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errf(ErrConflict, "target %s/%s changed during dispatch", c.depID, c.endpointID)
	}
	if err := recordEndpointHistory(ctx, tx, tenantID, c.endpointID, c.depID, c.packageID, "assigned", 0, ""); err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, ev{Actor: "system:dispatcher", Action: "target.assigned", ObjectType: "target",
		ObjectID: c.depID + "/" + c.endpointID, PackageID: c.packageID,
		Details: map[string]any{"deployment": c.depID, "device": c.endpointID, "command_id": cmdID.String(), "ticket_id": ticketID}})
}

// insertCommandTx queues a device command inside the caller's tenant
// transaction, so it commits or rolls back with the state change that caused
// it. It is the same row store.DB.CreateCommand writes (that method opens its
// own transaction, which would split the two), with a system-issued
// (created_by null) command.
func insertCommandTx(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, kind string, payload []byte) (uuid.UUID, error) {
	id := store.NewID()
	_, err := tx.Exec(ctx, `
		insert into device_commands (id, tenant_id, device_id, kind, payload, created_by)
		values ($1, $2, $3, $4, $5, null)`, id, tenantID, deviceID, kind, payload)
	return id, err
}

// SweepStaleAssignments returns assigned targets whose device never took the
// command within `after` to pending, superseding the old command, so the next
// dispatch pass assigns them again. Idempotent and safe on every replica.
func (s *Service) SweepStaleAssignments(ctx context.Context, after time.Duration) error {
	if after <= 0 {
		return nil
	}
	cutoff := s.now().Add(-after).UTC().Format(time.RFC3339Nano)
	var tenants []uuid.UUID
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct t.tenant_id
			from patch_targets t join patch_deployments d on d.deployment_id = t.deployment_id and d.tenant_id = t.tenant_id
			where t.state = 'assigned' and t.assigned_at <> '' and t.assigned_at < $1 and d.state in ('active','paused')`, cutoff)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			tenants = append(tenants, id)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, tenantID := range tenants {
		if err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			return s.expireAssignments(ctx, tx, tenantID, cutoff)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) expireAssignments(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, cutoff string) error {
	rows, err := tx.Query(ctx, `
		select t.deployment_id, t.endpoint_id, t.package_id, t.command_id
		from patch_targets t join patch_deployments d on d.deployment_id = t.deployment_id
		where t.state = 'assigned' and t.assigned_at <> '' and t.assigned_at < $1 and d.state in ('active','paused')
		for update of t skip locked`, cutoff)
	if err != nil {
		return err
	}
	type ref struct {
		dep, ep, pkg string
		cmd          *uuid.UUID
	}
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.dep, &r.ep, &r.pkg, &r.cmd); err != nil {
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
		if r.cmd != nil {
			// Supersede the unanswered command so a late device does not act on it.
			if _, err := tx.Exec(ctx, `
				update device_commands set completed_at = now(), error = 'superseded: assignment expired'
				where id = $1 and completed_at is null`, *r.cmd); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			update patch_targets set state = 'pending', assigned_at = '', command_id = null, ticket_id = '',
				ticket_not_after = '', detail = 'assignment expired: the device did not respond', updated_at = $3
			where deployment_id = $1 and endpoint_id = $2 and state = 'assigned'`, r.dep, r.ep, s.nowStr()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:dispatcher", Action: "target.assignment_expired", ObjectType: "target",
			ObjectID: r.dep + "/" + r.ep, PackageID: r.pkg,
			Details: map[string]any{"deployment": r.dep, "device": r.ep, "after": AssignmentExpiry.String()}}); err != nil {
			return err
		}
	}
	return nil
}

// RunDispatcher dispatches pending targets every `every` until ctx ends. Run it
// on the api role only. Each pass takes a Postgres advisory lock, so any number
// of replicas can run it and exactly one does the work per pass. A failed pass
// is logged and retried on the next tick; it never stops the loop (the patch
// plane is fail-safe, and nothing here touches the DLP loops).
func (s *Service) RunDispatcher(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 30 * time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		s.dispatchPass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) dispatchPass(ctx context.Context) {
	defer func() {
		// A panic in the patch plane must never take the process down.
		if r := recover(); r != nil {
			slog.Error("patch dispatcher panic", "panic", r)
		}
	}()
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var got bool
		if err := tx.QueryRow(ctx, `select pg_try_advisory_xact_lock($1)`, dispatchLockKey).Scan(&got); err != nil {
			return err
		}
		if !got {
			return nil // another replica is dispatching
		}
		tenants, err := dispatchTenants(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := s.dispatchAll(ctx, tenants); err != nil {
			return err
		}
		return s.SweepStaleAssignments(ctx, AssignmentExpiry)
	})
	if err != nil && ctx.Err() == nil {
		slog.Warn("patch dispatch pass failed", "err", err)
	}
}
