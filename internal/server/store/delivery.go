package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Whether what the endpoints recorded is actually reaching us, as distinct from
// whether they are checking in.
//
// The two come apart and the gap between them is invisible from every other
// signal. An agent heartbeats every thirty seconds over a connection that works;
// its spool overflows because the *event upload* is failing, or because it spent
// a fortnight offline and came back; it discards the oldest telemetry to make
// room. The device is green in the console, its last_seen_at is a minute old,
// and a fortnight of "who copied what" is gone.
//
// Block and quarantine records are never discarded (see the spool's makeRoom),
// so what is lost is telemetry rather than the record of what was stopped. That
// makes this a completeness problem rather than an enforcement one -- which is
// exactly the claim an auditor is reading when a logging control says satisfied.

// DeliveryHealth is how much of the fleet's record actually arrived.
type DeliveryHealth struct {
	// Devices is live devices, the denominator for the rest.
	Devices int
	// Losing is how many have discarded at least one event. The number this
	// type exists for.
	Losing int
	// Dropped is the total events discarded across the fleet, ever. Monotonic
	// per device, so this only grows; the rate is what says whether it is
	// happening now, and that lives in the metric.
	Dropped int64
	// Queued is events currently held undelivered on endpoint disks. A risk
	// rather than a loss: they are still there, and they drain when the uplink
	// comes back.
	Queued int64
}

// DeliveryState counts what the fleet has lost and what it is still holding.
func (db *DB) DeliveryState(ctx context.Context, tenantID uuid.UUID) (DeliveryHealth, error) {
	var h DeliveryHealth
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*),
			       count(*) filter (where health_events_dropped > 0),
			       coalesce(sum(health_events_dropped), 0),
			       coalesce(sum(health_spool_depth), 0)
			from devices
			where retired_at is null`,
		).Scan(&h.Devices, &h.Losing, &h.Dropped, &h.Queued)
	})
	if err != nil {
		return DeliveryHealth{}, fmt.Errorf("store: delivery state: %w", err)
	}
	return h, nil
}

// DevicesLosingEvents names the endpoints that have discarded something, for the
// operator who has the count and needs the machines.
//
// Ordered by how much each lost rather than by when it was seen: the machine
// that threw away ten thousand events is the one to look at first, and it may
// well be checking in perfectly happily.
//
// Uses devices_dropping_events_idx from 0026, which was created for this query
// and -- as with the destination-vendor index before it -- spent a work unit
// with nothing asking it anything.
func (db *DB) DevicesLosingEvents(ctx context.Context, tenantID uuid.UUID, limit int) ([]Device, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, machine_id, hostname, os,
			       coalesce(agent_version, ''), mode, last_seen_at,
			       health_events_dropped, health_spool_depth
			from devices
			where retired_at is null and health_events_dropped > 0
			order by health_events_dropped desc
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Device
			if err := rows.Scan(&d.ID, &d.TenantID, &d.MachineID, &d.Hostname, &d.OS,
				&d.AgentVersion, &d.Mode, &d.LastSeenAt,
				&d.EventsDropped, &d.SpoolDepth); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: devices losing events: %w", err)
	}
	return out, nil
}

// SIEMBacklog is how far behind a destination's cursor has fallen.
//
// Distinct from siem.Lag, which is a constant: the forwarder deliberately reads
// only up to now()-Lag so that in-flight ingest transactions land first. That is
// a fixed margin and says nothing about whether the feed is keeping up. This is
// the measured age of the cursor, which is the number an operator actually
// wants and which nothing computed before.
//
// A destination that is erroring is already visible -- last_error is set and the
// console shows it. The case this catches is the quiet one: a feed delivering
// successfully but more slowly than events arrive, falling further behind every
// pass, with no error anywhere.
type SIEMBacklog struct {
	Name string
	// Behind is now() minus the cursor. For a destination that has never
	// delivered, this is measured from when it was created, because a feed that
	// has never sent anything is the worst case rather than an exempt one.
	Behind time.Duration
}

// SIEMBacklogs returns the cursor age of every enabled destination, worst first.
func (db *DB) SIEMBacklogs(ctx context.Context, tenantID uuid.UUID) ([]SIEMBacklog, error) {
	var out []SIEMBacklog
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select name, extract(epoch from now() - cursor_at)
			from siem_destinations
			where enabled
			order by cursor_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b SIEMBacklog
			var seconds float64
			if err := rows.Scan(&b.Name, &seconds); err != nil {
				return err
			}
			// Clamped: a cursor ahead of now() means clock movement, not a feed
			// that has delivered the future.
			if seconds > 0 {
				b.Behind = time.Duration(seconds * float64(time.Second))
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: siem backlogs: %w", err)
	}
	return out, nil
}

// --- Deployment-wide, for the metrics endpoint ------------------------------
//
// Everything above is per tenant, for a console page somebody is reading. These
// two are for the operator of the deployment, who has no tenant in mind and
// wants to know whether anything anywhere is backing up. They aggregate across
// every tenant and return counts only, so no label derived from them can
// identify a customer -- which is the rule for /metrics, an endpoint with no
// authentication in front of it.

// FleetSpool is what the deployment's endpoints are holding undelivered.
type FleetSpool struct {
	// Devices is endpoints the control plane is in contact with: not retired,
	// and not quarantined.
	//
	// Quarantined machines are excluded here and deliberately *not* excluded
	// from DeliveryState, and the difference is the point. DeliveryState counts
	// events already discarded -- a loss that happened, which stays true however
	// long ago the machine went quiet. This counts events still sitting on a
	// disk, which is only meaningful for a machine somebody can still do
	// something about. A device silent for sixty days would otherwise pin the
	// queue depth at whatever it last reported, forever, and a gauge that cannot
	// return to zero is one an operator stops reading.
	Devices int
	// Queued is those endpoints' spool depths, summed.
	Queued int64
	// Deepest is the largest single spool. The sum cannot separate one laptop
	// that spent a fortnight offline from a site that lost egress this morning.
	Deepest int64
}

// FleetSpoolDepth reports undelivered telemetry across every tenant.
func (db *DB) FleetSpoolDepth(ctx context.Context) (FleetSpool, error) {
	var f FleetSpool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*),
			       coalesce(sum(health_spool_depth), 0),
			       coalesce(max(health_spool_depth), 0)
			from devices
			where retired_at is null and quarantined_at is null`,
		).Scan(&f.Devices, &f.Queued, &f.Deepest)
	})
	if err != nil {
		return FleetSpool{}, fmt.Errorf("store: fleet spool depth: %w", err)
	}
	return f, nil
}

// FleetBacklog is how far behind SIEM forwarding has fallen, deployment-wide.
type FleetBacklog struct {
	// Destinations is enabled destinations across every tenant. Published
	// because it is what stops Worst from lying: a deployment with no feeds
	// configured and a deployment whose feeds are all current both report a
	// backlog of zero.
	Destinations int
	// Worst is the oldest cursor among them. One number rather than a
	// per-destination series: naming a destination on an unauthenticated
	// endpoint would say which customer sends to which SIEM.
	Worst time.Duration
}

// FleetSIEMBacklog reports the oldest un-forwarded event across every tenant.
func (db *DB) FleetSIEMBacklog(ctx context.Context) (FleetBacklog, error) {
	var f FleetBacklog
	var seconds float64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*),
			       coalesce(max(extract(epoch from now() - cursor_at)), 0)
			from siem_destinations
			where enabled`,
		).Scan(&f.Destinations, &seconds)
	})
	if err != nil {
		return FleetBacklog{}, fmt.Errorf("store: fleet siem backlog: %w", err)
	}
	// Clamped for the same reason SIEMBacklogs clamps: a cursor ahead of now()
	// is the clock moving, not a feed that delivered the future.
	if seconds > 0 {
		f.Worst = time.Duration(seconds * float64(time.Second))
	}
	return f, nil
}

// TransportHealth is how much of the fleet is verifying this control plane.
type TransportHealth struct {
	// Devices is live devices, the denominator.
	Devices int
	// Insecure is how many report that they are not verifying our certificate.
	//
	// Note what this number cannot tell you. It arrives over the very connection
	// it describes, so an attacker already in that position can strip it. It is
	// built to catch a development flag left on, which is the thing that
	// actually happens, and a forgotten flag reports itself honestly.
	Insecure int
}

// TransportState counts endpoints that are not verifying our certificate.
func (db *DB) TransportState(ctx context.Context, tenantID uuid.UUID) (TransportHealth, error) {
	var h TransportHealth
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*), count(*) filter (where health_insecure_transport)
			from devices
			where retired_at is null`,
		).Scan(&h.Devices, &h.Insecure)
	})
	if err != nil {
		return TransportHealth{}, fmt.Errorf("store: transport state: %w", err)
	}
	return h, nil
}

// DevicesNotVerifying names them, for the operator who has the count and needs
// the machines. Uses devices_insecure_transport_idx from 0027.
func (db *DB) DevicesNotVerifying(ctx context.Context, tenantID uuid.UUID, limit int) ([]Device, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var out []Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, machine_id, hostname, os,
			       coalesce(agent_version, ''), mode, last_seen_at
			from devices
			where retired_at is null and health_insecure_transport
			order by last_seen_at desc nulls last
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Device
			if err := rows.Scan(&d.ID, &d.TenantID, &d.MachineID, &d.Hostname, &d.OS,
				&d.AgentVersion, &d.Mode, &d.LastSeenAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: devices not verifying: %w", err)
	}
	return out, nil
}
