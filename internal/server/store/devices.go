package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrDeviceGroupExists is returned by CreateDeviceGroup for a name the tenant
// already uses. Group names are unique per tenant: a token or a publish is
// scoped by picking one from a list, and two rows reading the same would make
// that a guess.
var ErrDeviceGroupExists = errors.New("store: a device group with that name already exists")

func (db *DB) CreateDeviceGroup(ctx context.Context, tenantID uuid.UUID, name string) (DeviceGroup, error) {
	g := DeviceGroup{ID: NewID(), TenantID: tenantID, Name: name, Kind: GroupStatic, Priority: 100}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into device_groups (id, tenant_id, name) values ($1, $2, $3)
			returning created_at`,
			g.ID, g.TenantID, g.Name).Scan(&g.CreatedAt)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return DeviceGroup{}, ErrDeviceGroupExists
	}
	if err != nil {
		return DeviceGroup{}, fmt.Errorf("store: create device group: %w", err)
	}
	return g, nil
}

// ListDeviceGroups returns a tenant's device groups, newest first -- what an
// admin picks from when scoping an enrollment token or a bundle publish to
// less than the whole fleet.
func (db *DB) ListDeviceGroups(ctx context.Context, tenantID uuid.UUID) ([]DeviceGroup, error) {
	var out []DeviceGroup
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select g.id, g.tenant_id, g.name, g.created_at, g.kind, g.rule, g.priority, g.evaluated_at,
			       (select count(*) from devices d where d.tenant_id = g.tenant_id and d.device_group_id = g.id
			          and d.retired_at is null)
			from device_groups g where g.tenant_id = $1
			order by g.created_at desc`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var g DeviceGroup
			if err := rows.Scan(&g.ID, &g.TenantID, &g.Name, &g.CreatedAt, &g.Kind, &g.Rule, &g.Priority,
				&g.EvaluatedAt, &g.Members); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list device groups: %w", err)
	}
	return out, nil
}

// ErrDeviceRetired means the machine id belongs to a device that has been
// retired. Enrollment refuses it; reinstating is a deliberate act by an admin.
var ErrDeviceRetired = errors.New("store: device is retired")

// EnrollDevice creates or re-binds a device.
//
// Upsert on (tenant_id, machine_id) rather than insert: a reinstalled agent
// presents the same hardware-derived machine id and must land on the existing
// row. Creating a second device would double-count the licence seat and split
// the machine's history across two records.
//
// A retired machine id is refused. That upsert is precisely what would otherwise
// let a stolen laptop walk back in with a fresh certificate, so the refusal is
// here in the write rather than in the service above it: enrollment is not the
// only caller today and will not be the only one tomorrow.
func (db *DB) EnrollDevice(ctx context.Context, d Device) (Device, error) {
	if d.Mode == "" {
		d.Mode = "monitor"
	}
	err := db.InTenant(ctx, d.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		// The workspace's device quota (0534), here in the write for the
		// same reason the retirement refusal is: enrolment is not the only
		// caller. A *QuotaError names the limit.
		if err := checkDeviceQuotaTx(ctx, tx, d.MachineID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `
			insert into devices (id, tenant_id, device_group_id, machine_id, hostname,
			                     os, os_version, agent_version, mode,
			                     instance_kind, instance_pool, non_persistent)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			on conflict (tenant_id, machine_id) do update
			set hostname      = excluded.hostname,
			    os            = excluded.os,
			    os_version    = excluded.os_version,
			    agent_version = excluded.agent_version,
			    instance_kind  = excluded.instance_kind,
			    instance_pool  = excluded.instance_pool,
			    non_persistent = excluded.non_persistent,
			    -- A machine that re-enrolls is back; clear any quarantine,
			    -- and any uninstall tombstone (0122).
			    quarantined_at    = null,
			    quarantine_reason = null,
			    uninstalled_at    = null,
			    -- A VDI slot or cloud instance the stale sweep retired (0408)
			    -- is back too. One an administrator retired is not: that row
			    -- is skipped below and the enrolment refused.
			    retired_at        = null,
			    retirement_reason = case when devices.auto_retired then null else devices.retirement_reason end,
			    retired_by        = case when devices.auto_retired then null else devices.retired_by end,
			    auto_retired      = false
			where devices.retired_at is null or devices.auto_retired
			returning id, enrolled_at, bundle_version`,
			NewID(), d.TenantID, d.DeviceGroupID, d.MachineID, d.Hostname,
			d.OS, d.OSVersion, d.AgentVersion, d.Mode,
			d.InstanceKind, d.InstancePool, d.NonPersistent,
		).Scan(&d.ID, &d.EnrolledAt, &d.BundleVersion)
		if errors.Is(err, pgx.ErrNoRows) {
			// An insert-or-update returns a row in every other case. No row means
			// the DO UPDATE was skipped, and its only predicate is retirement.
			return ErrDeviceRetired
		}
		if err != nil {
			return err
		}

		// The ring is derived from the device id, so it has to be assigned after
		// the upsert settles which id this machine got. A re-enrolling machine
		// keeps its id and therefore its ring, which is what makes a canary
		// group mean the same thing from one release to the next.
		//
		// `not ring_pinned` protects the hand-picked internal ring: an operator
		// who nominated their own laptop as a pilot machine does not lose that
		// because the agent was reinstalled.
		d.RolloutRing = RingForSizes(d.ID, ringSizesTx(ctx, tx, d.TenantID))
		if _, err = tx.Exec(ctx, `
			update devices set rollout_ring = $2 where id = $1 and not ring_pinned`,
			d.ID, d.RolloutRing); err != nil {
			return err
		}
		// A slot the stale sweep retired left patch scope with it; back, it
		// is a patch endpoint again. Nothing for any other device.
		_, err = tx.Exec(ctx, `
			update patch_endpoints set retired_at = '', retired_reason = ''
			where tenant_id = $1 and endpoint_id = $2 and retired_at <> ''
			  and retired_reason like 'stale %'`, d.TenantID, d.ID.String())
		return err
	})
	if errors.Is(err, ErrDeviceRetired) {
		return Device{}, err
	}
	if err != nil {
		return Device{}, fmt.Errorf("store: enroll device: %w", err)
	}
	return d, nil
}

func (db *DB) ListDevices(ctx context.Context, tenantID uuid.UUID) ([]Device, error) {
	var out []Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Retired devices are listed, last. Hiding them would make a machine that
		// was cut off indistinguishable from one that was never enrolled, and
		// "did we retire that laptop?" is a question somebody asks under
		// pressure.
		rows, err := tx.Query(ctx, `
			select devices.id, devices.tenant_id, device_group_id, machine_id, hostname, os,
			       coalesce(os_version, ''), coalesce(agent_version, ''), mode,
			       bundle_version, enrolled_at, last_seen_at, rollout_ring, ring_pinned,
			       health_extension_ok, health_content_version, health_content_rejected,
			       health_shim_healthy,
			       -- The spool. Reported on every heartbeat since the protocol
			       -- was written and, until 0026, selected by nothing: a device
			       -- could be sitting on a full spool discarding telemetry and
			       -- the console showed a healthy green row.
			       health_spool_depth, health_spool_bytes, health_events_dropped,
			       health_insecure_transport, health_user_mode,
			       retired_at, coalesce(retirement_reason, ''), retired_by,
			       coalesce(rb.email, ''), uninstalled_at,
			       devices.business_unit_id, devices.department_id, devices.location_id
			from devices
			left join users rb on rb.id = retired_by
			order by retired_at nulls first, hostname`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var d Device
			if err := rows.Scan(&d.ID, &d.TenantID, &d.DeviceGroupID, &d.MachineID,
				&d.Hostname, &d.OS, &d.OSVersion, &d.AgentVersion, &d.Mode,
				&d.BundleVersion, &d.EnrolledAt, &d.LastSeenAt,
				&d.RolloutRing, &d.RingPinned, &d.ExtensionOK,
				&d.ContentVersion, &d.ContentRejected, &d.ShimHealthy,
				&d.SpoolDepth, &d.SpoolBytes, &d.EventsDropped,
				&d.InsecureTransport, &d.UserMode,
				&d.RetiredAt, &d.RetirementReason, &d.RetiredBy,
				&d.RetiredByEmail, &d.UninstalledAt,
				&d.BusinessUnitID, &d.DepartmentID, &d.LocationID); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// DeviceHealth is what an agent reports about itself.
//
// These counters are the evidence a staged rollout is promoted or halted on
// (ADR-0004 §3), which is why they are stored rather than only logged: a bad
// bundle has to be visible as a number the promoter can compare against a
// threshold, not as a pattern somebody notices in a log.
type DeviceHealth struct {
	Crashes         int64
	VerdictTimeouts int64
	// VerdictOverloads is how many times the device's decision engine was
	// saturated and let an operation through without deciding it (0370).
	VerdictOverloads int64
	RSSBytes         int64
	CPUPercent       float64
	SpoolDepth       int
	// ExtensionOK is whether the browser extension is present and reporting.
	// False is the honest default: a device that has not said otherwise is a
	// device whose web channel is not being watched.
	ExtensionOK bool

	// ContentVersion is the detector content pack this endpoint is running, and
	// ContentRejected says it refused one. Two fields rather than a nullable
	// version: "no pack was sent" and "the pack would not verify" produce the
	// same version and are not the same event.
	ContentVersion  int
	ContentRejected bool

	// ShimHealthy is whether the kernel enforcement shim is attached. Paired with
	// the device's mode by every reader: a monitor-mode agent has no driver and
	// reports false, which is accurate rather than a fault.
	ShimHealthy bool
	// SpoolBytes is disk held by undelivered events; past the cap the agent starts
	// dropping them. UptimeSeconds resetting between heartbeats is a crash loop.
	SpoolBytes    int64
	UptimeSeconds int64

	// EventsDropped is how many events the endpoint discarded since its last
	// acknowledged heartbeat -- a delta, not a total, because the agent's
	// counter does not survive a restart. Added to the stored figure rather
	// than replacing it, so the column is monotonic and `rate()` over it
	// answers "is this device losing data now" rather than "has it ever".
	EventsDropped int

	// SpoolBlocked is true when the agent refused its last event because the
	// spool was full of events that must not be dropped. See 0371.
	SpoolBlocked bool

	// InsecureTransport is set when the endpoint is not verifying our
	// certificate. A development shortcut that persists through every restart
	// and is mentioned by nothing else; see 0027_insecure_transport.sql.
	InsecureTransport bool

	// UserMode is set when the agent runs for one user rather than as a system
	// service; see 0091_device_user_mode.sql.
	UserMode bool

	// BrowserInstall is what the agent finds set up for the browser
	// extension; nil from an agent that does not report it, which clears
	// what an earlier one said. See 0105_device_browser_install.sql.
	BrowserInstall *BrowserInstall

	// OCR is "available" or "unavailable": whether the agent found tesseract
	// to read scanned images and image-only PDFs. Empty from an agent that
	// does not report it, which stores null. See 0107_mail_addin_and_ocr.sql.
	OCR string

	// SecurityProducts is the JSON array of antivirus and EDR products the
	// agent found (0481), already checked and bounded; nil leaves the stored
	// list as it was (an agent that did not say).
	SecurityProducts []byte

	// Mode is the stance the agent is configured to take: "monitor" or
	// "enforce". Empty (an agent too old to say) leaves the stored mode alone,
	// as does anything else, so a malformed beat cannot flip a device's
	// recorded stance.
	//
	// Every agent has sent this since the heartbeat existed and the server
	// threw it away: devices.mode stayed at the enrolment default, so the
	// fleet always read as monitoring and the rollout gate that asks "can the
	// devices in enforce mode still block" never had a device to ask about.
	Mode string

	// CustomRejected is, per tenant-detector id, why this endpoint would not
	// run that detector. The map the agent's content layer built for the
	// current bundle: empty (or nil) when every tenant detector runs, so the
	// stored column goes back to '{}' and an earlier rejection does not
	// outlive the detector being fixed. See 0123.
	CustomRejected map[string]string

	// Loss counters (0403), cumulative since the agent started and assigned
	// like VerdictTimeouts. Zero from an agent that predates them.
	EvalErrors         int64
	SpoolWriteFailures int64
	WatchOverflows     int64
	VerdictFailOpen    int64
	BrowserMissed      int64

	// IdentityCopied: the heartbeat came from a machine other than the one
	// this identity was enrolled on (PRD 32). Recorded as a time.
	IdentityCopied bool

	// Presence (0405): the agent's interval in seconds (zero: not reported),
	// whether it says goodbye before going quiet, and the goodbye on this
	// beat ("" on an ordinary one, which clears the last).
	HeartbeatSeconds   int
	AnnouncesDeparture bool
	Departing          string

	// Decision latency (0406): the p95 of the agent's recent synchronous
	// decisions in milliseconds and how many it covers. No samples stores
	// null, so an agent that restarted does not keep an old figure.
	DecisionP95Ms   int64
	DecisionSamples int
}

// BrowserInstall mirrors protocol.BrowserInstall: which browsers have a
// force-install entry for the extension and its native host registered, and
// whether a Windows machine is managed ("yes", "no", or "" unknown).
type BrowserInstall struct {
	Policy     []string `json:"policy,omitempty"`
	NativeHost []string `json:"native_host,omitempty"`
	Managed    string   `json:"managed,omitempty"`
	UserScope  bool     `json:"user_scope,omitempty"`
}

// json is the column value: nil (SQL null) for nil.
func (b *BrowserInstall) json() []byte {
	if b == nil {
		return nil
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil
	}
	return raw
}

// UninstallTombstoneGrace is how long after an uninstall tombstone (0122) a
// heartbeat leaves it standing; a heartbeat later than that clears it.
const UninstallTombstoneGrace = 5 * time.Minute

// customRejectedJSON is the column value for a heartbeat beat. A nil map is
// the "the endpoint did not report this field" case -- every agent older than
// 0123's field -- and passes as SQL null so the UPDATE below leaves the
// stored figure alone rather than clearing it. An explicit empty map *is*
// the "everything runs now" report and stores '{}', which is what lets a
// detector that was dropped stop counting once it is fixed.
func customRejectedJSON(m map[string]string) []byte {
	if m == nil {
		return nil
	}
	if len(m) == 0 {
		return []byte("{}")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return []byte("{}")
	}
	return raw
}

// DeviceVerdictTimeouts is how many times this device's shim has allowed an
// operation because the decision did not answer. Zero when the device has
// never reported one.
func (db *DB) DeviceVerdictTimeouts(ctx context.Context, tenantID, deviceID uuid.UUID) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select coalesce(health_verdict_timeouts, 0) from devices where id = $1`, deviceID).Scan(&n)
		if errors.Is(err, pgx.ErrNoRows) {
			n = 0
			return nil
		}
		return err
	})
	return n, err
}

// DeviceVerdictOverloads is how many times this device's decision engine was
// saturated and let an operation through without deciding it (0370). A
// timeout is one slow decision; an overload wave is the whole engine unable
// to queue the next request, which is every operation on the device failing
// open at once.
func (db *DB) DeviceVerdictOverloads(ctx context.Context, tenantID, deviceID uuid.UUID) (int64, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select coalesce(health_verdict_overloads, 0) from devices where id = $1`, deviceID).Scan(&n)
		if errors.Is(err, pgx.ErrNoRows) {
			n = 0
			return nil
		}
		return err
	})
	return n, err
}

// Heartbeat records liveness and health. Returns pgx.ErrNoRows when the device
// does not belong to the tenant, because RLS hides the row from the UPDATE.
//
// A device that checks in is, by definition, no longer missing, so this clears
// any quarantine. Quarantine is an alert about silence, not a punishment.
func (db *DB) Heartbeat(ctx context.Context, tenantID, deviceID uuid.UUID, at time.Time, bundleVersion int64, health DeviceHealth) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update devices
			set last_seen_at = $2, bundle_version = $3,
			    quarantined_at = null, quarantine_reason = null,
			    health_crashes = $4,
			    health_verdict_timeouts = $5,
			    health_verdict_overloads = $23,
			    health_rss_bytes = $6,
			    health_cpu_percent = $7,
			    health_spool_depth = $8,
			    health_extension_ok = $9,
			    health_content_version = $10,
			    health_content_rejected = $11,
			    health_shim_healthy = $12,
			    health_spool_bytes = $13,
			    health_uptime_seconds = $14,
			    -- Accumulated, not assigned: the agent sends a delta since its
			    -- last acknowledged beat and its own counter resets on restart.
			    health_events_dropped = health_events_dropped + $15,
			    health_spool_blocked = $24,
			    health_eval_errors = greatest($25::bigint, 0),
			    health_spool_write_failures = greatest($26::bigint, 0),
			    health_watch_overflows = greatest($27::bigint, 0),
			    health_verdict_fail_open = greatest($28::bigint, 0),
			    health_browser_missed = greatest($29::bigint, 0),
			    identity_copy_reported_at = case when $30::boolean then $2 else identity_copy_reported_at end,
			    heartbeat_seconds = case when $31::int > 0 then $31::int else heartbeat_seconds end,
			    announces_departure = $32::boolean,
			    departure_reason = case when $33::text in ('sleep', 'shutdown', 'stopped') then $33::text end,
			    departed_at = case when $33::text in ('sleep', 'shutdown', 'stopped') then $2 end,
			    health_decision_p95_ms = case when $35::int > 0 then least(greatest($34::bigint, 0), 2147483647)::int end,
			    health_decision_samples = case when $35::int > 0 then $35::int end,
			    health_security_products = case when $36::jsonb is not null then $36::jsonb else health_security_products end,
			    health_insecure_transport = $16,
			    health_user_mode = $17,
			    mode = case when $18::text in ('monitor', 'enforce') then $18::text else mode end,
			    health_browser_install = $19::jsonb,
			    health_ocr = case when $20::text in ('available', 'unavailable') then $20::text end,
			    -- Null means "the endpoint did not report the field" (every agent
			    -- older than 0123's field), so the stored figure stays: overwriting
			    -- it with '{}' would clear a rejection the new reporters recorded.
			    health_custom_rejected = case when $22::jsonb is not null
			        then $22::jsonb else health_custom_rejected end,
			    health_reported_at = $2,
			    -- The uninstall tombstone (0122) stands while the device is
			    -- quiet. Heard from well after it -- a reinstall that kept the
			    -- identity, or an uninstall that stopped after the code was
			    -- checked -- the agent is evidently still here. The grace
			    -- covers the beat a still-running agent sends between the
			    -- report and its service being removed.
			    uninstalled_at = case when uninstalled_at > $2::timestamptz - $21::interval then uninstalled_at end
			where id = $1`,
			deviceID, at, bundleVersion,
			health.Crashes, health.VerdictTimeouts, health.RSSBytes,
			health.CPUPercent, health.SpoolDepth, health.ExtensionOK,
			health.ContentVersion, health.ContentRejected,
			health.ShimHealthy, health.SpoolBytes, health.UptimeSeconds,
			health.EventsDropped, health.InsecureTransport, health.UserMode, health.Mode,
			health.BrowserInstall.json(), health.OCR, UninstallTombstoneGrace,
			customRejectedJSON(health.CustomRejected),
			health.VerdictOverloads, health.SpoolBlocked,
			health.EvalErrors, health.SpoolWriteFailures, health.WatchOverflows,
			health.VerdictFailOpen, health.BrowserMissed, health.IdentityCopied,
			health.HeartbeatSeconds, health.AnnouncesDeparture, health.Departing,
			health.DecisionP95Ms, health.DecisionSamples, health.SecurityProducts)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// DeviceGroupOf returns the group a device belongs to, or nil for none.
func (db *DB) DeviceGroupOf(ctx context.Context, tenantID, deviceID uuid.UUID) (*uuid.UUID, error) {
	var groupID *uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select device_group_id from devices where id = $1`, deviceID).Scan(&groupID)
	})
	return groupID, err
}

// QuarantinedDevice names one device a sweep just flagged, for the notice
// that goes out about it.
type QuarantinedDevice struct {
	TenantID uuid.UUID
	ID       uuid.UUID
	Hostname string
	// LastSeenAt is nil for a device that enrolled and never checked in.
	LastSeenAt *time.Time
}

// QuarantineStaleDevicesReturning flags devices that have not been seen
// since `cutoff` and returns the rows it flagged -- the webhook worker
// needs to say which device went quiet, and a count cannot.
//
// Cross-tenant by design: this is a background sweep, not a request. A fleet
// going quiet is a signal -- a rollout that broke the agent, a group that lost
// network egress, machines that were decommissioned without being retired --
// and it must be visible in the console rather than showing up as devices that
// simply stop appearing in reports.
//
// A retired device is out of the fleet and is not swept: it would be flagged,
// and a device-offline webhook sent for a machine somebody had already taken
// out of service on purpose.
//
// Devices that have never checked in are measured from enrollment, so an
// installer that enrolls and then never runs again is caught too. The
// statement has no explicit lock: `where quarantined_at is null` is enough,
// because under READ COMMITTED a second sweeper blocked on a row re-reads
// that clause once the first commits and skips it -- see the concurrency
// test.
func (db *DB) QuarantineStaleDevicesReturning(ctx context.Context, cutoff time.Time, reason string) ([]QuarantinedDevice, error) {
	var out []QuarantinedDevice
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update devices
			set quarantined_at = now(), quarantine_reason = $2
			where quarantined_at is null
			  and retired_at is null
			  and coalesce(last_seen_at, enrolled_at) < $1
			returning tenant_id, id, hostname, last_seen_at`,
			cutoff, reason)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d QuarantinedDevice
			if err := rows.Scan(&d.TenantID, &d.ID, &d.Hostname, &d.LastSeenAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// ListQuarantinedDevices returns the devices currently flagged, for the console.
func (db *DB) ListQuarantinedDevices(ctx context.Context, tenantID uuid.UUID) ([]Device, error) {
	var out []Device
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, device_group_id, machine_id, hostname, os,
			       coalesce(os_version, ''), coalesce(agent_version, ''), mode,
			       bundle_version, enrolled_at, last_seen_at
			from devices
			where quarantined_at is not null
			order by last_seen_at nulls first`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var d Device
			if err := rows.Scan(&d.ID, &d.TenantID, &d.DeviceGroupID, &d.MachineID,
				&d.Hostname, &d.OS, &d.OSVersion, &d.AgentVersion, &d.Mode,
				&d.BundleVersion, &d.EnrolledAt, &d.LastSeenAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}

// DeviceGroupInUseError is DeleteDeviceGroup refusing a group something
// still names. Deleting it would silently change what those things apply to
// (a policy or a watched path scoped to the group would reach no device, a
// maintenance window would vanish), so the administrator removes or
// re-scopes each one first.
type DeviceGroupInUseError struct {
	// Uses describes each reference, for the person deleting the group.
	Uses []string
}

func (e *DeviceGroupInUseError) Error() string {
	return "store: device group is still in use: " + strings.Join(e.Uses, "; ")
}

// deviceGroupUses lists what still names a group, in words.
func deviceGroupUses(ctx context.Context, tx pgx.Tx, id uuid.UUID) ([]string, error) {
	var uses []string
	names := func(what, q string, args ...any) error {
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return nil
		}
		const show = 3
		quoted := make([]string, 0, show)
		for i, n := range list {
			if i == show {
				break
			}
			quoted = append(quoted, `"`+n+`"`)
		}
		s := what + " " + strings.Join(quoted, ", ")
		if len(list) > show {
			s += fmt.Sprintf(" and %d more", len(list)-show)
		}
		uses = append(uses, s)
		return nil
	}
	count := func(one, many, q string, args ...any) error {
		var n int
		if err := tx.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			return err
		}
		switch {
		case n == 1:
			uses = append(uses, one)
		case n > 1:
			uses = append(uses, fmt.Sprintf(many, n))
		}
		return nil
	}
	steps := []func() error{
		func() error {
			return names("the policy", `
				select p.name from policies p
				join policy_versions v on v.policy_id = p.id and v.version = p.current_version
				where strpos(v.document::text, $1) > 0
				order by p.name`, id.String())
		},
		func() error {
			return names("the watched path", `
				select path from fim_watch_paths where device_group_id = $1 order by path`, id)
		},
		func() error {
			return names("the configuration baseline", `
				select name from config_baselines where device_group_id = $1 order by name`, id)
		},
		func() error {
			return names("the playbook", `
				select name from playbooks where $1 = any(device_group_ids) order by name`, id)
		},
		func() error {
			return count("a maintenance window", "%d maintenance windows", `
				select count(*) from patch_maintenance_windows where group_id = $1`, id)
		},
		func() error {
			return count("a live adaptive watchlist entry", "%d live adaptive watchlist entries", `
				select count(*) from adaptive_watchlist
				where device_group_id = $1 and revoked_at is null and until_at > now()`, id)
		},
		func() error {
			return count("an unexpired enrollment token", "%d unexpired enrollment tokens", `
				select count(*) from enrollment_tokens
				where (device_group_id = $1 or $1 = any(device_group_ids))
				  and revoked_at is null and expires_at > now()`, id)
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return uses, nil
}

// DeleteDeviceGroup removes a group. Devices in it become ungrouped (and
// so run the tenant-wide bundle); bundles published to the group alone go
// with it. A group anything else still names is refused with a
// *DeviceGroupInUseError. ErrDeviceGroupNotFound for an id that is not the
// tenant's.
func (db *DB) DeleteDeviceGroup(ctx context.Context, tenantID, id uuid.UUID) (DeviceGroup, error) {
	var g DeviceGroup
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select id, tenant_id, name, created_at, kind, priority,
			       (select count(*) from devices d where d.device_group_id = g.id and d.retired_at is null)
			from device_groups g where id = $1 for update`, id).
			Scan(&g.ID, &g.TenantID, &g.Name, &g.CreatedAt, &g.Kind, &g.Priority, &g.Members)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceGroupNotFound
		}
		if err != nil {
			return err
		}
		uses, err := deviceGroupUses(ctx, tx, id)
		if err != nil {
			return err
		}
		if len(uses) > 0 {
			return &DeviceGroupInUseError{Uses: uses}
		}
		_, err = tx.Exec(ctx, `delete from device_groups where id = $1`, id)
		return err
	})
	var inUse *DeviceGroupInUseError
	if errors.Is(err, ErrDeviceGroupNotFound) || errors.As(err, &inUse) {
		return DeviceGroup{}, err
	}
	if err != nil {
		return DeviceGroup{}, fmt.Errorf("store: delete device group: %w", err)
	}
	return g, nil
}

// RenameDeviceGroup changes a group's name, returning the old name and the
// group. ErrDeviceGroupExists for a name the tenant already uses,
// ErrDeviceGroupNotFound for an id that is not the tenant's.
func (db *DB) RenameDeviceGroup(ctx context.Context, tenantID, id uuid.UUID, name string) (string, DeviceGroup, error) {
	var before string
	var g DeviceGroup
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select name from device_groups where id = $1 for update`, id).Scan(&before)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceGroupNotFound
		}
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `update device_groups set name = $2 where id = $1
			returning id, tenant_id, name, created_at, kind, rule, priority`, id, name).
			Scan(&g.ID, &g.TenantID, &g.Name, &g.CreatedAt, &g.Kind, &g.Rule, &g.Priority)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return "", DeviceGroup{}, ErrDeviceGroupExists
	}
	if errors.Is(err, ErrDeviceGroupNotFound) {
		return "", DeviceGroup{}, err
	}
	if err != nil {
		return "", DeviceGroup{}, fmt.Errorf("store: rename device group: %w", err)
	}
	return before, g, nil
}
