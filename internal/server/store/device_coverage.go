package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Coverage: what each device reports about its own ability to protect, read in
// one place for the code that turns it into gaps (internal/server/coverage).
// See 0098_coverage_gaps.sql.

// DefaultSilentHours is how long a device may go without checking in before it
// has a coverage gap, for a tenant that has not chosen.
const DefaultSilentHours = 24

// MaxSilentHours bounds the setting, as the schema does: thirty days. Past that
// the quarantine sweep's sixty days is the alert that applies.
const MaxSilentHours = 720

// ErrSilentHoursRange is a silent-hours value outside [1, MaxSilentHours].
var ErrSilentHoursRange = errors.New("store: silent hours must be between 1 and 720")

// DeviceCoverage is one device as the coverage derivation needs it: every
// health fact the heartbeat stores, the scope it gets policy from, and which
// browsers its software inventory lists.
type DeviceCoverage struct {
	ID            uuid.UUID
	Hostname      string
	OS            string
	OSVersion     string
	AgentVersion  string
	Mode          string
	DeviceGroupID *uuid.UUID
	GroupName     string
	BundleVersion int64
	RolloutRing   int16
	RingPinned    bool
	EnrolledAt    time.Time
	LastSeenAt    *time.Time
	// HealthReportedAt is when the last heartbeat carrying health arrived. Nil
	// for a device that enrolled and never reported: its health columns are
	// defaults, not facts, and nothing is derived from them.
	HealthReportedAt *time.Time

	ExtensionOK       bool
	ShimHealthy       bool
	ContentVersion    int
	ContentRejected   bool
	InsecureTransport bool
	UserMode          bool
	SpoolDepth        int
	SpoolBytes        int64
	EventsDropped     int64
	SpoolBlocked      bool
	Crashes           int64
	VerdictTimeouts   int64
	// VerdictOverloads is how many times the device's decision engine was
	// saturated and let the operation through without deciding it. 0370.
	VerdictOverloads int64
	// Loss counters (0403): checks the agent could not make or record.
	EvalErrors         int64
	SpoolWriteFailures int64
	WatchOverflows     int64
	VerdictFailOpen    int64
	BrowserMissed      int64
	// IdentityCopyReportedAt is the last heartbeat from a copy of this
	// device's identity on another machine (0404, PRD 32); nil when none.
	IdentityCopyReportedAt *time.Time
	// Presence (0405). HeartbeatSeconds is zero when the agent never said.
	// DepartureReason is the goodbye since the last ordinary beat, "" when
	// there was none; DepartedAt when it was sent.
	HeartbeatSeconds   int
	AnnouncesDeparture bool
	DepartureReason    string
	DepartedAt         *time.Time
	// DecisionP95Ms over DecisionSamples synchronous decisions (0406); zero
	// samples when not reported.
	DecisionP95Ms   int
	DecisionSamples int
	// ClonedFrom is the device this one was split from as a clone (0407),
	// with its hostname; nil for a device enrolled the ordinary way.
	ClonedFrom         *uuid.UUID
	ClonedFromHostname string

	// SoftwareReportedAt is when the device last sent its software inventory;
	// nil when it never has, in which case Browsers says nothing either way.
	SoftwareReportedAt *time.Time
	// Browsers is the inventory entries that look like a web browser, as
	// reported. The coverage package decides which of them really are.
	Browsers []string

	// BrowserInstall is what the agent finds set up for the extension; nil
	// when it has not reported it.
	BrowserInstall *BrowserInstall

	// OCR is "available", "unavailable", or "" when the agent does not say.
	OCR string

	// SecurityProducts are the antivirus and EDR products the agent found
	// (0481); nil when it has not said.
	SecurityProducts []protocol.SecurityProduct

	Quarantined bool
	Retired     bool
	// Uninstalled is set while the device carries an uninstall tombstone
	// (devices.uninstalled_at, 0122): the agent was removed with the code, so
	// it is out of the fleet the console counts, not silent.
	Uninstalled bool
}

// DeviceCoverageStates reads every device that is still in the fleet, or the
// one device named (retired or not) when deviceID is set.
//
// One query for the fleet rather than one per device: the alert sweep reads a
// whole tenant every pass, and a tenant is meant to be ten thousand machines.
// The browser list is a correlated read of the software inventory, bounded by
// its (tenant_id, device_id, name, version) unique index.
func (db *DB) DeviceCoverageStates(ctx context.Context, tenantID uuid.UUID, deviceID *uuid.UUID) ([]DeviceCoverage, error) {
	var out []DeviceCoverage
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.id, d.hostname, d.os, coalesce(d.os_version, ''),
			       coalesce(d.agent_version, ''), d.mode, d.device_group_id,
			       coalesce(g.name, ''), d.bundle_version, d.rollout_ring, d.ring_pinned,
			       d.enrolled_at, d.last_seen_at, d.health_reported_at,
			       d.health_extension_ok, d.health_shim_healthy,
			       d.health_content_version, d.health_content_rejected,
			       d.health_insecure_transport, d.health_user_mode, d.health_browser_install,
			       coalesce(d.health_ocr, ''), d.health_spool_depth, d.health_spool_bytes, d.health_events_dropped,
			       d.health_spool_blocked,
			       d.health_crashes, d.health_verdict_timeouts, d.health_verdict_overloads,
			       d.health_eval_errors, d.health_spool_write_failures, d.health_watch_overflows,
			       d.health_verdict_fail_open, d.health_browser_missed, d.identity_copy_reported_at,
			       coalesce(d.heartbeat_seconds, 0), d.announces_departure,
			       coalesce(d.departure_reason, ''), d.departed_at,
			       coalesce(d.health_decision_p95_ms, 0), coalesce(d.health_decision_samples, 0),
			       d.health_security_products,
			       d.cloned_from_device_id,
			       coalesce((select o.hostname from devices o where o.id = d.cloned_from_device_id), ''),
			       d.last_software_report_at,
			       array(select distinct s.name from device_software s
			             where s.tenant_id = d.tenant_id and s.device_id = d.id
			               and s.name ~* '(chrome|edge|firefox|brave|opera|vivaldi|chromium)'
			             order by s.name),
			       d.quarantined_at is not null, d.retired_at is not null, d.uninstalled_at is not null
			from devices d
			left join device_groups g on g.id = d.device_group_id
			where ($1::uuid is null and d.retired_at is null) or d.id = $1
			order by d.hostname`, deviceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c DeviceCoverage
			var browserInstall []byte
			var secProducts []byte
			if err := rows.Scan(&c.ID, &c.Hostname, &c.OS, &c.OSVersion, &c.AgentVersion,
				&c.Mode, &c.DeviceGroupID, &c.GroupName, &c.BundleVersion, &c.RolloutRing,
				&c.RingPinned, &c.EnrolledAt, &c.LastSeenAt, &c.HealthReportedAt,
				&c.ExtensionOK, &c.ShimHealthy, &c.ContentVersion, &c.ContentRejected,
				&c.InsecureTransport, &c.UserMode, &browserInstall, &c.OCR, &c.SpoolDepth, &c.SpoolBytes,
				&c.EventsDropped, &c.SpoolBlocked, &c.Crashes, &c.VerdictTimeouts, &c.VerdictOverloads,
				&c.EvalErrors, &c.SpoolWriteFailures, &c.WatchOverflows, &c.VerdictFailOpen, &c.BrowserMissed, &c.IdentityCopyReportedAt,
				&c.HeartbeatSeconds, &c.AnnouncesDeparture, &c.DepartureReason, &c.DepartedAt,
				&c.DecisionP95Ms, &c.DecisionSamples,
				&secProducts,
				&c.ClonedFrom, &c.ClonedFromHostname,
				&c.SoftwareReportedAt,
				&c.Browsers, &c.Quarantined, &c.Retired, &c.Uninstalled); err != nil {
				return err
			}
			if len(secProducts) > 0 {
				_ = json.Unmarshal(secProducts, &c.SecurityProducts)
			}
			if len(browserInstall) > 0 {
				var b BrowserInstall
				if json.Unmarshal(browserInstall, &b) == nil {
					c.BrowserInstall = &b
				}
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: device coverage: %w", err)
	}
	return out, nil
}

// DeviceCoverageState reads one device, retired or not.
func (db *DB) DeviceCoverageState(ctx context.Context, tenantID, deviceID uuid.UUID) (DeviceCoverage, error) {
	states, err := db.DeviceCoverageStates(ctx, tenantID, &deviceID)
	if err != nil {
		return DeviceCoverage{}, err
	}
	if len(states) == 0 {
		return DeviceCoverage{}, ErrDeviceNotFound
	}
	return states[0], nil
}

// --- Settings ------------------------------------------------------------

// CoverageSettings is the tenant's coverage configuration.
type CoverageSettings struct {
	SilentHours int `json:"silent_hours"`
	// InstanceStaleDays: VDI and cloud devices silent this long are retired
	// automatically (0408); 0 is off.
	InstanceStaleDays int `json:"instance_stale_days"`
	// MinAgentVersion is the tenant's minimum supported agent version (0471),
	// "" for none. The one that applies is the newer of this and the
	// platform's (agentversion.EffectiveMinimum).
	MinAgentVersion string     `json:"min_agent_version"`
	UpdatedAt       *time.Time `json:"updated_at,omitempty"`
}

// CoverageSettings returns the tenant's settings, or the defaults when it has
// not chosen any.
func (db *DB) CoverageSettings(ctx context.Context, tenantID uuid.UUID) (CoverageSettings, error) {
	s := CoverageSettings{SilentHours: DefaultSilentHours, InstanceStaleDays: DefaultInstanceStaleDays}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var at time.Time
		err := tx.QueryRow(ctx,
			`select silent_hours, instance_stale_days, min_agent_version, updated_at from coverage_settings`).Scan(&s.SilentHours, &s.InstanceStaleDays, &s.MinAgentVersion, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			s.UpdatedAt = &at
		}
		return err
	})
	if err != nil {
		return CoverageSettings{}, fmt.Errorf("store: coverage settings: %w", err)
	}
	return s, nil
}

// SetCoverageSettings stores the tenant's silent-hours threshold.
func (db *DB) SetCoverageSettings(ctx context.Context, tenantID uuid.UUID, silentHours int, by *uuid.UUID, now time.Time) error {
	if silentHours < 1 || silentHours > MaxSilentHours {
		return ErrSilentHoursRange
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into coverage_settings (tenant_id, silent_hours, updated_by, updated_at)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update
			set silent_hours = excluded.silent_hours,
			    updated_by = excluded.updated_by,
			    updated_at = excluded.updated_at`,
			tenantID, silentHours, by, now)
		return err
	})
}

// --- Alert state ---------------------------------------------------------

// CoverageAlertState is what the alert sweep last recorded about one device.
type CoverageAlertState struct {
	DeviceID uuid.UUID
	// Gaps is the gap kinds present at the last sweep, empty when none.
	Gaps []string
	// GapSince is when the current unbroken run of gaps began.
	GapSince *time.Time
	// NotifiedAt is when the tenant was last told about this device.
	NotifiedAt *time.Time
}

// CoverageAlertStates reads the sweep's memory for a tenant, keyed by device.
func (db *DB) CoverageAlertStates(ctx context.Context, tenantID uuid.UUID) (map[uuid.UUID]CoverageAlertState, error) {
	out := map[uuid.UUID]CoverageAlertState{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`select device_id, gaps, gap_since, notified_at from device_coverage_alerts`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s CoverageAlertState
			if err := rows.Scan(&s.DeviceID, &s.Gaps, &s.GapSince, &s.NotifiedAt); err != nil {
				return err
			}
			out[s.DeviceID] = s
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: coverage alert states: %w", err)
	}
	return out, nil
}

// SaveCoverageAlertStates records the gaps each device has now. NotifiedAt is
// left alone: only ClaimCoverageAlerts sets it, so two replicas sweeping at
// once cannot both decide to notify.
func (db *DB) SaveCoverageAlertStates(ctx context.Context, tenantID uuid.UUID, states []CoverageAlertState, now time.Time) error {
	if len(states) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(states))
	gaps := make([]string, len(states))
	since := make([]*time.Time, len(states))
	for i, s := range states {
		ids[i] = s.DeviceID
		// text[][] cannot be ragged, so each set travels as one string and is
		// split back apart in SQL. Gap kinds are fixed identifiers with no
		// commas in them.
		gaps[i] = joinKinds(s.Gaps)
		since[i] = s.GapSince
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into device_coverage_alerts (tenant_id, device_id, gaps, gap_since, updated_at)
			select $1, s.device_id,
			       case when s.gaps = '' then '{}'::text[] else string_to_array(s.gaps, ',') end,
			       s.gap_since, $5
			from unnest($2::uuid[], $3::text[], $4::timestamptz[]) as s(device_id, gaps, gap_since)
			-- A device retired or deleted between the read and this write
			-- has nothing to record.
			where exists (select 1 from devices d where d.id = s.device_id)
			on conflict (tenant_id, device_id) do update
			set gaps = excluded.gaps, gap_since = excluded.gap_since,
			    updated_at = excluded.updated_at`,
			tenantID, ids, gaps, since, now)
		return err
	})
}

func joinKinds(kinds []string) string {
	out := ""
	for i, k := range kinds {
		if i > 0 {
			out += ","
		}
		out += k
	}
	return out
}

// ClaimCoverageAlerts marks the named devices notified and returns the ones
// this caller won: those still carrying a gap that began at or before
// settledBefore, and either never notified or notified before quietSince
// about an earlier gap. A gap that has stood since its notice is not told
// again each day (Notifications N1: "8 devices developed a coverage gap"
// on 26 and again on 27 Nov); it stays listed under Devices' coverage gaps.
// Atomic, so of two sweeps racing over the same device exactly one sends
// the notice.
func (db *DB) ClaimCoverageAlerts(ctx context.Context, tenantID uuid.UUID, deviceIDs []uuid.UUID,
	settledBefore, quietSince, now time.Time) ([]uuid.UUID, error) {
	if len(deviceIDs) == 0 {
		return nil, nil
	}
	var out []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			update device_coverage_alerts
			set notified_at = $4
			where device_id = any($1)
			  and cardinality(gaps) > 0
			  and gap_since <= $2
			  and (notified_at is null or (notified_at < $3 and gap_since > notified_at))
			returning device_id`, deviceIDs, settledBefore, quietSince, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: claim coverage alerts: %w", err)
	}
	return out, nil
}

// TenantsWithLiveDevices lists every tenant that has a device still in the
// fleet, for the coverage sweep.
//
// Cross-tenant by design, like QuarantineStaleDevicesReturning: the sweep is a
// background job, not a request, and it reads each tenant's devices inside
// that tenant afterwards. This returns ids and nothing else.
func (db *DB) TenantsWithLiveDevices(ctx context.Context) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`select distinct tenant_id from devices where retired_at is null`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	return out, err
}

// BundleManifestByVersion reads one published bundle's metadata and manifest
// without its payload -- unless the bundle predates recorded manifests, in
// which case the payload is the only place the contents are and is read too.
// The "what applies here" view reads this for the version a device runs.
func (db *DB) BundleManifestByVersion(ctx context.Context, tenantID uuid.UUID, version int64) (Bundle, error) {
	var b Bundle
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		b, err = scanBundleDetail(tx.QueryRow(ctx, `
			select `+bundleDetailColumns+`,
			       case when b.manifest is null then b.payload end, ''::bytea
			from policy_bundles b
			left join users u on u.id = b.compiled_by
			where b.version = $1`, version), true)
		return err
	})
	b.Signature = nil
	return b, err
}

// BundleVersionsForDevice reports, for one scope, the newest bundle published
// and the newest one a device in the given ring may have. Each falls back to
// the tenant-wide scope when the group has none, the same way
// bundle.Service.Latest and LatestForRing do when they serve a device, so the
// answer here is the one the device actually gets. Zero means none.
//
// inherited is true when the group has never had a bundle of its own and its
// devices run the tenant-wide one.
func (db *DB) BundleVersionsForDevice(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID, ring int16) (latest, forRing int64, inherited bool, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := func(gid *uuid.UUID) (int64, int64, error) {
			var l, r *int64
			err := tx.QueryRow(ctx, `
				select (select max(version) from policy_bundles
				        where device_group_id is not distinct from $1),
				       (select max(b.version) from policy_bundles b
				        join policy_rollouts ro on ro.bundle_id = b.id
				        where b.device_group_id is not distinct from $1
				          and ro.ring >= $2 and ro.status in `+servedStatuses+`)`,
				gid, ring).Scan(&l, &r)
			var lv, rv int64
			if l != nil {
				lv = *l
			}
			if r != nil {
				rv = *r
			}
			return lv, rv, err
		}
		var err error
		latest, forRing, err = q(groupID)
		if err != nil {
			return err
		}
		if groupID == nil {
			return nil
		}
		if latest == 0 {
			inherited = true
			latest, forRing, err = q(nil)
			return err
		}
		if forRing == 0 {
			// The group has bundles but none has reached this ring yet: the
			// device is served the tenant-wide bundle meanwhile.
			_, forRing, err = q(nil)
		}
		return err
	})
	return latest, forRing, inherited, err
}
