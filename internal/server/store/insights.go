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
)

// The reads and writes behind internal/server/insights (PRD Part H, P3,
// migration 0620). The reads return raw, bounded aggregates; the arithmetic
// is in the insights package, where it is tested without a database.

// insightRowCap bounds every aggregate read: an analytics pass that tries to
// read a year of a large fleet's events in one go is a pass that takes the
// database down with it. Past the cap a read is cut and says so.
const insightRowCap = 200000

// Errors the API maps to statuses.
var (
	ErrInsightNotFound  = errors.New("store: no such insight")
	ErrProposalNotFound = errors.New("store: no such remediation proposal")
	ErrProposalState    = errors.New("store: the proposal is not in a state that allows that")
)

// --- Device facts ------------------------------------------------------------

// InsightDevice is what the analytics know about one live device.
type InsightDevice struct {
	ID       uuid.UUID `json:"id"`
	Hostname string    `json:"hostname"`
	Group    string    `json:"group"`
	// Department and Location are org unit names ("" when unassigned).
	Department string `json:"department"`
	Location   string `json:"location"`
	// Site is the patch site the agent reports ("" when none).
	Site        string `json:"site"`
	Criticality string `json:"criticality"`
	// InternetFacingFlag is the administrator's flag; CloudAddresses are
	// addresses cloud discovery reports for the same host, which the
	// insights check for a public one.
	InternetFacingFlag bool     `json:"internet_facing_flag"`
	CloudAddresses     []string `json:"-"`
	// Sensitive counts restricted and highly restricted findings at rest.
	Sensitive    int        `json:"sensitive"`
	LastSeen     *time.Time `json:"last_seen,omitempty"`
	AgentVersion string     `json:"agent_version"`
	CPUPercent   float64    `json:"cpu_percent"`
	RSSBytes     int64      `json:"rss_bytes"`
}

// InsightDevices reads every live device with its exposure facts.
func (db *DB) InsightDevices(ctx context.Context, tenantID uuid.UUID) ([]InsightDevice, error) {
	out := []InsightDevice{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.id, d.hostname, coalesce(g.name, ''), coalesce(dep.name, ''), coalesce(loc.name, ''),
			       coalesce(pe.site, ''), coalesce(pe.criticality, ''), d.internet_facing,
			       coalesce((select array_agg(distinct a.ip_address) from discovered_assets a
			                 where a.host_key = lower(split_part(d.hostname, '.', 1))
			                   and a.source in ('aws', 'azure', 'gcp') and a.ip_address <> ''), '{}'),
			       (select count(*) from discovery_findings f
			         where f.device_id = d.id and f.label in ('RESTRICTED', 'HIGHLY_RESTRICTED')),
			       d.last_seen_at, coalesce(d.agent_version, ''), d.health_cpu_percent, d.health_rss_bytes
			from devices d
			left join device_groups g on g.id = d.device_group_id
			left join org_units dep on dep.id = d.department_id
			left join org_units loc on loc.id = d.location_id
			left join patch_endpoints pe on pe.endpoint_id = d.id::text
			where d.retired_at is null
			order by d.hostname
			limit $1`, insightRowCap)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x InsightDevice
			if err := rows.Scan(&x.ID, &x.Hostname, &x.Group, &x.Department, &x.Location, &x.Site, &x.Criticality,
				&x.InternetFacingFlag, &x.CloudAddresses, &x.Sensitive, &x.LastSeen, &x.AgentVersion,
				&x.CPUPercent, &x.RSSBytes); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: insight devices: %w", err)
	}
	return out, nil
}

// SetDeviceInternetFacing records the administrator's statement that a
// device faces (or no longer faces) the internet. It reports whether the
// device exists.
func (db *DB) SetDeviceInternetFacingTx(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, on bool, at time.Time) (bool, error) {
	tag, err := tx.Exec(ctx, `
		update devices set internet_facing = $2, internet_facing_set_at = $3
		where id = $1 and retired_at is null`, deviceID, on, at)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// --- Patch context -----------------------------------------------------------

// EPSSDeltas is, per CVE, the latest EPSS minus the EPSS on or before the
// start of the window (the earliest one in the window when there is none
// before it). A CVE with a single point has no delta and is absent.
func (db *DB) EPSSDeltas(ctx context.Context, tenantID uuid.UUID, since time.Time) (map[string]float64, error) {
	out := map[string]float64{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with latest as (
				select distinct on (cve_id) cve_id, day, epss from patch_cve_score_history
				where epss is not null order by cve_id, day desc),
			start as (
				select distinct on (h.cve_id) h.cve_id, h.day, h.epss from patch_cve_score_history h
				where h.epss is not null and h.day <= $1::date order by h.cve_id, h.day desc),
			first_in as (
				select distinct on (h.cve_id) h.cve_id, h.day, h.epss from patch_cve_score_history h
				where h.epss is not null and h.day > $1::date order by h.cve_id, h.day asc)
			select l.cve_id, l.epss::float8 - coalesce(s.epss, f.epss)::float8
			from latest l
			left join start s on s.cve_id = l.cve_id
			left join first_in f on f.cve_id = l.cve_id
			where coalesce(s.day, f.day) is not null and coalesce(s.day, f.day) < l.day
			limit $2`, since, insightRowCap)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var cve string
			var d float64
			if err := rows.Scan(&cve, &d); err != nil {
				return err
			}
			out[cve] = d
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: epss deltas: %w", err)
	}
	return out, nil
}

// InstallOutcome counts finished installs and failures.
type InstallOutcome struct {
	Installs int `json:"installs"`
	Failures int `json:"failures"`
}

// VendorInstallOutcomes counts, per vendor (lower-cased), the finished
// installs in the fleet since a time: a target that reached installed or
// verified is a success, failed a failure. Each target counts once, by its
// last finished state, so a retried failure that then succeeded is a success.
func (db *DB) VendorInstallOutcomes(ctx context.Context, tenantID uuid.UUID, since time.Time) (map[string]InstallOutcome, error) {
	out := map[string]InstallOutcome{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with last as (
				select distinct on (h.endpoint_id, h.package_id) h.package_id, h.state
				from patch_endpoint_history h
				where h.reported_at >= $1 and h.state in ('installed', 'verified', 'failed')
				  and coalesce(h.package_id, '') <> ''
				order by h.endpoint_id, h.package_id, h.reported_at desc)
			select lower(p.vendor), count(*), count(*) filter (where l.state = 'failed')
			from last l join patch_packages p on p.package_id = l.package_id
			group by 1`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v string
			var o InstallOutcome
			if err := rows.Scan(&v, &o.Installs, &o.Failures); err != nil {
				return err
			}
			out[v] = o
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: vendor install outcomes: %w", err)
	}
	return out, nil
}

// LastSuccessfulInstalls is, per patch endpoint id, when an install there
// last finished well.
func (db *DB) LastSuccessfulInstalls(ctx context.Context, tenantID uuid.UUID) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select endpoint_id, max(reported_at) from patch_endpoint_history
			where state in ('installed', 'verified') group by endpoint_id limit $1`, insightRowCap)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var at time.Time
			if err := rows.Scan(&id, &at); err != nil {
				return err
			}
			out[id] = at
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: last installs: %w", err)
	}
	return out, nil
}

// --- Behaviour ---------------------------------------------------------------

// ActivityRow is one hour of one person's activity on one device and channel.
type ActivityRow struct {
	Actor    string
	DeviceID uuid.UUID
	Hour     time.Time // UTC, truncated to the hour
	Channel  string
	Events   int
	Bytes    int64
}

// FirstUse is when an actor (on a device) first and last used a value -- a
// destination or an application -- within the window read.
type FirstUse struct {
	Actor    string
	DeviceID uuid.UUID
	Value    string
	First    time.Time
	Last     time.Time
	Events   int
}

// BehaviourData is the raw material of the behaviour baselines.
type BehaviourData struct {
	Activity     []ActivityRow
	Destinations []FirstUse
	Applications []FirstUse
	// Truncated is set when a read hit the row cap; the console says the
	// baselines were built from part of the window.
	Truncated bool
}

// BehaviourSince reads hourly activity, destinations and applications from
// events since a time.
func (db *DB) BehaviourSince(ctx context.Context, tenantID uuid.UUID, since time.Time) (BehaviourData, error) {
	var out BehaviourData
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select coalesce(actor_user, ''), device_id, date_trunc('hour', occurred_at at time zone 'UTC'),
			       channel, count(*), coalesce(sum(greatest(object_size, 0)), 0)::bigint
			from events where occurred_at >= $1
			group by 1, 2, 3, 4
			limit $2`, since, insightRowCap+1)
		if err != nil {
			return err
		}
		for rows.Next() {
			var r ActivityRow
			if err := rows.Scan(&r.Actor, &r.DeviceID, &r.Hour, &r.Channel, &r.Events, &r.Bytes); err != nil {
				rows.Close()
				return err
			}
			r.Hour = r.Hour.UTC()
			out.Activity = append(out.Activity, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(out.Activity) > insightRowCap {
			out.Activity, out.Truncated = out.Activity[:insightRowCap], true
		}
		read := func(col string) ([]FirstUse, error) {
			rows, err := tx.Query(ctx, `
				select coalesce(actor_user, ''), device_id, `+col+`, min(occurred_at), max(occurred_at), count(*)
				from events where occurred_at >= $1 and coalesce(`+col+`, '') <> ''
				group by 1, 2, 3
				limit $2`, since, insightRowCap+1)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			var fu []FirstUse
			for rows.Next() {
				var f FirstUse
				if err := rows.Scan(&f.Actor, &f.DeviceID, &f.Value, &f.First, &f.Last, &f.Events); err != nil {
					return nil, err
				}
				fu = append(fu, f)
			}
			if len(fu) > insightRowCap {
				fu, out.Truncated = fu[:insightRowCap], true
			}
			return fu, rows.Err()
		}
		var err2 error
		// Columns are fixed names here, never input.
		if out.Destinations, err2 = read("destination_detail"); err2 != nil {
			return err2
		}
		out.Applications, err2 = read("actor_process")
		return err2
	})
	if err != nil {
		return BehaviourData{}, fmt.Errorf("store: behaviour: %w", err)
	}
	return out, nil
}

// UsbExfilCounts is, per device, how many USB events carrying restricted
// data were recorded since a time.
func (db *DB) UsbExfilCounts(ctx context.Context, tenantID uuid.UUID, since time.Time) (map[uuid.UUID]int, error) {
	out := map[uuid.UUID]int{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select device_id, count(*) from events
			where occurred_at >= $1 and channel = 'usb' and label in ('RESTRICTED', 'HIGHLY_RESTRICTED')
			group by 1`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				return err
			}
			out[id] = n
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: usb counts: %w", err)
	}
	return out, nil
}

// ActiveGrant is a standing exception on a device.
type ActiveGrant struct {
	ID         uuid.UUID `json:"id"`
	DeviceID   uuid.UUID `json:"device_id"`
	PolicyName string    `json:"policy_name"`
	Channel    string    `json:"channel"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// ActiveExceptionGrants lists exception grants still in force.
func (db *DB) ActiveExceptionGrants(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]ActiveGrant, error) {
	out := []ActiveGrant{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, device_id, policy_name, coalesce(channel, ''), expires_at from exception_grants
			where revoked_at is null and expires_at > $1 and starts_at <= $1
			order by expires_at limit 5000`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g ActiveGrant
			if err := rows.Scan(&g.ID, &g.DeviceID, &g.PolicyName, &g.Channel, &g.ExpiresAt); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: active grants: %w", err)
	}
	return out, nil
}

// --- Platform ----------------------------------------------------------------

// DailyCount is a count for one key on one UTC day.
type DailyCount struct {
	Key   string    `json:"key"`
	Day   time.Time `json:"day"`
	Count int       `json:"count"`
	// Total is a denominator where one applies (installs attempted).
	Total int `json:"total,omitempty"`
}

// The platform series are counted in 24-hour buckets ending at now, not in
// calendar days: "the last 24 hours" against the days before it, so a check
// made at 09:00 does not compare a morning with whole days. Day is each
// bucket's start (now minus whole days).
const bucketExpr = `($2::timestamptz - floor(extract(epoch from ($2::timestamptz - %s)) / 86400) * interval '1 day')`

// CheckinsBySiteDay counts distinct devices checking in per site per
// 24-hour bucket. A device's site is its location, else the site its patch
// agent reports, else "(no site)".
func (db *DB) CheckinsBySiteDay(ctx context.Context, tenantID uuid.UUID, since, now time.Time) ([]DailyCount, error) {
	return db.dailyCounts(ctx, tenantID, `
		select coalesce(nullif(loc.name, ''), nullif(pe.site, ''), '(no site)'),
		       `+fmt.Sprintf(bucketExpr, "c.seen_at")+`, count(distinct c.device_id), 0
		from device_checkins c
		join devices d on d.id = c.device_id
		left join org_units loc on loc.id = d.location_id
		left join patch_endpoints pe on pe.endpoint_id = d.id::text
		where c.seen_at >= $1 and c.seen_at <= $2
		group by 1, 2`, since, now)
}

// RefusedEventsByDay counts events the control plane refused per bucket.
func (db *DB) RefusedEventsByDay(ctx context.Context, tenantID uuid.UUID, since, now time.Time) ([]DailyCount, error) {
	return db.dailyCounts(ctx, tenantID, `
		select 'all', `+fmt.Sprintf(bucketExpr, "received_at")+`, count(*), 0
		from dead_letter_events where received_at >= $1 and received_at <= $2 group by 1, 2`, since, now)
}

// InstallFailuresByPackageDay counts, per package per bucket, failed install
// reports and all finished ones.
func (db *DB) InstallFailuresByPackageDay(ctx context.Context, tenantID uuid.UUID, since, now time.Time) ([]DailyCount, error) {
	return db.dailyCounts(ctx, tenantID, `
		select package_id, `+fmt.Sprintf(bucketExpr, "reported_at")+`,
		       count(*) filter (where state = 'failed'), count(*)
		from patch_endpoint_history
		where reported_at >= $1 and reported_at <= $2 and coalesce(package_id, '') <> ''
		  and state in ('installed', 'verified', 'failed')
		group by 1, 2`, since, now)
}

func (db *DB) dailyCounts(ctx context.Context, tenantID uuid.UUID, q string, since, now time.Time) ([]DailyCount, error) {
	out := []DailyCount{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, q+` limit 100000`, since, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c DailyCount
			if err := rows.Scan(&c.Key, &c.Day, &c.Count, &c.Total); err != nil {
				return err
			}
			c.Day = c.Day.UTC()
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: daily counts: %w", err)
	}
	return out, nil
}

// --- Fleet optimisation ------------------------------------------------------

// RelaySite is a site's relays and the patch devices at it.
type RelaySite struct {
	Site    string `json:"site"`
	Devices int    `json:"devices"`
	Relays  int    `json:"relays"`
}

// RelaySites lists every patch site with its device and relay counts.
func (db *DB) RelaySites(ctx context.Context, tenantID uuid.UUID) ([]RelaySite, error) {
	out := []RelaySite{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with sites as (
				select site, count(*) as n from patch_endpoints
				where site <> '' and retired_at = '' group by site)
			select coalesce(s.site, r.site), coalesce(s.n, 0), count(r.device_id)
			from sites s full join patch_relays r on r.site = s.site
			group by 1, 2 order by 1 limit 5000`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s RelaySite
			if err := rows.Scan(&s.Site, &s.Devices, &s.Relays); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: relay sites: %w", err)
	}
	return out, nil
}

// --- Data at rest ------------------------------------------------------------

// ExposureFinding is a finding with what exposure scoring needs.
type ExposureFinding struct {
	ID         uuid.UUID  `json:"id"`
	DeviceID   *uuid.UUID `json:"device_id,omitempty"`
	Hostname   string     `json:"hostname"`
	Path       string     `json:"path"`
	SizeBytes  int64      `json:"size_bytes"`
	ModifiedAt *time.Time `json:"modified_at,omitempty"`
	Label      string     `json:"label"`
	Datasets   int        `json:"datasets"`
	Owner      string     `json:"owner"`
	Exposure   string     `json:"exposure"`
	Source     string     `json:"source"`
	SHA256     string     `json:"-"`
	Truncated  bool       `json:"truncated"`
	// InternetFacing is the device's flag (endpoint findings only).
	InternetFacing bool `json:"internet_facing"`
}

// ExposureFindings reads up to limit findings, most sensitive first.
func (db *DB) ExposureFindings(ctx context.Context, tenantID uuid.UUID, limit int) ([]ExposureFinding, error) {
	if limit <= 0 || limit > 50000 {
		limit = 50000
	}
	out := []ExposureFinding{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select f.id, f.device_id, coalesce(d.hostname, cc.name, ''), f.path, f.size_bytes, f.modified_at,
			       f.label, jsonb_array_length(f.datasets), f.owner, f.exposure, f.source,
			       f.content_sha256, f.truncated, coalesce(d.internet_facing, false)
			from discovery_findings f
			left join devices d on d.id = f.device_id
			left join cloud_connectors cc on cc.id = f.connector_id
			order by case f.label when 'HIGHLY_RESTRICTED' then 0 when 'RESTRICTED' then 1
			                      when 'CONFIDENTIAL' then 2 else 3 end, f.last_seen desc
			limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var f ExposureFinding
			if err := rows.Scan(&f.ID, &f.DeviceID, &f.Hostname, &f.Path, &f.SizeBytes, &f.ModifiedAt,
				&f.Label, &f.Datasets, &f.Owner, &f.Exposure, &f.Source, &f.SHA256, &f.Truncated,
				&f.InternetFacing); err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: exposure findings: %w", err)
	}
	return out, nil
}

// Directory is who the workspace knows: the addresses of enabled members
// and of directory-synced group members, and the imported leavers list.
type Directory struct {
	Addresses []string
	Leavers   []string
}

// DirectoryAddresses reads the workspace's directory.
func (db *DB) DirectoryAddresses(ctx context.Context, tenantID uuid.UUID) (Directory, error) {
	var out Directory
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select lower(email) from users where not disabled
			union select lower(email) from directory_sync_members
			limit $1`, insightRowCap)
		if err != nil {
			return err
		}
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				rows.Close()
				return err
			}
			out.Addresses = append(out.Addresses, a)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `select email from hr_emails limit $1`, insightRowCap)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				return err
			}
			out.Leavers = append(out.Leavers, a)
		}
		return rows.Err()
	})
	if err != nil {
		return Directory{}, fmt.Errorf("store: directory: %w", err)
	}
	return out, nil
}

// --- Executive analytics -----------------------------------------------------

// IncidentDay is one day's incidents opened.
type IncidentDay struct {
	Day     time.Time `json:"day"`
	Opened  int       `json:"opened"`
	High    int       `json:"high"`
	AvgRisk float64   `json:"avg_risk"`
}

// IncidentDays reads incidents opened per day since a time.
func (db *DB) IncidentDays(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]IncidentDay, error) {
	out := []IncidentDay{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select (created_at at time zone 'UTC')::date, count(*),
			       count(*) filter (where severity in ('high', 'critical')),
			       coalesce(avg(risk_score), 0)::float8
			from incidents where created_at >= $1 group by 1 order by 1`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d IncidentDay
			if err := rows.Scan(&d.Day, &d.Opened, &d.High, &d.AvgRisk); err != nil {
				return err
			}
			d.Day = d.Day.UTC()
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: incident days: %w", err)
	}
	return out, nil
}

// MTTR is time to resolve for one severity.
type MTTR struct {
	Severity      string  `json:"severity"`
	Resolved      int     `json:"resolved"`
	MeanHours     float64 `json:"mean_hours"`
	MedianHours   float64 `json:"median_hours"`
	StillOpen     int     `json:"still_open"`
	BreachedSLA   int     `json:"breached_sla"`
	WithSLADue    int     `json:"with_sla_due"`
	PreviousMean  float64 `json:"previous_mean_hours"`
	PreviousCount int     `json:"previous_resolved"`
}

// IncidentMTTR is mean and median time to resolve per severity, for
// incidents opened in [from, to), and the same for the period before.
func (db *DB) IncidentMTTR(ctx context.Context, tenantID uuid.UUID, from, to time.Time) ([]MTTR, error) {
	out := []MTTR{}
	prevFrom := from.Add(-to.Sub(from))
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select severity,
			  count(*) filter (where resolved_at is not null and created_at >= $1),
			  coalesce(avg(extract(epoch from resolved_at - created_at) / 3600)
			           filter (where resolved_at is not null and created_at >= $1), 0)::float8,
			  coalesce(percentile_cont(0.5) within group (order by extract(epoch from resolved_at - created_at) / 3600)
			           filter (where resolved_at is not null and created_at >= $1), 0)::float8,
			  count(*) filter (where resolved_at is null and created_at >= $1),
			  count(*) filter (where created_at >= $1 and sla_due_at is not null
			                   and coalesce(resolved_at, $2) > sla_due_at),
			  count(*) filter (where created_at >= $1 and sla_due_at is not null),
			  coalesce(avg(extract(epoch from resolved_at - created_at) / 3600)
			           filter (where resolved_at is not null and created_at < $1), 0)::float8,
			  count(*) filter (where resolved_at is not null and created_at < $1)
			from incidents where created_at >= $3 and created_at < $2
			group by severity order by severity`, from, to, prevFrom)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m MTTR
			if err := rows.Scan(&m.Severity, &m.Resolved, &m.MeanHours, &m.MedianHours, &m.StillOpen,
				&m.BreachedSLA, &m.WithSLADue, &m.PreviousMean, &m.PreviousCount); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: mttr: %w", err)
	}
	return out, nil
}

// SLABreachWeeks counts incidents whose SLA fell due in each ISO week since
// a time and that were not resolved by then.
func (db *DB) SLABreachWeeks(ctx context.Context, tenantID uuid.UUID, since, now time.Time) ([]DailyCount, error) {
	out := []DailyCount{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select date_trunc('week', sla_due_at at time zone 'UTC')::date,
			       count(*) filter (where coalesce(resolved_at, $2) > sla_due_at), count(*)
			from incidents
			where sla_due_at >= $1 and sla_due_at < $2
			group by 1 order by 1`, since, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c DailyCount
			if err := rows.Scan(&c.Day, &c.Count, &c.Total); err != nil {
				return err
			}
			c.Key, c.Day = "week", c.Day.UTC()
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: sla weeks: %w", err)
	}
	return out, nil
}

// PatchComplianceDay is one day's fleet patch compliance.
type PatchComplianceDay struct {
	Day     time.Time `json:"day"`
	Percent *float64  `json:"percent"`
	Missing int       `json:"missing"`
	Total   int       `json:"total"`
}

// PatchComplianceDays reads the daily patch compliance since a time.
func (db *DB) PatchComplianceDays(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]PatchComplianceDay, error) {
	out := []PatchComplianceDay{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select date, compliance_pct::float8, missing, total from patch_fleet_daily
			where date >= $1::date order by date`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d PatchComplianceDay
			if err := rows.Scan(&d.Day, &d.Percent, &d.Missing, &d.Total); err != nil {
				return err
			}
			d.Day = d.Day.UTC()
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: patch compliance days: %w", err)
	}
	return out, nil
}

// UnitComparison is one department's or location's figures.
type UnitComparison struct {
	Unit          string  `json:"unit"`
	Devices       int     `json:"devices"`
	Incidents     int     `json:"incidents"`
	OpenIncidents int     `json:"open_incidents"`
	HighIncidents int     `json:"high_incidents"`
	AvgRisk       float64 `json:"avg_risk"`
}

// CompareUnits groups devices and the incidents opened on them since a time
// by department ("department") or location ("location"). Devices with none
// are "(unassigned)".
func (db *DB) CompareUnits(ctx context.Context, tenantID uuid.UUID, by string, since time.Time) ([]UnitComparison, error) {
	col := "department_id"
	if by == "location" {
		col = "location_id"
	} else if by != "department" {
		return nil, fmt.Errorf("store: compare by %q", by)
	}
	out := []UnitComparison{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// col is one of two fixed names chosen above.
		rows, err := tx.Query(ctx, `
			select coalesce(o.name, '(unassigned)'),
			       count(distinct d.id),
			       count(i.id), count(i.id) filter (where i.status <> 'resolved'),
			       count(i.id) filter (where i.severity in ('high', 'critical')),
			       coalesce(avg(i.risk_score), 0)::float8
			from devices d
			left join org_units o on o.id = d.`+col+`
			left join incidents i on i.device_id = d.id and i.created_at >= $1
			where d.retired_at is null
			group by 1 order by 3 desc, 1 limit 500`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u UnitComparison
			if err := rows.Scan(&u.Unit, &u.Devices, &u.Incidents, &u.OpenIncidents, &u.HighIncidents, &u.AvgRisk); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: compare units: %w", err)
	}
	return out, nil
}

// --- Findings ----------------------------------------------------------------

// InsightFinding is one stored finding.
type InsightFinding struct {
	ID           uuid.UUID       `json:"id"`
	Area         string          `json:"area"`
	Kind         string          `json:"kind"`
	SubjectKind  string          `json:"subject_kind"`
	SubjectID    string          `json:"subject_id"`
	SubjectLabel string          `json:"subject_label"`
	Severity     string          `json:"severity"`
	Score        float64         `json:"score"`
	Title        string          `json:"title"`
	Explanation  json.RawMessage `json:"explanation"`
	DedupeKey    string          `json:"-"`
	Status       string          `json:"status"`
	StatusNote   string          `json:"status_note,omitempty"`
	StatusBy     *uuid.UUID      `json:"status_by,omitempty"`
	StatusAt     *time.Time      `json:"status_at,omitempty"`
	FirstSeen    time.Time       `json:"first_seen"`
	LastSeen     time.Time       `json:"last_seen"`
	NotifiedAt   *time.Time      `json:"notified_at,omitempty"`
}

const insightFindingCols = `id, area, kind, subject_kind, subject_id, subject_label, severity, score, title,
	explanation, dedupe_key, status, status_note, status_by, status_at, first_seen, last_seen, notified_at`

func scanInsightFinding(row pgx.Row) (InsightFinding, error) {
	var f InsightFinding
	err := row.Scan(&f.ID, &f.Area, &f.Kind, &f.SubjectKind, &f.SubjectID, &f.SubjectLabel, &f.Severity, &f.Score,
		&f.Title, &f.Explanation, &f.DedupeKey, &f.Status, &f.StatusNote, &f.StatusBy, &f.StatusAt,
		&f.FirstSeen, &f.LastSeen, &f.NotifiedAt)
	return f, err
}

// UpsertInsightFindingsTx records a pass's findings. A finding already on
// file (same area and key) keeps its status and first_seen; its severity,
// score, title and explanation are refreshed. It returns the rows as stored.
func (db *DB) UpsertInsightFindingsTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, fs []InsightFinding, at time.Time) ([]InsightFinding, error) {
	out := make([]InsightFinding, 0, len(fs))
	for _, f := range fs {
		if len(f.Explanation) == 0 {
			f.Explanation = json.RawMessage(`{}`)
		}
		row := tx.QueryRow(ctx, `
			insert into insight_findings (id, tenant_id, area, kind, subject_kind, subject_id, subject_label,
			    severity, score, title, explanation, dedupe_key, first_seen, last_seen)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)
			on conflict (tenant_id, area, dedupe_key) do update
			set severity = excluded.severity, score = excluded.score, title = excluded.title,
			    explanation = excluded.explanation, subject_label = excluded.subject_label,
			    last_seen = excluded.last_seen
			returning `+insightFindingCols,
			NewID(), tenantID, f.Area, f.Kind, f.SubjectKind, clipRunes(f.SubjectID, 300), clipRunes(f.SubjectLabel, 300),
			f.Severity, f.Score, clipRunes(f.Title, 300), f.Explanation, clipRunes(f.DedupeKey, 400), at)
		got, err := scanInsightFinding(row)
		if err != nil {
			return nil, fmt.Errorf("store: upsert insight finding: %w", err)
		}
		out = append(out, got)
	}
	return out, nil
}

// ResolveMissingInsightFindingsTx marks open findings of an area that the
// latest pass did not raise again as resolved: the condition went away.
func (db *DB) ResolveMissingInsightFindingsTx(ctx context.Context, tx pgx.Tx, area string, keep []string, at time.Time) (int, error) {
	tag, err := tx.Exec(ctx, `
		update insight_findings set status = 'resolved', status_at = $3, status_note = 'no longer observed'
		where area = $1 and status in ('open', 'acknowledged') and not (dedupe_key = any($2))`,
		area, keep, at)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// InsightFilter narrows a findings list.
type InsightFilter struct {
	Area   string
	Status string // "" = open and acknowledged
	Limit  int
}

// ListInsightFindings lists findings, most severe and most recent first.
func (db *DB) ListInsightFindings(ctx context.Context, tenantID uuid.UUID, f InsightFilter) ([]InsightFinding, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 500
	}
	out := []InsightFinding{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+insightFindingCols+` from insight_findings
			where ($1 = '' or area = $1)
			  and (($2 = '' and status in ('open', 'acknowledged')) or status = $2)
			order by case severity when 'high' then 0 when 'medium' then 1 when 'low' then 2 else 3 end,
			         last_seen desc
			limit $3`, f.Area, f.Status, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x, err := scanInsightFinding(rows)
			if err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list insight findings: %w", err)
	}
	return out, nil
}

// SetInsightFindingStatusTx records a person's acknowledgement or dismissal.
func (db *DB) SetInsightFindingStatusTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, status, note string, by uuid.UUID, at time.Time) (InsightFinding, error) {
	row := tx.QueryRow(ctx, `
		update insight_findings set status = $2, status_note = $3, status_by = $4, status_at = $5
		where id = $1 returning `+insightFindingCols, id, status, clipRunes(note, 1000), by, at)
	f, err := scanInsightFinding(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return InsightFinding{}, ErrInsightNotFound
	}
	return f, err
}

// ClaimInsightNotificationsTx marks open findings of an area that nobody was
// told about as told, and returns them. The claim is the update itself, so
// two replicas running the same pass tell once.
func (db *DB) ClaimInsightNotificationsTx(ctx context.Context, tx pgx.Tx, area string, at time.Time) ([]InsightFinding, error) {
	rows, err := tx.Query(ctx, `
		update insight_findings set notified_at = $2
		where area = $1 and status = 'open' and notified_at is null
		returning `+insightFindingCols, area, at)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InsightFinding
	for rows.Next() {
		f, err := scanInsightFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// --- Remediation proposals ---------------------------------------------------

// RemediationProposal is one stored proposal.
type RemediationProposal struct {
	ID                uuid.UUID       `json:"id"`
	Rule              string          `json:"rule"`
	Action            string          `json:"action"`
	RiskLevel         string          `json:"risk_level"`
	Title             string          `json:"title"`
	Detail            json.RawMessage `json:"detail"`
	TargetKind        string          `json:"target_kind"`
	TargetID          string          `json:"target_id"`
	TargetLabel       string          `json:"target_label"`
	RecoveryPlan      string          `json:"recovery_plan"`
	Status            string          `json:"status"`
	ApprovalRequestID *uuid.UUID      `json:"approval_request_id,omitempty"`
	DedupeKey         string          `json:"-"`
	Note              string          `json:"note,omitempty"`
	DecidedBy         *uuid.UUID      `json:"decided_by,omitempty"`
	DecidedAt         *time.Time      `json:"decided_at,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

const proposalCols = `id, rule, action, risk_level, title, detail, target_kind, target_id, target_label,
	recovery_plan, status, approval_request_id, dedupe_key, note, decided_by, decided_at, created_at, updated_at`

func scanProposal(row pgx.Row) (RemediationProposal, error) {
	var p RemediationProposal
	err := row.Scan(&p.ID, &p.Rule, &p.Action, &p.RiskLevel, &p.Title, &p.Detail, &p.TargetKind, &p.TargetID,
		&p.TargetLabel, &p.RecoveryPlan, &p.Status, &p.ApprovalRequestID, &p.DedupeKey, &p.Note, &p.DecidedBy,
		&p.DecidedAt, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

// InsertProposalTx files a draft unless one with the same key exists
// (whatever its status: a dismissed proposal is not proposed again). It
// reports whether a row was written.
func (db *DB) InsertProposalTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, p RemediationProposal, at time.Time) (bool, error) {
	if len(p.Detail) == 0 {
		p.Detail = json.RawMessage(`{}`)
	}
	tag, err := tx.Exec(ctx, `
		insert into remediation_proposals (id, tenant_id, rule, action, risk_level, title, detail,
		    target_kind, target_id, target_label, recovery_plan, dedupe_key, created_at, updated_at)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)
		on conflict (tenant_id, dedupe_key) do nothing`,
		NewID(), tenantID, p.Rule, p.Action, p.RiskLevel, clipRunes(p.Title, 300), p.Detail, p.TargetKind,
		clipRunes(p.TargetID, 300), clipRunes(p.TargetLabel, 300), clipRunes(p.RecoveryPlan, 4000), clipRunes(p.DedupeKey, 400), at)
	if err != nil {
		return false, fmt.Errorf("store: insert proposal: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ListProposals lists proposals; status "" is every one not dismissed.
func (db *DB) ListProposals(ctx context.Context, tenantID uuid.UUID, status string) ([]RemediationProposal, error) {
	out := []RemediationProposal{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+proposalCols+` from remediation_proposals
			where ($1 = '' and status <> 'dismissed') or status = $1
			order by case status when 'proposed' then 0 when 'submitted' then 1 when 'approved' then 2 else 3 end,
			         created_at desc
			limit 500`, status)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			p, err := scanProposal(rows)
			if err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list proposals: %w", err)
	}
	return out, nil
}

// ProposalForUpdateTx reads one proposal and locks it.
func (db *DB) ProposalForUpdateTx(ctx context.Context, tx pgx.Tx, id uuid.UUID) (RemediationProposal, error) {
	p, err := scanProposal(tx.QueryRow(ctx, `select `+proposalCols+` from remediation_proposals where id = $1 for update`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RemediationProposal{}, ErrProposalNotFound
	}
	return p, err
}

// UpdateProposalTx moves a proposal to a new status.
func (db *DB) UpdateProposalTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, status string, requestID *uuid.UUID, note string, by *uuid.UUID, at time.Time) (RemediationProposal, error) {
	p, err := scanProposal(tx.QueryRow(ctx, `
		update remediation_proposals
		set status = $2, approval_request_id = coalesce($3, approval_request_id),
		    note = case when $4 = '' then note else $4 end,
		    decided_by = coalesce($5, decided_by),
		    decided_at = case when $5::uuid is null then decided_at else $6 end,
		    updated_at = $6
		where id = $1 returning `+proposalCols, id, status, requestID, clipRunes(note, 2000), by, at))
	if errors.Is(err, pgx.ErrNoRows) {
		return RemediationProposal{}, ErrProposalNotFound
	}
	return p, err
}

// ProposalDecided copies an approval decision onto the proposal filed under
// that request, if any. approved is the engine's outcome.
func (db *DB) ProposalDecided(ctx context.Context, tenantID, requestID uuid.UUID, approved bool, decidedBy *uuid.UUID, at time.Time) (bool, error) {
	status := "rejected"
	if approved {
		status = "approved"
	}
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update remediation_proposals
			set status = $2, decided_by = $3, decided_at = $4, updated_at = $4
			where approval_request_id = $1 and status = 'submitted'`, requestID, status, decidedBy, at)
		n = tag.RowsAffected()
		return err
	})
	return n > 0, err
}

func clipRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
