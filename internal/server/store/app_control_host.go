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

// The host report (0570): local administrators, launches, app-control
// enforcement status and, for servers, listening ports and connections.

// maxObservationsPerDevice bounds one device's launch rows per kind; the
// oldest are dropped first.
const maxObservationsPerDevice = 2000

// observationRetention is how long a launch row is kept after it was last
// seen; local-admin changes are kept as long.
const observationRetention = 180 * 24 * time.Hour

// HostReportResult says what a report changed.
type HostReportResult struct {
	AdminsAdded   []protocol.LocalAdmin
	AdminsRemoved []protocol.LocalAdmin
}

// RecordHostReport stores one device's report in one transaction. The
// caller has validated and bounded it.
func (db *DB) RecordHostReport(ctx context.Context, tenantID, deviceID uuid.UUID, rep protocol.HostReport, now time.Time) (HostReportResult, error) {
	var res HostReportResult
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var adminsReported *time.Time
		err := tx.QueryRow(ctx, `select admins_reported_at from device_app_control_status
			where tenant_id = $1 and device_id = $2 for update`, tenantID, deviceID).Scan(&adminsReported)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		method, detail := protocol.EnforceNone, ""
		var native []byte
		if e := rep.Enforcement; e != nil {
			method, detail = e.Method, e.Detail
			if e.Native != nil {
				native, _ = json.Marshal(e.Native)
			}
		}
		var adminsAt *time.Time
		if rep.AdminsKnown {
			adminsAt = &now
		}
		if _, err := tx.Exec(ctx, `
			insert into device_app_control_status (tenant_id, device_id, method, native, detail, admins_reported_at, reported_at)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, device_id) do update set method = excluded.method, native = excluded.native,
				detail = excluded.detail, reported_at = excluded.reported_at,
				admins_reported_at = coalesce(excluded.admins_reported_at, device_app_control_status.admins_reported_at)`,
			tenantID, deviceID, method, native, detail, adminsAt, now); err != nil {
			return err
		}
		if rep.AdminsKnown {
			if err := recordAdminsTx(ctx, tx, tenantID, deviceID, rep.Admins, adminsReported == nil, now, &res); err != nil {
				return err
			}
		}
		for _, l := range rep.Launches {
			if _, err := tx.Exec(ctx, `
				insert into app_launch_observations (tenant_id, device_id, kind, path, sha256, publisher, team_id,
					package, user_name, parent, launches, first_seen, last_seen)
				values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
				on conflict (tenant_id, device_id, kind, path, sha256, user_name) do update set
					launches = app_launch_observations.launches + excluded.launches,
					last_seen = greatest(app_launch_observations.last_seen, excluded.last_seen),
					publisher = case when excluded.publisher <> '' then excluded.publisher else app_launch_observations.publisher end,
					team_id = case when excluded.team_id <> '' then excluded.team_id else app_launch_observations.team_id end,
					package = case when excluded.package <> '' then excluded.package else app_launch_observations.package end,
					parent = excluded.parent`,
				tenantID, deviceID, l.Kind, l.Path, l.SHA256, l.Publisher, l.TeamID, l.Package, l.User, l.Parent,
				l.Count, l.FirstSeen, l.LastSeen); err != nil {
				return err
			}
		}
		if len(rep.Launches) > 0 {
			if _, err := tx.Exec(ctx, `
				delete from app_launch_observations o where tenant_id = $1 and device_id = $2
				  and (last_seen < $3 or (kind, path, sha256, user_name) in (
					select kind, path, sha256, user_name from (
						select kind, path, sha256, user_name,
						       row_number() over (partition by kind order by last_seen desc) as n
						from app_launch_observations where tenant_id = $1 and device_id = $2) r
					where r.n > $4))`,
				tenantID, deviceID, now.Add(-observationRetention), maxObservationsPerDevice); err != nil {
				return err
			}
		}
		if rep.NetworkKnown {
			if _, err := tx.Exec(ctx, `delete from device_listeners where tenant_id = $1 and device_id = $2`, tenantID, deviceID); err != nil {
				return err
			}
			for _, l := range rep.Listeners {
				if _, err := tx.Exec(ctx, `insert into device_listeners (tenant_id, device_id, port, address)
					values ($1, $2, $3, $4) on conflict do nothing`, tenantID, deviceID, l.Port, l.Address); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, `delete from device_connections where tenant_id = $1 and device_id = $2`, tenantID, deviceID); err != nil {
				return err
			}
			for _, c := range rep.Connections {
				if _, err := tx.Exec(ctx, `insert into device_connections (tenant_id, device_id, remote_ip, remote_port, seen_at)
					values ($1, $2, $3, $4, $5) on conflict do nothing`, tenantID, deviceID, c.RemoteIP, c.RemotePort, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return HostReportResult{}, fmt.Errorf("store: host report: %w", err)
	}
	return res, nil
}

func recordAdminsTx(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, admins []protocol.LocalAdmin, baseline bool, now time.Time, res *HostReportResult) error {
	rows, err := tx.Query(ctx, `select account, grp from device_local_admins where tenant_id = $1 and device_id = $2`, tenantID, deviceID)
	if err != nil {
		return err
	}
	had := map[protocol.LocalAdmin]bool{}
	for rows.Next() {
		var a protocol.LocalAdmin
		if err := rows.Scan(&a.Account, &a.Group); err != nil {
			rows.Close()
			return err
		}
		had[a] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	has := map[protocol.LocalAdmin]bool{}
	for _, a := range admins {
		has[a] = true
		if _, err := tx.Exec(ctx, `
			insert into device_local_admins (tenant_id, device_id, account, grp, first_seen, last_seen)
			values ($1, $2, $3, $4, $5, $5)
			on conflict (tenant_id, device_id, account, grp) do update set last_seen = excluded.last_seen`,
			tenantID, deviceID, a.Account, a.Group, now); err != nil {
			return err
		}
		if !had[a] && !baseline {
			res.AdminsAdded = append(res.AdminsAdded, a)
		}
	}
	for a := range had {
		if has[a] {
			continue
		}
		if _, err := tx.Exec(ctx, `delete from device_local_admins where tenant_id = $1 and device_id = $2 and account = $3 and grp = $4`,
			tenantID, deviceID, a.Account, a.Group); err != nil {
			return err
		}
		res.AdminsRemoved = append(res.AdminsRemoved, a)
	}
	for _, ch := range []struct {
		list []protocol.LocalAdmin
		kind string
	}{{res.AdminsAdded, "added"}, {res.AdminsRemoved, "removed"}} {
		for _, a := range ch.list {
			if _, err := tx.Exec(ctx, `insert into local_admin_changes (id, tenant_id, device_id, account, grp, change, observed_at)
				values ($1, $2, $3, $4, $5, $6, $7)`, NewID(), tenantID, deviceID, a.Account, a.Group, ch.kind, now); err != nil {
				return err
			}
		}
	}
	_, err = tx.Exec(ctx, `delete from local_admin_changes where tenant_id = $1 and device_id = $2 and observed_at < $3`,
		tenantID, deviceID, now.Add(-observationRetention))
	return err
}

// LearnedApp is one program the fleet ran while learning, across devices.
type LearnedApp struct {
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256,omitempty"`
	Publisher string    `json:"publisher,omitempty"`
	TeamID    string    `json:"team_id,omitempty"`
	Package   string    `json:"package,omitempty"`
	Devices   int       `json:"devices"`
	Launches  int64     `json:"launches"`
	LastSeen  time.Time `json:"last_seen"`
}

// ListLearnedApps groups learned launches by program, most widely used
// first.
func (db *DB) ListLearnedApps(ctx context.Context, tenantID uuid.UUID, limit int) ([]LearnedApp, error) {
	out := []LearnedApp{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select path, sha256, max(publisher), max(team_id), max(package), count(distinct device_id),
			       sum(launches), max(last_seen)
			from app_launch_observations where tenant_id = $1 and kind = 'learned'
			group by path, sha256
			order by count(distinct device_id) desc, sum(launches) desc, path
			limit $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a LearnedApp
			if err := rows.Scan(&a.Path, &a.SHA256, &a.Publisher, &a.TeamID, &a.Package, &a.Devices, &a.Launches, &a.LastSeen); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// LaunchRow is one privileged or portable launch on one device.
type LaunchRow struct {
	DeviceID  uuid.UUID `json:"device_id"`
	Hostname  string    `json:"hostname"`
	Kind      string    `json:"kind"`
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256,omitempty"`
	User      string    `json:"user,omitempty"`
	Parent    string    `json:"parent,omitempty"`
	Launches  int64     `json:"launches"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// ListLaunches lists one kind of launch, most recent first.
func (db *DB) ListLaunches(ctx context.Context, tenantID uuid.UUID, kind string, limit int) ([]LaunchRow, error) {
	out := []LaunchRow{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select o.device_id, coalesce(d.hostname, ''), o.kind, o.path, o.sha256, o.user_name, o.parent,
			       o.launches, o.first_seen, o.last_seen
			from app_launch_observations o
			  left join devices d on d.tenant_id = o.tenant_id and d.id = o.device_id
			where o.tenant_id = $1 and o.kind = $2
			order by o.last_seen desc limit $3`, tenantID, kind, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r LaunchRow
			if err := rows.Scan(&r.DeviceID, &r.Hostname, &r.Kind, &r.Path, &r.SHA256, &r.User, &r.Parent,
				&r.Launches, &r.FirstSeen, &r.LastSeen); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// DeviceAdmins is one device's administrators.
type DeviceAdmins struct {
	DeviceID   uuid.UUID             `json:"device_id"`
	Hostname   string                `json:"hostname"`
	OS         string                `json:"os"`
	Admins     []protocol.LocalAdmin `json:"admins"`
	ReportedAt *time.Time            `json:"reported_at,omitempty"`
}

// AdminChange is one recorded change.
type AdminChange struct {
	DeviceID   uuid.UUID `json:"device_id"`
	Hostname   string    `json:"hostname"`
	Account    string    `json:"account"`
	Group      string    `json:"group"`
	Change     string    `json:"change"`
	ObservedAt time.Time `json:"observed_at"`
}

// ListLocalAdmins returns every reporting device's administrators and the
// most recent changes.
func (db *DB) ListLocalAdmins(ctx context.Context, tenantID uuid.UUID, changes int) ([]DeviceAdmins, []AdminChange, error) {
	devs := []DeviceAdmins{}
	chs := []AdminChange{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select s.device_id, d.hostname, d.os, s.admins_reported_at,
			       coalesce((select jsonb_agg(jsonb_build_object('account', a.account, 'group', a.grp) order by a.account)
			                 from device_local_admins a where a.tenant_id = s.tenant_id and a.device_id = s.device_id), '[]')
			from device_app_control_status s join devices d on d.tenant_id = s.tenant_id and d.id = s.device_id
			where s.tenant_id = $1 and s.admins_reported_at is not null and d.retired_at is null
			order by d.hostname`, tenantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var d DeviceAdmins
			var raw []byte
			if err := rows.Scan(&d.DeviceID, &d.Hostname, &d.OS, &d.ReportedAt, &raw); err != nil {
				rows.Close()
				return err
			}
			_ = json.Unmarshal(raw, &d.Admins)
			devs = append(devs, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			select c.device_id, coalesce(d.hostname, ''), c.account, c.grp, c.change, c.observed_at
			from local_admin_changes c left join devices d on d.tenant_id = c.tenant_id and d.id = c.device_id
			where c.tenant_id = $1 order by c.observed_at desc limit $2`, tenantID, changes)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c AdminChange
			if err := rows.Scan(&c.DeviceID, &c.Hostname, &c.Account, &c.Group, &c.Change, &c.ObservedAt); err != nil {
				return err
			}
			chs = append(chs, c)
		}
		return rows.Err()
	})
	return devs, chs, err
}

// AppControlDeviceStatus is how app control acts on one device.
type AppControlDeviceStatus struct {
	DeviceID   uuid.UUID                    `json:"device_id"`
	Hostname   string                       `json:"hostname"`
	OS         string                       `json:"os"`
	Method     string                       `json:"method"`
	Native     *protocol.NativePolicyStatus `json:"native,omitempty"`
	Detail     string                       `json:"detail,omitempty"`
	ReportedAt time.Time                    `json:"reported_at"`
}

// ListAppControlStatus lists each reporting device's enforcement method.
func (db *DB) ListAppControlStatus(ctx context.Context, tenantID uuid.UUID) ([]AppControlDeviceStatus, error) {
	out := []AppControlDeviceStatus{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select s.device_id, d.hostname, d.os, s.method, s.native, s.detail, s.reported_at
			from device_app_control_status s join devices d on d.tenant_id = s.tenant_id and d.id = s.device_id
			where s.tenant_id = $1 and d.retired_at is null order by d.hostname`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s AppControlDeviceStatus
			var native []byte
			if err := rows.Scan(&s.DeviceID, &s.Hostname, &s.OS, &s.Method, &native, &s.Detail, &s.ReportedAt); err != nil {
				return err
			}
			if len(native) > 0 {
				s.Native = &protocol.NativePolicyStatus{}
				_ = json.Unmarshal(native, s.Native)
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

// UnauthorizedSoftware is installed software the approved list does not
// cover: blocked outright, or (approvedOnly) not approved.
type UnauthorizedSoftware struct {
	DeviceID  uuid.UUID `json:"device_id"`
	Hostname  string    `json:"hostname"`
	Name      string    `json:"name"`
	Version   string    `json:"version,omitempty"`
	Publisher string    `json:"publisher,omitempty"`
	// Status is blocked or not_approved.
	Status   string    `json:"status"`
	LastSeen time.Time `json:"last_seen"`
}

// ListUnauthorizedSoftware compares every device's installed software with
// the software catalogue policy (0201). With approvedOnly, anything not
// approved is reported; otherwise only what is blocked.
func (db *DB) ListUnauthorizedSoftware(ctx context.Context, tenantID uuid.UUID, approvedOnly bool, limit int) ([]UnauthorizedSoftware, error) {
	out := []UnauthorizedSoftware{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// A policy row with an empty publisher covers the name from any
		// publisher; one with a publisher covers that publisher's only.
		rows, err := tx.Query(ctx, `
			select s.device_id, d.hostname, s.name, s.version, s.publisher, s.last_seen,
			       coalesce((select p.status from software_policy p
			                 where p.tenant_id = s.tenant_id and lower(p.name) = lower(s.name)
			                   and (p.publisher = '' or lower(p.publisher) = lower(s.publisher))
			                 order by (p.status = 'blocked') desc limit 1), '') as status
			from device_software s join devices d on d.tenant_id = s.tenant_id and d.id = s.device_id
			where s.tenant_id = $1 and d.retired_at is null`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u UnauthorizedSoftware
			var status string
			if err := rows.Scan(&u.DeviceID, &u.Hostname, &u.Name, &u.Version, &u.Publisher, &u.LastSeen, &status); err != nil {
				return err
			}
			switch {
			case status == "blocked":
				u.Status = "blocked"
			case status == "" && approvedOnly:
				u.Status = "not_approved"
			default:
				continue
			}
			if len(out) < limit {
				out = append(out, u)
			}
		}
		return rows.Err()
	})
	return out, err
}

// AppAuthorization is a request to let a blocked program run on one device
// for a while.
type AppAuthorization struct {
	DeviceID uuid.UUID
	// PolicyID is the app rule's id, or protocol.AppAuthorizationID of the
	// executable's SHA-256.
	PolicyID uuid.UUID
	Label    string
	Duration string
	By       uuid.UUID
}

// CreateAppAuthorization records the grant and moves the device's
// exceptions document on, so the device picks it up at its next poll.
func (db *DB) CreateAppAuthorization(ctx context.Context, tenantID uuid.UUID, in AppAuthorization, now time.Time) (ExceptionGrant, error) {
	d, ok := ExceptionDuration(in.Duration)
	if !ok {
		return ExceptionGrant{}, fmt.Errorf("store: %q is not a time box", in.Duration)
	}
	var g ExceptionGrant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := bumpExceptionSeqTx(ctx, tx, tenantID, in.DeviceID); err != nil {
			return err
		}
		id := NewID()
		if _, err := tx.Exec(ctx, `
			insert into exception_grants (id, tenant_id, device_id, policy_id, policy_name, source, channel,
				duration, starts_at, expires_at, created_by, created_at)
			values ($1, $2, $3, $4, $5, 'app_control', $6, $7, $8, $9, $10, $8)`,
			id, tenantID, in.DeviceID, in.PolicyID, in.Label, protocol.AppAuthorizationChannel,
			in.Duration, now, now.Add(d), in.By); err != nil {
			return err
		}
		var err error
		g, err = getGrantTx(ctx, tx, tenantID, id)
		return err
	})
	if err != nil {
		return ExceptionGrant{}, fmt.Errorf("store: app authorization: %w", err)
	}
	return g, nil
}
