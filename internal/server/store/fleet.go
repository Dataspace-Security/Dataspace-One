package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Fleet store (gaps-p7): device facts, moving a device between groups,
// rollout-ring membership for script runs, the software catalogue policy and
// summary, and file-integrity watched paths and change review.

// ErrDeviceGroupNotFound is a device group id that is not the tenant's.
var ErrDeviceGroupNotFound = errors.New("store: device group not found")

// ErrNotFoundFleet is a fleet row (policy entry, watched path, FIM change)
// that does not exist in the tenant.
var ErrNotFoundFleet = errors.New("store: not found")

// --- Device facts -----------------------------------------------------------

// DeviceFactsIn is one heartbeat's facts, already bounded by the agent API.
type DeviceFactsIn struct {
	PrimaryUser          string
	IPAddress            string
	DiskEncryption       string
	DiskEncryptionMethod string
	DiskFreeBytes        int64
	DiskTotalBytes       int64
	CollectedAt          time.Time
}

// DeviceFacts is what is stored about a device's machine facts, with the
// agent CPU figure from its last heartbeat.
type DeviceFacts struct {
	DeviceID             uuid.UUID  `json:"device_id"`
	PrimaryUser          string     `json:"primary_user"`
	PrimaryUserAt        *time.Time `json:"primary_user_at,omitempty"`
	IPAddress            string     `json:"ip_address"`
	DiskEncryption       string     `json:"disk_encryption"`
	DiskEncryptionMethod string     `json:"disk_encryption_method"`
	DiskFreeBytes        int64      `json:"disk_free_bytes"`
	DiskTotalBytes       int64      `json:"disk_total_bytes"`
	CollectedAt          *time.Time `json:"collected_at,omitempty"`
	ReportedAt           time.Time  `json:"reported_at"`
	// AgentCPUPercent is the agent's own CPU share since the heartbeat
	// before its last one, as the agent measured it.
	AgentCPUPercent float64    `json:"agent_cpu_percent"`
	AgentCPUAt      *time.Time `json:"agent_cpu_at,omitempty"`
}

// UpsertDeviceFacts records a heartbeat's facts. An empty PrimaryUser keeps
// the last one seen (nobody signed in right now is not "no user").
func (db *DB) UpsertDeviceFacts(ctx context.Context, tenantID, deviceID uuid.UUID, f DeviceFactsIn, now time.Time) error {
	var collected *time.Time
	if !f.CollectedAt.IsZero() {
		c := f.CollectedAt
		collected = &c
	}
	var userAt *time.Time
	if f.PrimaryUser != "" {
		userAt = &now
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into device_facts (tenant_id, device_id, primary_user, primary_user_at, ip_address,
			    disk_encryption, disk_encryption_method, disk_free_bytes, disk_total_bytes, collected_at, reported_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			on conflict (tenant_id, device_id) do update set
			    primary_user = case when excluded.primary_user <> '' then excluded.primary_user else device_facts.primary_user end,
			    primary_user_at = coalesce(excluded.primary_user_at, device_facts.primary_user_at),
			    ip_address = excluded.ip_address,
			    disk_encryption = excluded.disk_encryption,
			    disk_encryption_method = excluded.disk_encryption_method,
			    disk_free_bytes = excluded.disk_free_bytes,
			    disk_total_bytes = excluded.disk_total_bytes,
			    collected_at = excluded.collected_at,
			    reported_at = excluded.reported_at`,
			tenantID, deviceID, f.PrimaryUser, userAt, f.IPAddress, f.DiskEncryption, f.DiskEncryptionMethod,
			f.DiskFreeBytes, f.DiskTotalBytes, collected, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: device facts: %w", err)
	}
	return nil
}

const deviceFactsCols = `f.device_id, f.primary_user, f.primary_user_at, f.ip_address, f.disk_encryption,
	f.disk_encryption_method, f.disk_free_bytes, f.disk_total_bytes, f.collected_at, f.reported_at,
	coalesce(d.health_cpu_percent, 0), d.last_seen_at`

func scanDeviceFacts(row pgx.Row) (DeviceFacts, error) {
	var f DeviceFacts
	err := row.Scan(&f.DeviceID, &f.PrimaryUser, &f.PrimaryUserAt, &f.IPAddress, &f.DiskEncryption,
		&f.DiskEncryptionMethod, &f.DiskFreeBytes, &f.DiskTotalBytes, &f.CollectedAt, &f.ReportedAt,
		&f.AgentCPUPercent, &f.AgentCPUAt)
	return f, err
}

// GetDeviceFacts returns a device's facts; ok is false when its agent has
// never reported any (and ErrDeviceNotFound when the device is not the
// tenant's).
func (db *DB) GetDeviceFacts(ctx context.Context, tenantID, deviceID uuid.UUID) (DeviceFacts, bool, error) {
	var (
		f  DeviceFacts
		ok bool
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from devices where id = $1)`, deviceID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrDeviceNotFound
		}
		var err error
		f, err = scanDeviceFacts(tx.QueryRow(ctx, `
			select `+deviceFactsCols+`
			from device_facts f join devices d on d.tenant_id = f.tenant_id and d.id = f.device_id
			where f.device_id = $1`, deviceID))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		ok = err == nil
		return err
	})
	if errors.Is(err, ErrDeviceNotFound) {
		return DeviceFacts{}, false, err
	}
	if err != nil {
		return DeviceFacts{}, false, fmt.Errorf("store: get device facts: %w", err)
	}
	return f, ok, nil
}

// ListDeviceFacts returns the facts of every device whose agent reported
// some.
func (db *DB) ListDeviceFacts(ctx context.Context, tenantID uuid.UUID) ([]DeviceFacts, error) {
	out := []DeviceFacts{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+deviceFactsCols+`
			from device_facts f join devices d on d.tenant_id = f.tenant_id and d.id = f.device_id
			order by d.hostname`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanDeviceFacts(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list device facts: %w", err)
	}
	return out, nil
}

// --- Device group -----------------------------------------------------------

// GroupChange is a device's move between groups, for the audit row.
type GroupChange struct {
	Hostname  string     `json:"hostname"`
	From      *uuid.UUID `json:"from,omitempty"`
	FromName  string     `json:"from_name,omitempty"`
	To        *uuid.UUID `json:"to,omitempty"`
	ToName    string     `json:"to_name,omitempty"`
	Unchanged bool       `json:"unchanged,omitempty"`
}

// SetDeviceGroup moves a device into a group, or out of every group with a
// nil group. ErrDeviceNotFound / ErrDeviceGroupNotFound for ids that are not
// the tenant's. A retired device cannot be moved.
func (db *DB) SetDeviceGroup(ctx context.Context, tenantID, deviceID uuid.UUID, group *uuid.UUID) (GroupChange, error) {
	var out GroupChange
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var retired *time.Time
		err := tx.QueryRow(ctx, `
			select d.hostname, d.device_group_id, coalesce(g.name, ''), d.retired_at
			from devices d left join device_groups g on g.tenant_id = d.tenant_id and g.id = d.device_group_id
			where d.id = $1 for update of d`, deviceID).Scan(&out.Hostname, &out.From, &out.FromName, &retired)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceNotFound
		}
		if err != nil {
			return err
		}
		if retired != nil {
			return ErrConflictFleet
		}
		if group != nil {
			var kind string
			err := tx.QueryRow(ctx, `select name, kind from device_groups where id = $1`, *group).Scan(&out.ToName, &kind)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrDeviceGroupNotFound
			}
			if err != nil {
				return err
			}
			if kind == GroupDynamic {
				return ErrGroupIsDynamic
			}
			out.To = group
		}
		if (out.From == nil && group == nil) || (out.From != nil && group != nil && *out.From == *group) {
			out.Unchanged = true
			return nil
		}
		// Into a static group: pinned there by a person, out of reach of
		// every rule (0571). Out of every group: back to the rules.
		_, err = tx.Exec(ctx, `update devices set device_group_id = $2,
			group_source = case when $2::uuid is null then null else 'static' end where id = $1`, deviceID, group)
		return err
	})
	if errors.Is(err, ErrDeviceNotFound) || errors.Is(err, ErrDeviceGroupNotFound) || errors.Is(err, ErrConflictFleet) || errors.Is(err, ErrGroupIsDynamic) {
		return GroupChange{}, err
	}
	if err != nil {
		return GroupChange{}, fmt.Errorf("store: set device group: %w", err)
	}
	return out, nil
}

// ErrConflictFleet is a fleet change the row's state forbids (a retired
// device moved between groups).
var ErrConflictFleet = errors.New("store: not allowed in this state")

// LiveDeviceIDsInRings lists the devices in the given rollout rings that
// are neither retired nor uninstalled: a script run "by ring" means the
// machines in it today.
func (db *DB) LiveDeviceIDsInRings(ctx context.Context, tenantID uuid.UUID, rings []int16) ([]uuid.UUID, error) {
	out := []uuid.UUID{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from devices
			where rollout_ring = any($1) and retired_at is null and uninstalled_at is null
			order by hostname, id`, rings)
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
		return nil, fmt.Errorf("store: devices in rings: %w", err)
	}
	return out, nil
}

// --- Software catalogue policy ------------------------------------------------

// SoftwarePolicy is one app the administrator approved or blocked.
type SoftwarePolicy struct {
	ID             uuid.UUID `json:"id"`
	Name           string    `json:"name"`
	Publisher      string    `json:"publisher"`
	Status         string    `json:"status"`
	Category       string    `json:"category"`
	Risk           string    `json:"risk"`
	Note           string    `json:"note"`
	UpdatedByEmail string    `json:"updated_by_email"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ListSoftwarePolicy returns the tenant's approved and blocked apps.
func (db *DB) ListSoftwarePolicy(ctx context.Context, tenantID uuid.UUID) ([]SoftwarePolicy, error) {
	out := []SoftwarePolicy{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, name, publisher, status, category, risk, note, updated_by_email, updated_at
			from software_policy order by lower(name), lower(publisher)`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p SoftwarePolicy
			if err := rows.Scan(&p.ID, &p.Name, &p.Publisher, &p.Status, &p.Category, &p.Risk, &p.Note,
				&p.UpdatedByEmail, &p.UpdatedAt); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list software policy: %w", err)
	}
	return out, nil
}

// ErrSoftwarePolicyExists is a put for an app already on the list, without
// the replace flag: the caller gets the existing entry back to show.
var ErrSoftwarePolicyExists = errors.New("store: that app is already on the list")

// PutSoftwarePolicy approves or blocks an app (matched by name and
// publisher, ignoring letter case), returning the entry and the one it
// replaced (nil when new).
//
// An app already on the list is changed only when replace is set. Without
// it the put returns ErrSoftwarePolicyExists and the existing entry as the
// second value: adding an app again from a form that reset to "Approved"
// must not quietly un-flag a risky tool across the fleet.
func (db *DB) PutSoftwarePolicy(ctx context.Context, tenantID uuid.UUID, p SoftwarePolicy, replace bool, by *uuid.UUID, email string) (SoftwarePolicy, *SoftwarePolicy, error) {
	var (
		out    SoftwarePolicy
		before *SoftwarePolicy
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var prev SoftwarePolicy
		err := tx.QueryRow(ctx, `
			select id, name, publisher, status, category, risk, note, updated_by_email, updated_at
			from software_policy where lower(name) = lower($1) and lower(publisher) = lower($2)
			for update`,
			p.Name, p.Publisher).Scan(&prev.ID, &prev.Name, &prev.Publisher, &prev.Status, &prev.Category,
			&prev.Risk, &prev.Note, &prev.UpdatedByEmail, &prev.UpdatedAt)
		switch {
		case err == nil:
			before = &prev
			if !replace {
				return ErrSoftwarePolicyExists
			}
			p.ID = prev.ID
		case errors.Is(err, pgx.ErrNoRows):
			p.ID = NewID()
		default:
			return err
		}
		return tx.QueryRow(ctx, `
			insert into software_policy (id, tenant_id, name, publisher, status, category, risk, note,
			    updated_by, updated_by_email, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
			on conflict (id) do update set status = excluded.status, category = excluded.category,
			    risk = excluded.risk, note = excluded.note, updated_by = excluded.updated_by,
			    updated_by_email = excluded.updated_by_email, updated_at = now()
			returning id, name, publisher, status, category, risk, note, updated_by_email, updated_at`,
			p.ID, tenantID, p.Name, p.Publisher, p.Status, p.Category, p.Risk, p.Note, by, email).Scan(
			&out.ID, &out.Name, &out.Publisher, &out.Status, &out.Category, &out.Risk, &out.Note,
			&out.UpdatedByEmail, &out.UpdatedAt)
	})
	if errors.Is(err, ErrSoftwarePolicyExists) {
		return SoftwarePolicy{}, before, err
	}
	if err != nil {
		return SoftwarePolicy{}, nil, fmt.Errorf("store: put software policy: %w", err)
	}
	return out, before, nil
}

// DeleteSoftwarePolicy takes an app off the list (back to not reviewed).
func (db *DB) DeleteSoftwarePolicy(ctx context.Context, tenantID, id uuid.UUID) (SoftwarePolicy, error) {
	var out SoftwarePolicy
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			delete from software_policy where id = $1
			returning id, name, publisher, status, category, risk, note, updated_by_email, updated_at`, id).Scan(
			&out.ID, &out.Name, &out.Publisher, &out.Status, &out.Category, &out.Risk, &out.Note,
			&out.UpdatedByEmail, &out.UpdatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return SoftwarePolicy{}, ErrNotFoundFleet
	}
	if err != nil {
		return SoftwarePolicy{}, fmt.Errorf("store: delete software policy: %w", err)
	}
	return out, nil
}

// SoftwareInstall is one device's install of an app, for the expanded row.
type SoftwareInstall struct {
	DeviceID  uuid.UUID `json:"device_id"`
	Hostname  string    `json:"hostname"`
	OS        string    `json:"os"`
	Version   string    `json:"version"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// SoftwareVersion is one installed version of an app and how many devices
// have it.
type SoftwareVersion struct {
	Version string `json:"version"`
	Devices int    `json:"devices"`
}

// SoftwareApp is one app across the fleet.
type SoftwareApp struct {
	Name      string            `json:"name"`
	Publisher string            `json:"publisher"`
	Devices   int               `json:"devices"`
	Versions  []SoftwareVersion `json:"versions"`
	// Newest is the newest version installed anywhere in the fleet;
	// Outdated counts the devices on an older one. DSS ONE does not look up
	// publishers' releases, so "outdated" means behind the fleet's newest.
	Newest    string            `json:"newest"`
	Outdated  int               `json:"outdated"`
	OSes      []string          `json:"oses"`
	FirstSeen time.Time         `json:"first_seen"`
	Policy    *SoftwarePolicy   `json:"policy,omitempty"`
	Installs  []SoftwareInstall `json:"installs"`
	// InstallsCapped says Installs is cut at the per-app limit.
	InstallsCapped bool `json:"installs_capped,omitempty"`
}

// SoftwareSummaryFilter narrows the summary. Q matches the app name or the
// publisher anywhere, ignoring letter case.
type SoftwareSummaryFilter struct {
	Q string
}

// maxInstallsPerApp bounds the device list carried per app.
const maxInstallsPerApp = 100

// SoftwareSummaryMaxRows bounds the installs one summary reads; capped is
// reported when it was reached, so the page can say its figures are partial.
const SoftwareSummaryMaxRows = 50000

// SoftwareSummary aggregates every live device's installed software per app
// (name and publisher), with the policy entry that applies to each.
func (db *DB) SoftwareSummary(ctx context.Context, tenantID uuid.UUID, f SoftwareSummaryFilter) (out []SoftwareApp, capped bool, err error) {
	type key struct{ name, publisher string }
	apps := map[key]*SoftwareApp{}
	var order []key
	policies, err := db.ListSoftwarePolicy(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	read := 0
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select s.name, s.publisher, s.version, s.device_id, d.hostname, d.os, s.first_seen, s.last_seen
			from device_software s
			join devices d on d.tenant_id = s.tenant_id and d.id = s.device_id
			where d.retired_at is null and d.uninstalled_at is null
			  and ($1 = '' or s.name ilike '%' || $1 || '%' or s.publisher ilike '%' || $1 || '%')
			order by lower(s.name), lower(s.publisher), d.hostname
			limit $2`, f.Q, SoftwareSummaryMaxRows)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				name, publisher, version, hostname, os string
				deviceID                               uuid.UUID
				first, last                            time.Time
			)
			if err := rows.Scan(&name, &publisher, &version, &deviceID, &hostname, &os, &first, &last); err != nil {
				return err
			}
			read++
			k := key{strings.ToLower(name), strings.ToLower(publisher)}
			a := apps[k]
			if a == nil {
				a = &SoftwareApp{Name: name, Publisher: publisher, FirstSeen: first, Versions: []SoftwareVersion{},
					OSes: []string{}, Installs: []SoftwareInstall{}}
				apps[k] = a
				order = append(order, k)
			}
			if first.Before(a.FirstSeen) {
				a.FirstSeen = first
			}
			if len(a.Installs) < maxInstallsPerApp {
				a.Installs = append(a.Installs, SoftwareInstall{DeviceID: deviceID, Hostname: hostname, OS: os,
					Version: version, FirstSeen: first, LastSeen: last})
			} else {
				a.InstallsCapped = true
			}
			found := false
			for i := range a.Versions {
				if a.Versions[i].Version == version {
					a.Versions[i].Devices++
					found = true
				}
			}
			if !found {
				a.Versions = append(a.Versions, SoftwareVersion{Version: version, Devices: 1})
			}
			fam := OSFamily(os)
			has := false
			for _, o := range a.OSes {
				has = has || o == fam
			}
			if !has {
				a.OSes = append(a.OSes, fam)
			}
			a.Devices++ // one row per (device, name, version)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, false, fmt.Errorf("store: software summary: %w", err)
	}
	capped = read >= SoftwareSummaryMaxRows
	byKey := map[key]SoftwarePolicy{}
	for _, p := range policies {
		byKey[key{strings.ToLower(p.Name), strings.ToLower(p.Publisher)}] = p
	}
	out = make([]SoftwareApp, 0, len(order))
	for _, k := range order {
		a := apps[k]
		// A device with two versions of an app is counted once.
		seen := map[uuid.UUID]bool{}
		for _, in := range a.Installs {
			seen[in.DeviceID] = true
		}
		if !a.InstallsCapped {
			a.Devices = len(seen)
		}
		sort.Slice(a.Versions, func(i, j int) bool { return CompareVersions(a.Versions[i].Version, a.Versions[j].Version) > 0 })
		if len(a.Versions) > 0 {
			a.Newest = a.Versions[0].Version
			for _, v := range a.Versions[1:] {
				if CompareVersions(v.Version, a.Newest) < 0 {
					a.Outdated += v.Devices
				}
			}
		}
		sort.Strings(a.OSes)
		if p, ok := byKey[k]; ok {
			pc := p
			a.Policy = &pc
		}
		out = append(out, *a)
	}
	return out, capped, nil
}

// OSFamily is "windows", "macos", "linux" or "other" for a reported OS.
func OSFamily(os string) string {
	o := strings.ToLower(os)
	switch {
	case strings.Contains(o, "windows"):
		return "windows"
	case strings.Contains(o, "darwin") || strings.Contains(o, "mac"):
		return "macos"
	case strings.Contains(o, "linux") || strings.Contains(o, "debian") || strings.Contains(o, "ubuntu") ||
		strings.Contains(o, "rhel") || strings.Contains(o, "fedora"):
		return "linux"
	}
	return "other"
}

// CompareVersions orders dotted version strings numerically where both
// parts are numbers and textually otherwise: 131.0.6778.86 > 131.0.6778.70,
// 3.12.7 > 3.9.1. Negative when a < b.
func CompareVersions(a, b string) int {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '_' || r == ' ' || r == '+' })
	}
	pa, pb := split(a), split(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x == y {
			continue
		}
		nx, okx := atoiAll(x)
		ny, oky := atoiAll(y)
		switch {
		case okx && oky:
			if nx != ny {
				if nx < ny {
					return -1
				}
				return 1
			}
		case x == "":
			return -1
		case y == "":
			return 1
		default:
			return strings.Compare(x, y)
		}
	}
	return 0
}

func atoiAll(s string) (int64, bool) {
	if s == "" || len(s) > 18 {
		return 0, false
	}
	var n int64
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int64(r-'0')
	}
	return n, true
}

// SoftwareScan is how many live devices have sent a software list, and how
// many of them in the last 24 hours.
type SoftwareScan struct {
	Live      int        `json:"live"`
	Reporting int        `json:"reporting"`
	Recent    int        `json:"recent"`
	LatestAt  *time.Time `json:"latest_at,omitempty"`
}

// SoftwareScanState counts the devices behind the summary.
func (db *DB) SoftwareScanState(ctx context.Context, tenantID uuid.UUID, now time.Time) (SoftwareScan, error) {
	var out SoftwareScan
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*),
			       count(*) filter (where last_software_report_at is not null),
			       count(*) filter (where last_software_report_at >= $1),
			       max(last_software_report_at)
			from devices where retired_at is null and uninstalled_at is null`, now.Add(-24*time.Hour)).Scan(
			&out.Live, &out.Reporting, &out.Recent, &out.LatestAt)
	})
	if err != nil {
		return SoftwareScan{}, fmt.Errorf("store: software scan state: %w", err)
	}
	return out, nil
}

// --- File integrity: watched paths ------------------------------------------------

// FIMWatchPath is one administrator-chosen watched path.
type FIMWatchPath struct {
	ID            uuid.UUID  `json:"id"`
	DeviceGroupID *uuid.UUID `json:"device_group_id"`
	GroupName     string     `json:"group_name"`
	Path          string     `json:"path"`
	Ops           []string   `json:"ops"`
	ScanSensitive bool       `json:"scan_sensitive"`
	Enabled       bool       `json:"enabled"`
	// Changes is how many unsuppressed changes devices in the group reported
	// under this path in the counting window.
	Changes   int       `json:"changes"`
	Devices   int       `json:"devices"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const fimWatchCols = `w.id, w.device_group_id, coalesce(g.name, ''), w.path, w.ops, w.scan_sensitive, w.enabled,
	w.created_at, w.updated_at`

func scanFIMWatch(row pgx.Row) (FIMWatchPath, error) {
	var w FIMWatchPath
	err := row.Scan(&w.ID, &w.DeviceGroupID, &w.GroupName, &w.Path, &w.Ops, &w.ScanSensitive, &w.Enabled,
		&w.CreatedAt, &w.UpdatedAt)
	return w, err
}

// ListFIMWatchPaths returns the watched paths with their change counts from
// a day on.
func (db *DB) ListFIMWatchPaths(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]FIMWatchPath, error) {
	out := []FIMWatchPath{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+fimWatchCols+`,
			    coalesce((select sum(c.count - c.suppressed_count) from fim_changes c
			              join devices d on d.tenant_id = c.tenant_id and d.id = c.device_id
			              where c.day >= $1::date
			                and (w.device_group_id is null or d.device_group_id = w.device_group_id)
			                and (c.path = w.path or starts_with(c.path, rtrim(w.path, '/\') || '/')
			                     or starts_with(c.path, rtrim(w.path, '/\') || '\'))), 0),
			    (select count(*) from devices d where d.retired_at is null
			       and (w.device_group_id is null or d.device_group_id = w.device_group_id))
			from fim_watch_paths w
			left join device_groups g on g.tenant_id = w.tenant_id and g.id = w.device_group_id
			order by g.name nulls first, w.path`, since.UTC().Format("2006-01-02"))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var w FIMWatchPath
			if err := rows.Scan(&w.ID, &w.DeviceGroupID, &w.GroupName, &w.Path, &w.Ops, &w.ScanSensitive,
				&w.Enabled, &w.CreatedAt, &w.UpdatedAt, &w.Changes, &w.Devices); err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list fim watch paths: %w", err)
	}
	return out, nil
}

// ErrFIMWatchExists is a second watch of the same path for the same group.
var ErrFIMWatchExists = errors.New("store: that path is already watched for that group")

// CreateFIMWatchPath adds a watched path. ErrDeviceGroupNotFound for a
// group that is not the tenant's.
func (db *DB) CreateFIMWatchPath(ctx context.Context, tenantID uuid.UUID, w FIMWatchPath, by *uuid.UUID) (FIMWatchPath, error) {
	var out FIMWatchPath
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if w.DeviceGroupID != nil {
			var one int
			if err := tx.QueryRow(ctx, `select 1 from device_groups where id = $1`, *w.DeviceGroupID).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
				return ErrDeviceGroupNotFound
			} else if err != nil {
				return err
			}
		}
		var exists bool
		if err := tx.QueryRow(ctx, `
			select exists (select 1 from fim_watch_paths
			               where path = $1 and device_group_id is not distinct from $2)`,
			w.Path, w.DeviceGroupID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrFIMWatchExists
		}
		id := NewID()
		if _, err := tx.Exec(ctx, `
			insert into fim_watch_paths (id, tenant_id, device_group_id, path, ops, scan_sensitive, enabled, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8)`,
			id, tenantID, w.DeviceGroupID, w.Path, w.Ops, w.ScanSensitive, w.Enabled, by); err != nil {
			return err
		}
		var err error
		out, err = scanFIMWatch(tx.QueryRow(ctx, `select `+fimWatchCols+` from fim_watch_paths w
			left join device_groups g on g.tenant_id = w.tenant_id and g.id = w.device_group_id where w.id = $1`, id))
		return err
	})
	if errors.Is(err, ErrDeviceGroupNotFound) || errors.Is(err, ErrFIMWatchExists) {
		return FIMWatchPath{}, err
	}
	if err != nil {
		return FIMWatchPath{}, fmt.Errorf("store: create fim watch path: %w", err)
	}
	return out, nil
}

// FIMWatchUpdate is a partial change to a watched path: nil leaves a field.
type FIMWatchUpdate struct {
	Ops           []string
	ScanSensitive *bool
	Enabled       *bool
}

// UpdateFIMWatchPath changes a watched path's options, returning it before
// and after.
func (db *DB) UpdateFIMWatchPath(ctx context.Context, tenantID, id uuid.UUID, u FIMWatchUpdate) (before, after FIMWatchPath, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := `select ` + fimWatchCols + ` from fim_watch_paths w
			left join device_groups g on g.tenant_id = w.tenant_id and g.id = w.device_group_id where w.id = $1`
		var err error
		before, err = scanFIMWatch(tx.QueryRow(ctx, q+` for update of w`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFoundFleet
		}
		if err != nil {
			return err
		}
		ops, scan, enabled := before.Ops, before.ScanSensitive, before.Enabled
		if u.Ops != nil {
			ops = u.Ops
		}
		if u.ScanSensitive != nil {
			scan = *u.ScanSensitive
		}
		if u.Enabled != nil {
			enabled = *u.Enabled
		}
		if _, err := tx.Exec(ctx, `
			update fim_watch_paths set ops = $2, scan_sensitive = $3, enabled = $4, updated_at = now()
			where id = $1`, id, ops, scan, enabled); err != nil {
			return err
		}
		after, err = scanFIMWatch(tx.QueryRow(ctx, q, id))
		return err
	})
	if errors.Is(err, ErrNotFoundFleet) {
		return FIMWatchPath{}, FIMWatchPath{}, err
	}
	if err != nil {
		return FIMWatchPath{}, FIMWatchPath{}, fmt.Errorf("store: update fim watch path: %w", err)
	}
	return before, after, nil
}

// DeleteFIMWatchPath removes a watched path; the changes devices reported
// under it are kept.
func (db *DB) DeleteFIMWatchPath(ctx context.Context, tenantID, id uuid.UUID) (FIMWatchPath, error) {
	var out FIMWatchPath
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanFIMWatch(tx.QueryRow(ctx, `select `+fimWatchCols+` from fim_watch_paths w
			left join device_groups g on g.tenant_id = w.tenant_id and g.id = w.device_group_id where w.id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFoundFleet
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `delete from fim_watch_paths where id = $1`, id)
		return err
	})
	if errors.Is(err, ErrNotFoundFleet) {
		return FIMWatchPath{}, err
	}
	if err != nil {
		return FIMWatchPath{}, fmt.Errorf("store: delete fim watch path: %w", err)
	}
	return out, nil
}

// FIMWatchesForDevice is what one device's ops document carries: the
// enabled watched paths for every device and for its group.
func (db *DB) FIMWatchesForDevice(ctx context.Context, tenantID, deviceID uuid.UUID) ([]protocol.FIMWatch, error) {
	var out []protocol.FIMWatch
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select w.path, w.ops, w.scan_sensitive
			from fim_watch_paths w
			where w.enabled and (w.device_group_id is null or w.device_group_id =
			      (select device_group_id from devices where id = $1))
			order by w.path`, deviceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		merged := map[string]int{}
		for rows.Next() {
			var w protocol.FIMWatch
			if err := rows.Scan(&w.Path, &w.Ops, &w.ScanSensitive); err != nil {
				return err
			}
			// The same path for every device and for the group: the union
			// of both, so neither setting is silently dropped.
			if i, ok := merged[w.Path]; ok {
				out[i].Ops = unionOps(out[i].Ops, w.Ops)
				out[i].ScanSensitive = out[i].ScanSensitive || w.ScanSensitive
				continue
			}
			merged[w.Path] = len(out)
			out = append(out, w)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: fim watches for device: %w", err)
	}
	return out, nil
}

func unionOps(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, o := range append(append([]string{}, a...), b...) {
		if !seen[o] {
			seen[o] = true
			out = append(out, o)
		}
	}
	sort.Strings(out)
	return out
}

// --- File integrity: change list and review ------------------------------------------

// FIMChangeFilter narrows the change list. View is "" (all), "review"
// (needs review) or "sensitive" (sensitive data found).
type FIMChangeFilter struct {
	DeviceID *uuid.UUID
	View     string
	Limit    int
}

// FIMChanges returns the change groups from a day on with their detail,
// newest first.
func (db *DB) FIMChanges(ctx context.Context, tenantID uuid.UUID, since time.Time, f FIMChangeFilter) ([]FIMGroup, error) {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 2000
	}
	out := []FIMGroup{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select c.device_id, coalesce(d.hostname, ''), to_char(c.day, 'YYYY-MM-DD'), c.path, c.kind,
			       c.category, c.count, c.suppressed_count, coalesce(c.suppressed, ''), c.first_at, c.last_at,
			       c.sha256_before, c.sha256_after, c.mode_before, c.mode_after, c.owner, c.matches,
			       c.review_state, c.reviewed_by_email, c.reviewed_at
			from fim_changes c
			left join devices d on d.tenant_id = c.tenant_id and d.id = c.device_id
			where c.tenant_id = $1 and c.day >= $2::date and ($3::uuid is null or c.device_id = $3)
			  and ($4 = '' or ($4 = 'review' and c.review_state = 'needs_review')
			       or ($4 = 'sensitive' and jsonb_array_length(c.matches) > 0))
			order by c.last_at desc
			limit $5`, tenantID, since.UTC().Format("2006-01-02"), f.DeviceID, f.View, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				g       FIMGroup
				matches []byte
			)
			if err := rows.Scan(&g.DeviceID, &g.Hostname, &g.Day, &g.Path, &g.Kind, &g.Category, &g.Count,
				&g.SuppressedCount, &g.Suppressed, &g.FirstAt, &g.LastAt, &g.SHA256Before, &g.SHA256After,
				&g.ModeBefore, &g.ModeAfter, &g.Owner, &matches, &g.ReviewState, &g.ReviewedByEmail,
				&g.ReviewedAt); err != nil {
				return err
			}
			g.Matches = json.RawMessage(matches)
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: fim changes: %w", err)
	}
	return out, nil
}

// FIMChangeKey names one change group.
type FIMChangeKey struct {
	DeviceID uuid.UUID `json:"device_id"`
	Day      string    `json:"day"`
	Path     string    `json:"path"`
	Kind     string    `json:"kind"`
}

// ReviewFIMChange marks a change group reviewed. ErrNotFoundFleet when the
// group does not exist; ErrConflictFleet when it does not need review.
func (db *DB) ReviewFIMChange(ctx context.Context, tenantID uuid.UUID, k FIMChangeKey, by *uuid.UUID, email string) (FIMGroup, error) {
	var g FIMGroup
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var state string
		err := tx.QueryRow(ctx, `
			select review_state, coalesce((select hostname from devices where id = $1), '')
			from fim_changes where device_id = $1 and day = $2::date and path = $3 and kind = $4
			for update`, k.DeviceID, k.Day, k.Path, k.Kind).Scan(&state, &g.Hostname)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFoundFleet
		}
		if err != nil {
			return err
		}
		if state != "needs_review" {
			return ErrConflictFleet
		}
		var at time.Time
		if err := tx.QueryRow(ctx, `
			update fim_changes set review_state = 'reviewed', reviewed_by = $5, reviewed_by_email = $6,
			    reviewed_at = now()
			where device_id = $1 and day = $2::date and path = $3 and kind = $4
			returning reviewed_at`, k.DeviceID, k.Day, k.Path, k.Kind, by, email).Scan(&at); err != nil {
			return err
		}
		g.DeviceID, g.Day, g.Path, g.Kind = k.DeviceID, k.Day, k.Path, k.Kind
		g.ReviewState, g.ReviewedByEmail, g.ReviewedAt = "reviewed", email, &at
		return nil
	})
	if errors.Is(err, ErrNotFoundFleet) || errors.Is(err, ErrConflictFleet) {
		return FIMGroup{}, err
	}
	if err != nil {
		return FIMGroup{}, fmt.Errorf("store: review fim change: %w", err)
	}
	return g, nil
}

// OnlineDeviceIDs lists live devices seen since a moment: who can act on a
// command now rather than at some later check-in.
func (db *DB) OnlineDeviceIDs(ctx context.Context, tenantID uuid.UUID, since time.Time) (online []uuid.UUID, offline int, err error) {
	online = []uuid.UUID{}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, coalesce(last_seen_at >= $1, false) from devices
			where retired_at is null and uninstalled_at is null order by hostname, id`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id uuid.UUID
				on bool
			)
			if err := rows.Scan(&id, &on); err != nil {
				return err
			}
			if on {
				online = append(online, id)
			} else {
				offline++
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, 0, fmt.Errorf("store: online devices: %w", err)
	}
	return online, offline, nil
}

// CommandBatch summarises the latest batch of one command kind: when it was
// queued, how many devices it went to and how many of them have answered
// (devices, not commands: two presses a moment apart ask each device twice).
type CommandBatch struct {
	QueuedAt *time.Time `json:"queued_at,omitempty"`
	Devices  int        `json:"devices"`
	Answered int        `json:"answered"`
	Failed   int        `json:"failed"`
}

// LatestCommandBatch reads the commands of a kind queued within a minute of
// the newest one -- one "Scan now" press.
func (db *DB) LatestCommandBatch(ctx context.Context, tenantID uuid.UUID, kind string) (CommandBatch, error) {
	var out CommandBatch
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			with latest as (select max(created_at) as at from device_commands where kind = $1)
			select (select at from latest),
			       count(distinct c.device_id),
			       count(distinct c.device_id) filter (where c.completed_at is not null and coalesce(c.error, '') = ''),
			       count(distinct c.device_id) filter (where c.completed_at is not null and coalesce(c.error, '') <> '')
			from device_commands c, latest
			where c.kind = $1 and c.created_at >= latest.at - interval '1 minute'`, kind).Scan(
			&out.QueuedAt, &out.Devices, &out.Answered, &out.Failed)
	})
	if err != nil {
		return CommandBatch{}, fmt.Errorf("store: latest command batch: %w", err)
	}
	return out, nil
}
