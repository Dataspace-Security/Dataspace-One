package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/baseline"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Configuration baselines (0511; internal/baseline). Configuration, never
// patches (Rule 12).

// ConfigBaseline is one tenant baseline.
type ConfigBaseline struct {
	ID            uuid.UUID       `json:"id"`
	Name          string          `json:"name"`
	OS            string          `json:"os"`
	Rules         []baseline.Rule `json:"rules"`
	Enabled       bool            `json:"enabled"`
	Builtin       string          `json:"builtin,omitempty"`
	DeviceGroupID *uuid.UUID      `json:"device_group_id,omitempty"`
	GroupName     string          `json:"group_name,omitempty"`
	CreatedBy     string          `json:"created_by"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// ErrBaselineInvalid wraps every refusal of a baseline or remediation the
// caller can fix.
var ErrBaselineInvalid = errors.New("store: baseline")

// ErrBaselineNotFound: no such baseline in this tenant.
var ErrBaselineNotFound = errors.New("store: baseline not found")

func baselineErr(f string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBaselineInvalid, fmt.Sprintf(f, a...))
}

// cleanRules checks each rule against the catalogue and the OS, drops
// duplicates and clamps thresholds.
func cleanRules(os string, in []baseline.Rule) ([]baseline.Rule, error) {
	out := make([]baseline.Rule, 0, len(in))
	seen := map[string]bool{}
	for _, r := range in {
		c, ok := baseline.Lookup(strings.TrimSpace(r.ID))
		if !ok {
			return nil, baselineErr("unknown rule %q", r.ID)
		}
		if c.OS != os {
			return nil, baselineErr("rule %s is for %s, not %s", c.ID, c.OS, os)
		}
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		out = append(out, baseline.Rule{ID: c.ID, Value: c.ValueFor(r.Value)})
	}
	if len(out) == 0 {
		return nil, baselineErr("a baseline needs at least one rule")
	}
	return out, nil
}

const baselineCols = `b.id, b.name, b.os, b.rules, b.enabled, b.builtin, b.device_group_id, coalesce(g.name, ''),
	b.created_by, b.created_at, b.updated_at`
const baselineFrom = ` from config_baselines b left join device_groups g on g.tenant_id = b.tenant_id and g.id = b.device_group_id`

func scanBaseline(sc interface{ Scan(...any) error }) (ConfigBaseline, error) {
	var b ConfigBaseline
	var rules []byte
	if err := sc.Scan(&b.ID, &b.Name, &b.OS, &rules, &b.Enabled, &b.Builtin, &b.DeviceGroupID, &b.GroupName,
		&b.CreatedBy, &b.CreatedAt, &b.UpdatedAt); err != nil {
		return b, err
	}
	if err := json.Unmarshal(rules, &b.Rules); err != nil {
		return b, err
	}
	return b, nil
}

// ListBaselines returns the tenant's baselines by OS and name.
func (db *DB) ListBaselines(ctx context.Context, tenantID uuid.UUID) ([]ConfigBaseline, error) {
	out := []ConfigBaseline{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+baselineCols+baselineFrom+` order by b.os, b.name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			b, err := scanBaseline(rows)
			if err != nil {
				return err
			}
			out = append(out, b)
		}
		return rows.Err()
	})
	return out, err
}

// BaselineInput creates or edits a baseline. Builtin "level1" with no rules
// takes the built-in Level 1 set for the OS.
type BaselineInput struct {
	Name          string          `json:"name"`
	OS            string          `json:"os"`
	Rules         []baseline.Rule `json:"rules"`
	Enabled       *bool           `json:"enabled,omitempty"`
	Builtin       string          `json:"builtin,omitempty"`
	DeviceGroupID *uuid.UUID      `json:"device_group_id,omitempty"`
}

func (in *BaselineInput) clean() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 120 {
		return baselineErr("a name of 1 to 120 characters is required")
	}
	switch in.OS {
	case baseline.Windows, baseline.Linux, baseline.MacOS:
	default:
		return baselineErr("os must be windows, linux or macos")
	}
	switch in.Builtin {
	case "":
	case "level1":
		if len(in.Rules) == 0 {
			in.Rules = baseline.Level1(in.OS)
		}
	default:
		return baselineErr("builtin must be level1 or empty")
	}
	rules, err := cleanRules(in.OS, in.Rules)
	if err != nil {
		return err
	}
	in.Rules = rules
	return nil
}

// CreateBaseline adds a baseline.
func (db *DB) CreateBaseline(ctx context.Context, tenantID uuid.UUID, actor string, in BaselineInput) (ConfigBaseline, error) {
	if err := in.clean(); err != nil {
		return ConfigBaseline{}, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	var out ConfigBaseline
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		id := NewID()
		if _, err := tx.Exec(ctx, `insert into config_baselines (id, tenant_id, name, os, rules, enabled, builtin, device_group_id, created_by)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, tenantID, in.Name, in.OS, mustMarshal(in.Rules), enabled, in.Builtin,
			in.DeviceGroupID, actor); err != nil {
			if isUniqueViolation(err) {
				return baselineErr("a baseline named %q already exists", in.Name)
			}
			return err
		}
		var err error
		out, err = scanBaseline(tx.QueryRow(ctx, `select `+baselineCols+baselineFrom+` where b.id = $1`, id))
		return err
	})
	return out, err
}

// UpdateBaseline replaces a baseline's name, rules, switch and scope. The
// OS does not change: its rules are that OS's.
func (db *DB) UpdateBaseline(ctx context.Context, tenantID, id uuid.UUID, in BaselineInput) (ConfigBaseline, error) {
	var out ConfigBaseline
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		cur, err := scanBaseline(tx.QueryRow(ctx, `select `+baselineCols+baselineFrom+` where b.id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrBaselineNotFound
		}
		if err != nil {
			return err
		}
		in.OS, in.Builtin = cur.OS, cur.Builtin
		if len(in.Rules) == 0 {
			in.Rules = cur.Rules
		}
		if err := in.clean(); err != nil {
			return err
		}
		enabled := cur.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		if _, err := tx.Exec(ctx, `update config_baselines set name = $2, rules = $3, enabled = $4, device_group_id = $5, updated_at = now()
			where id = $1`, id, in.Name, mustMarshal(in.Rules), enabled, in.DeviceGroupID); err != nil {
			if isUniqueViolation(err) {
				return baselineErr("a baseline named %q already exists", in.Name)
			}
			return err
		}
		out, err = scanBaseline(tx.QueryRow(ctx, `select `+baselineCols+baselineFrom+` where b.id = $1`, id))
		return err
	})
	return out, err
}

// DeleteBaseline removes a baseline. Results and drift stay as a record.
func (db *DB) DeleteBaseline(ctx context.Context, tenantID, id uuid.UUID) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from config_baselines where id = $1`, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrBaselineNotFound
		}
		return err
	})
}

// baselineIntervalMinutes is how often devices evaluate.
const baselineIntervalMinutes = 240

// BaselineFor is what one device's ops document carries: the enabled rules
// of every baseline for its OS (and group), and its open orders. Nil when
// none applies and nothing is ordered.
func (db *DB) BaselineFor(ctx context.Context, tenantID, deviceID uuid.UUID) (*protocol.BaselineSettings, error) {
	var out *protocol.BaselineSettings
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var osName string
		var group *uuid.UUID
		err := tx.QueryRow(ctx, `select os, device_group_id from devices where id = $1`, deviceID).Scan(&osName, &group)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		os := OSFamily(osName)
		rows, err := tx.Query(ctx, `select rules from config_baselines
			where enabled and os = $1 and (device_group_id is null or device_group_id = $2)
			order by created_at`, os, group)
		if err != nil {
			return err
		}
		var rules []protocol.BaselineRule
		seen := map[string]bool{}
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				return err
			}
			var rs []baseline.Rule
			if json.Unmarshal(raw, &rs) != nil {
				continue
			}
			for _, r := range rs {
				if !seen[r.ID] {
					seen[r.ID] = true
					rules = append(rules, protocol.BaselineRule{ID: r.ID, Value: r.Value})
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		orows, err := tx.Query(ctx, `select id, rule_id, action, value, approved_by, approved_at from config_remediations
			where device_id = $1 and state = 'approved' order by approved_at`, deviceID)
		if err != nil {
			return err
		}
		var orders []protocol.BaselineOrder
		for orows.Next() {
			var o protocol.BaselineOrder
			var id uuid.UUID
			if err := orows.Scan(&id, &o.RuleID, &o.Action, &o.Value, &o.ApprovedBy, &o.ApprovedAt); err != nil {
				orows.Close()
				return err
			}
			o.ID, o.ApprovedAt = id.String(), o.ApprovedAt.UTC()
			orders = append(orders, o)
		}
		orows.Close()
		if err := orows.Err(); err != nil {
			return err
		}
		if len(rules) == 0 && len(orders) == 0 {
			return nil
		}
		out = &protocol.BaselineSettings{Rules: rules, Orders: orders, IntervalMinutes: baselineIntervalMinutes}
		return nil
	})
	return out, err
}

// BaselineReportOutcome counts what a report changed.
type BaselineReportOutcome struct {
	Results int `json:"results"`
	Drifted int `json:"drifted"`
	Orders  int `json:"orders"`
	// NewFailures are rules that went from pass to fail on this report.
	NewFailures []string `json:"new_failures,omitempty"`
}

// maxBaselineResults bounds one report.
const maxBaselineResults = 200

// RecordBaselineReport stores one device's evaluation: the latest result
// per rule, a drift row for every changed result, and the outcome of the
// orders it acted on (only open orders of this device are updated).
func (db *DB) RecordBaselineReport(ctx context.Context, tenantID, deviceID uuid.UUID, rep protocol.BaselineReport) (BaselineReportOutcome, error) {
	var out BaselineReportOutcome
	if len(rep.Results) > maxBaselineResults || len(rep.Orders) > maxBaselineResults {
		return out, baselineErr("too many results in one report")
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `select now()`).Scan(&now); err != nil {
			return err
		}
		for _, r := range rep.Results {
			if _, ok := baseline.Lookup(r.RuleID); !ok {
				continue
			}
			switch r.Status {
			case protocol.BaselinePass, protocol.BaselineFail, protocol.BaselineError, protocol.BaselineNotApplicable:
			default:
				continue
			}
			observed := clipReport(r.Observed, 300)
			at := r.CheckedAt.UTC()
			if at.IsZero() || at.After(now.Add(10*time.Minute)) {
				at = now
			}
			var prev string
			err := tx.QueryRow(ctx, `select status from config_baseline_results where device_id = $1 and rule_id = $2`,
				deviceID, r.RuleID).Scan(&prev)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if _, err := tx.Exec(ctx, `
				insert into config_baseline_results (tenant_id, device_id, rule_id, status, observed, checked_at, status_since)
				values ($1,$2,$3,$4,$5,$6,$6)
				on conflict (tenant_id, device_id, rule_id) do update set
					status = excluded.status, observed = excluded.observed, checked_at = excluded.checked_at,
					status_since = case when config_baseline_results.status = excluded.status
						then config_baseline_results.status_since else excluded.checked_at end`,
				tenantID, deviceID, r.RuleID, r.Status, observed, at); err != nil {
				return err
			}
			out.Results++
			if prev != "" && prev != r.Status {
				if _, err := tx.Exec(ctx, `insert into config_baseline_drift (id, tenant_id, device_id, rule_id, from_status, to_status, observed, at)
					values ($1,$2,$3,$4,$5,$6,$7,$8)`, NewID(), tenantID, deviceID, r.RuleID, prev, r.Status, observed, at); err != nil {
					return err
				}
				out.Drifted++
				if prev == protocol.BaselinePass && r.Status == protocol.BaselineFail {
					out.NewFailures = append(out.NewFailures, r.RuleID)
				}
			}
		}
		for _, o := range rep.Orders {
			id, err := uuid.Parse(o.OrderID)
			if err != nil {
				continue
			}
			switch o.State {
			case protocol.BaselineOrderApplied, protocol.BaselineOrderFailed, protocol.BaselineOrderRolledBack, protocol.BaselineOrderNotPossible:
			default:
				continue
			}
			tag, err := tx.Exec(ctx, `update config_remediations set state = $3, detail = $4, previous = $5, done_at = now()
				where id = $1 and device_id = $2 and state = 'approved'`,
				id, deviceID, o.State, clipReport(o.Detail, 500), clipReport(o.Previous, 300))
			if err != nil {
				return err
			}
			out.Orders += int(tag.RowsAffected())
		}
		return nil
	})
	return out, err
}

func clipReport(s string, n int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// Remediation is one approved change (or its rollback).
type Remediation struct {
	ID         uuid.UUID  `json:"id"`
	DeviceID   uuid.UUID  `json:"device_id"`
	Hostname   string     `json:"hostname"`
	RuleID     string     `json:"rule_id"`
	Action     string     `json:"action"`
	Value      int        `json:"value,omitempty"`
	State      string     `json:"state"`
	ApprovedBy string     `json:"approved_by"`
	ApprovedAt time.Time  `json:"approved_at"`
	Reason     string     `json:"reason,omitempty"`
	RollsBack  *uuid.UUID `json:"rolls_back,omitempty"`
	Detail     string     `json:"detail,omitempty"`
	Previous   string     `json:"previous,omitempty"`
	DoneAt     *time.Time `json:"done_at,omitempty"`
}

// ApproveRemediation records an administrator's approval to change one
// rule's setting on each named device (action remediate), or to put back
// what an applied remediation changed (action rollback). It refuses a rule
// the agent cannot change, a device of another OS, and a second open order
// for the same device and rule.
func (db *DB) ApproveRemediation(ctx context.Context, tenantID uuid.UUID, actor, ruleID, action, reason string, deviceIDs []uuid.UUID, value int) ([]Remediation, error) {
	c, ok := baseline.Lookup(ruleID)
	if !ok {
		return nil, baselineErr("unknown rule %q", ruleID)
	}
	switch action {
	case protocol.BaselineRemediate:
		if !c.Remediable {
			return nil, baselineErr("%s has no remediation: %s", c.ID, c.NoRemediation)
		}
	case protocol.BaselineRollback:
		if !c.RollBack {
			return nil, baselineErr("%s cannot be rolled back", c.ID)
		}
	default:
		return nil, baselineErr("action must be remediate or rollback")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 500 {
		return nil, baselineErr("a reason of 1 to 500 characters is required")
	}
	if len(deviceIDs) == 0 || len(deviceIDs) > 500 {
		return nil, baselineErr("name 1 to 500 devices")
	}
	value = c.ValueFor(value)
	var out []Remediation
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, dev := range deviceIDs {
			var osName string
			if err := tx.QueryRow(ctx, `select os from devices where id = $1`, dev).Scan(&osName); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return baselineErr("device %s not found", dev)
				}
				return err
			}
			if OSFamily(osName) != c.OS {
				return baselineErr("device %s runs %s; %s is a %s rule", dev, OSFamily(osName), c.ID, c.OS)
			}
			var open int
			if err := tx.QueryRow(ctx, `select count(*) from config_remediations where device_id = $1 and rule_id = $2 and state = 'approved'`,
				dev, c.ID).Scan(&open); err != nil {
				return err
			}
			if open > 0 {
				return baselineErr("device %s already has an approved change for %s waiting to run", dev, c.ID)
			}
			var rollsBack *uuid.UUID
			if action == protocol.BaselineRollback {
				var prior uuid.UUID
				err := tx.QueryRow(ctx, `select id from config_remediations
					where device_id = $1 and rule_id = $2 and action = 'remediate' and state = 'applied'
					  and not exists (select 1 from config_remediations r2 where r2.rolls_back = config_remediations.id
					                  and r2.state in ('approved', 'rolled_back'))
					order by done_at desc limit 1`, dev, c.ID).Scan(&prior)
				if errors.Is(err, pgx.ErrNoRows) {
					return baselineErr("device %s has no applied remediation of %s to roll back", dev, c.ID)
				}
				if err != nil {
					return err
				}
				rollsBack = &prior
			}
			id := NewID()
			if _, err := tx.Exec(ctx, `insert into config_remediations (id, tenant_id, device_id, rule_id, action, value, approved_by, reason, rolls_back)
				values ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, tenantID, dev, c.ID, action, value, actor, reason, rollsBack); err != nil {
				return err
			}
			r, err := scanBaselineRemediation(tx.QueryRow(ctx, `select `+baselineRemediationCols+baselineRemediationFrom+` where r.id = $1`, id))
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return nil
	})
	return out, err
}

const baselineRemediationCols = `r.id, r.device_id, coalesce(d.hostname, ''), r.rule_id, r.action, r.value, r.state, r.approved_by,
	r.approved_at, r.reason, r.rolls_back, r.detail, r.previous, r.done_at`
const baselineRemediationFrom = ` from config_remediations r left join devices d on d.tenant_id = r.tenant_id and d.id = r.device_id`

func scanBaselineRemediation(sc interface{ Scan(...any) error }) (Remediation, error) {
	var r Remediation
	err := sc.Scan(&r.ID, &r.DeviceID, &r.Hostname, &r.RuleID, &r.Action, &r.Value, &r.State, &r.ApprovedBy,
		&r.ApprovedAt, &r.Reason, &r.RollsBack, &r.Detail, &r.Previous, &r.DoneAt)
	return r, err
}

// ListRemediations returns the latest remediations, newest first.
func (db *DB) ListRemediations(ctx context.Context, tenantID uuid.UUID, limit int) ([]Remediation, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	out := []Remediation{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+baselineRemediationCols+baselineRemediationFrom+` order by r.approved_at desc limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanBaselineRemediation(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// BaselineDeviceResult is one rule on one device.
type BaselineDeviceResult struct {
	DeviceID    uuid.UUID `json:"device_id"`
	Hostname    string    `json:"hostname"`
	OS          string    `json:"os"`
	RuleID      string    `json:"rule_id"`
	Status      string    `json:"status"`
	Observed    string    `json:"observed,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
	StatusSince time.Time `json:"status_since"`
}

// BaselineRuleSummary is one rule across the fleet.
type BaselineRuleSummary struct {
	RuleID        string `json:"rule_id"`
	Title         string `json:"title"`
	OS            string `json:"os"`
	Pass          int    `json:"pass"`
	Fail          int    `json:"fail"`
	Error         int    `json:"error"`
	NotApplicable int    `json:"not_applicable"`
	Remediable    bool   `json:"remediable"`
}

// BaselineCompliance is the console's view: every device's result per rule
// and a summary per rule. Only rules some enabled baseline still holds are
// counted; a result for a rule no baseline asks for any more is history.
type BaselineCompliance struct {
	Results []BaselineDeviceResult `json:"results"`
	Rules   []BaselineRuleSummary  `json:"rules"`
	// Devices is how many devices reported, Compliant how many pass every
	// rule they evaluated.
	Devices   int `json:"devices"`
	Compliant int `json:"compliant"`
}

// BaselineComplianceView reads the latest results.
func (db *DB) BaselineComplianceView(ctx context.Context, tenantID uuid.UUID) (BaselineCompliance, error) {
	out := BaselineCompliance{Results: []BaselineDeviceResult{}, Rules: []BaselineRuleSummary{}}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		active := map[string]bool{}
		brows, err := tx.Query(ctx, `select rules from config_baselines where enabled`)
		if err != nil {
			return err
		}
		for brows.Next() {
			var raw []byte
			if err := brows.Scan(&raw); err != nil {
				brows.Close()
				return err
			}
			var rs []baseline.Rule
			_ = json.Unmarshal(raw, &rs)
			for _, r := range rs {
				active[r.ID] = true
			}
		}
		brows.Close()
		if err := brows.Err(); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select r.device_id, coalesce(d.hostname, ''), coalesce(d.os, ''), r.rule_id, r.status,
				r.observed, r.checked_at, r.status_since
			from config_baseline_results r join devices d on d.tenant_id = r.tenant_id and d.id = r.device_id
			where d.retired_at is null
			order by d.hostname, r.rule_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		sums := map[string]*BaselineRuleSummary{}
		failing := map[uuid.UUID]bool{}
		devices := map[uuid.UUID]bool{}
		for rows.Next() {
			var r BaselineDeviceResult
			if err := rows.Scan(&r.DeviceID, &r.Hostname, &r.OS, &r.RuleID, &r.Status, &r.Observed, &r.CheckedAt, &r.StatusSince); err != nil {
				return err
			}
			if !active[r.RuleID] {
				continue
			}
			r.OS = OSFamily(r.OS)
			out.Results = append(out.Results, r)
			devices[r.DeviceID] = true
			c, _ := baseline.Lookup(r.RuleID)
			s := sums[r.RuleID]
			if s == nil {
				s = &BaselineRuleSummary{RuleID: r.RuleID, Title: c.Title, OS: c.OS, Remediable: c.Remediable}
				sums[r.RuleID] = s
			}
			switch r.Status {
			case protocol.BaselinePass:
				s.Pass++
			case protocol.BaselineFail:
				s.Fail++
				failing[r.DeviceID] = true
			case protocol.BaselineError:
				s.Error++
				failing[r.DeviceID] = true
			default:
				s.NotApplicable++
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, s := range sums {
			out.Rules = append(out.Rules, *s)
		}
		sort.Slice(out.Rules, func(i, j int) bool {
			if out.Rules[i].Fail != out.Rules[j].Fail {
				return out.Rules[i].Fail > out.Rules[j].Fail
			}
			return out.Rules[i].RuleID < out.Rules[j].RuleID
		})
		out.Devices = len(devices)
		out.Compliant = len(devices) - len(failing)
		return nil
	})
	return out, err
}

// BaselineDrift is one change of a rule's result on a device.
type BaselineDrift struct {
	DeviceID   uuid.UUID `json:"device_id"`
	Hostname   string    `json:"hostname"`
	RuleID     string    `json:"rule_id"`
	FromStatus string    `json:"from_status"`
	ToStatus   string    `json:"to_status"`
	Observed   string    `json:"observed,omitempty"`
	At         time.Time `json:"at"`
}

// ListBaselineDrift returns the latest drift, newest first.
func (db *DB) ListBaselineDrift(ctx context.Context, tenantID uuid.UUID, limit int) ([]BaselineDrift, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	out := []BaselineDrift{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select x.device_id, coalesce(d.hostname, ''), x.rule_id, x.from_status, x.to_status, x.observed, x.at
			from config_baseline_drift x left join devices d on d.tenant_id = x.tenant_id and d.id = x.device_id
			order by x.at desc limit $1`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x BaselineDrift
			if err := rows.Scan(&x.DeviceID, &x.Hostname, &x.RuleID, &x.FromStatus, &x.ToStatus, &x.Observed, &x.At); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// WUfBPolicyFor is a Windows device's Windows Update for Business deferral
// for its fleet ring, nil when the tenant has WUfB off or the device is not
// Windows (0510; internal/server/patch/windows_channels.go).
func (db *DB) WUfBPolicyFor(ctx context.Context, tenantID, deviceID uuid.UUID) (*protocol.WUfBPolicy, error) {
	var out *protocol.WUfBPolicy
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var enabled bool
		var rings []byte
		err := tx.QueryRow(ctx, `select wufb_enabled, wufb_rings from patch_windows_channels`).Scan(&enabled, &rings)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !enabled) {
			return nil
		}
		if err != nil {
			return err
		}
		var osName string
		var ring int
		err = tx.QueryRow(ctx, `select os, rollout_ring from devices where id = $1`, deviceID).Scan(&osName, &ring)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if OSFamily(osName) != "windows" {
			return nil
		}
		var rs []struct {
			QualityDays int `json:"quality_days"`
			FeatureDays int `json:"feature_days"`
		}
		if json.Unmarshal(rings, &rs) != nil || ring < 0 || ring >= len(rs) {
			return nil
		}
		names := []string{"pilot", "canary", "early", "broad", "general"}
		name := ""
		if ring < len(names) {
			name = names[ring]
		}
		out = &protocol.WUfBPolicy{Ring: name, QualityDeferralDays: rs[ring].QualityDays, FeatureDeferralDays: rs[ring].FeatureDays}
		return nil
	})
	return out, err
}
