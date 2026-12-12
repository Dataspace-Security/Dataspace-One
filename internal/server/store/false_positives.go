package store

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// EmployeeReport is an employee's "Report as false positive" on the message
// an event showed them: when, and what they wrote, if anything.
type EmployeeReport struct {
	ReportedAt time.Time `json:"reported_at"`
	Comment    string    `json:"comment,omitempty"`
}

// CreateFalsePositiveReport records a device's report about one of its own
// events. One report per event: a second for the same event changes nothing
// and reports duplicate=true. The event need not have been ingested yet.
func (db *DB) CreateFalsePositiveReport(ctx context.Context, tenantID, deviceID uuid.UUID, eventID string,
	policyID *uuid.UUID, comment string, now time.Time) (duplicate bool, err error) {

	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into false_positive_reports (id, tenant_id, device_id, event_id, policy_id, comment, reported_at)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, device_id, event_id) do nothing`,
			uuid.New(), tenantID, deviceID, eventID, policyID, nullable(comment), now)
		if err != nil {
			return err
		}
		duplicate = tag.RowsAffected() == 0
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: create false positive report: %w", err)
	}
	return duplicate, nil
}

// EventKey names one event the way a device does: its own id for it.
type EventKey struct {
	DeviceID uuid.UUID
	EventID  string
}

// EmployeeReportsFor returns the reports made about the given events.
func (db *DB) EmployeeReportsFor(ctx context.Context, tenantID uuid.UUID, keys []EventKey) (map[EventKey]EmployeeReport, error) {
	out := map[EventKey]EmployeeReport{}
	if len(keys) == 0 {
		return out, nil
	}
	devices := make([]uuid.UUID, len(keys))
	events := make([]string, len(keys))
	for i, k := range keys {
		devices[i], events[i] = k.DeviceID, k.EventID
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select f.device_id, f.event_id, f.reported_at, coalesce(f.comment, '')
			from false_positive_reports f
			join unnest($1::uuid[], $2::text[]) as k(device_id, event_id)
			  on k.device_id = f.device_id and k.event_id = f.event_id`, devices, events)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k EventKey
			var r EmployeeReport
			if err := rows.Scan(&k.DeviceID, &k.EventID, &r.ReportedAt, &r.Comment); err != nil {
				return err
			}
			out[k] = r
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: employee reports for events: %w", err)
	}
	return out, nil
}

// IncidentEmployeeReportCounts counts, per incident, the events in it that
// the employee reported as a false positive.
func (db *DB) IncidentEmployeeReportCounts(ctx context.Context, tenantID uuid.UUID, incidentIDs []uuid.UUID) (map[uuid.UUID]int, error) {
	out := map[uuid.UUID]int{}
	if len(incidentIDs) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select e.incident_id, count(*)
			from false_positive_reports f
			join events e on e.tenant_id = f.tenant_id and e.device_id = f.device_id and e.event_id = f.event_id
			where e.incident_id = any($1)
			group by e.incident_id`, incidentIDs)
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
		return nil, fmt.Errorf("store: incident employee report counts: %w", err)
	}
	return out, nil
}

// PolicyEmployeeReports is the tuning signal for one policy: how many of
// its decisions the people it stopped said were wrong.
type PolicyEmployeeReports struct {
	PolicyID   uuid.UUID `json:"policy_id"`
	PolicyName string    `json:"policy_name,omitempty"`
	// EmployeeFPReports is the count of events the employee reported as a
	// false positive in the window.
	EmployeeFPReports int `json:"employee_fp_reports"`
	// WithComment is how many of those came with a comment.
	WithComment    int       `json:"with_comment"`
	LastReportedAt time.Time `json:"last_reported_at"`
}

// EmployeeReportsByPolicy summarises reports made since `since`, per
// deciding policy, most reported first. Reports from an agent that could
// not name a policy are left out: they tune nothing.
func (db *DB) EmployeeReportsByPolicy(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]PolicyEmployeeReports, error) {
	out := []PolicyEmployeeReports{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select f.policy_id, coalesce(p.name, ''), count(*),
			       count(*) filter (where coalesce(f.comment, '') <> ''), max(f.reported_at)
			from false_positive_reports f
			left join policies p on p.id = f.policy_id
			where f.policy_id is not null and f.reported_at >= $1
			group by f.policy_id, p.name
			order by count(*) desc, max(f.reported_at) desc
			limit 200`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r PolicyEmployeeReports
			if err := rows.Scan(&r.PolicyID, &r.PolicyName, &r.EmployeeFPReports, &r.WithComment, &r.LastReportedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: employee reports by policy: %w", err)
	}
	return out, nil
}

// PurgeEmployeeReportsBefore deletes up to limit reports made before cutoff:
// the retention sweep's event window applies to them too, so an employee's
// comment does not outlive the event it was about.
//
// The events purge's guards apply here too (retention.go, "What no purge may
// take"): nothing while the tenant has a legal hold, and never the report on
// an event behind an open incident -- the employee's account of that event is
// part of the case still being worked.
func (db *DB) PurgeEmployeeReportsBefore(ctx context.Context, tenantID uuid.UUID, cutoff time.Time, limit int) (int64, error) {
	var n int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			with doomed as (
				select f.id from false_positive_reports f
				where f.tenant_id = $1 and f.reported_at < $2
				  and `+reportNotHeld+`
				  and not exists (
					-- The event may sit in the live table or in the archive
					-- (0133's archiving drop moved a partition's protected rows
					-- there): the report is about the event, and its protection
					-- is the incident's, which outlives the move.
					select 1 from (
						select e.tenant_id, e.event_id, e.device_id, e.incident_id from events e
						union all
						select e.tenant_id, e.event_id, e.device_id, e.incident_id from events_archive e
					) e
					join incidents i on i.tenant_id = e.tenant_id and i.id = e.incident_id
					where e.tenant_id = f.tenant_id and e.event_id = f.event_id
					  and e.device_id = f.device_id and i.status not in ('resolved', 'closed'))
				order by f.reported_at
				limit $3
				for update of f skip locked
			)
			delete from false_positive_reports where id in (select id from doomed)`,
			tenantID, cutoff, limit)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge employee reports: %w", err)
	}
	return n, nil
}

// FalsePositivesByRing counts, per rollout ring, the false-positive reports
// people made since a release started, from devices in the release's scope
// that have taken it (bundle_version >= version; version 0 counts every
// device in scope). The release page reads it to show how each ring took the
// change.
func (db *DB) FalsePositivesByRing(ctx context.Context, tenantID uuid.UUID, groupID *uuid.UUID, version int64, since time.Time) (map[int16]int, error) {
	out := map[int16]int{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select d.rollout_ring, count(*)
			from false_positive_reports f
			join devices d on d.tenant_id = f.tenant_id and d.id = f.device_id
			where f.reported_at >= $1
			  and d.bundle_version >= $2
			  and `+InRolloutScope("d", "$3")+`
			group by d.rollout_ring`, since, version, groupID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ring int16
			var n int
			if err := rows.Scan(&ring, &n); err != nil {
				return err
			}
			out[ring] = n
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: false positives by ring: %w", err)
	}
	return out, nil
}
