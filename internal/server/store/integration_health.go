package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Integration health (PRD 20): every integration a workspace has connected,
// with its last success and last failure, read from the columns each
// integration already keeps. One query over all of them, so the page cannot
// miss one that a table holds.
//
// Where a table records a failure's text but not its time (the *_source
// connectors keep last_error and last_read_at only), the failure time is
// left empty and the row is still shown as failing: a stale "when" is worse
// than none.

// IntegrationHealth is one integration's standing.
type IntegrationHealth struct {
	Category    string     `json:"category"`
	Name        string     `json:"name"`
	Enabled     bool       `json:"enabled"`
	LastOKAt    *time.Time `json:"last_ok_at,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	// State is ok (the last outcome was a success), failing (the last
	// outcome was a failure), idle (never run) or disabled.
	State string `json:"state"`
	// Link is the console page that manages it.
	Link string `json:"link"`
}

const integrationHealthSQL = `
select 'SIEM', name, enabled, last_ok_at, last_error_at, coalesce(last_error, ''), '/siem' from siem_destinations
union all
select 'Ticketing', name, enabled, last_ok_at, last_error_at, coalesce(last_error, ''), '/ticketing' from ticketing_destinations
union all
select 'Notification route', kind || ': ' || left(destination, 60), enabled,
       case when not failing then last_delivery_at end, last_error_at, coalesce(last_error, ''), '/notifications'
from notification_routes
union all
select 'Webhook', left(url, 80), enabled,
       case when last_status between 200 and 299 then last_delivery_at end,
       case when failing or (last_status is not null and last_status not between 200 and 299) then last_delivery_at end,
       case when failing then 'last delivery answered ' || coalesce(last_status::text, 'nothing') else '' end,
       '/developers'
from webhook_endpoints
union all
select 'MDM', kind, true, last_read_at, null, last_error, '/settings/mdm' from mdm_connection
union all
select 'Image source', kind, true, last_read_at, null, last_error, '/settings/images' from image_source
union all
select 'Cloud source', kind, true, last_read_at, null, last_error, '/settings/cloud' from cloud_source
union all
select 'HR leavers', 'hr', true, last_read_at, null, last_error, '/settings/leavers' from hr_source
union all
select 'Secret names', 'secrets', true, last_read_at, null, last_error, '/settings/secrets' from secret_source
union all
select 'Indexed repositories', 'indexed', true, last_read_at, null, last_error, '/settings/indexed' from indexed_source
union all
select 'Vector stores', 'vectors', true, last_read_at, null, last_error, '/settings/vectors' from vector_source
union all
select 'SaaS locations', 'saas', true, last_read_at, null, last_error, '/settings/saas' from saas_source
union all
select 'Discovery source', kind, true, last_read_at, null, last_error, '/devices/coverage' from discovery_sources
union all
select 'LDAP sign-in', url, enabled, last_ok_at, last_error_at, last_error, '/settings/sign-in' from tenant_ldap_signin
union all
select 'Event stream', name || ' (' || mode || ')', enabled, last_ok_at, last_error_at, last_error, '/settings/integrations' from stream_consumers
union all
-- Connected tools (0580): EDR, hypervisors (vCenter, Proxmox, Hyper-V, which
-- infrastructure patching also reads) and Zabbix. A pending connection that
-- has never been read is idle; the time of the last failure is not kept.
select case when kind in ('mde', 'crowdstrike', 'sentinelone') then 'EDR'
            when kind = 'zabbix' then 'Monitoring' else 'Virtualization' end,
       name || ' (' || kind || ')', enabled, last_success_at,
       case when health = 'failing' then coalesce(last_sync_at, last_test_at) end,
       case when health = 'failing' then coalesce(last_error, '') else '' end, '/integrations/tools'
from tool_connections
union all
-- Cloud and database connectors (0500).
select 'Cloud connector', name || ' (' || kind || ')', enabled, last_success_at,
       case when coalesce(last_error, '') <> '' then last_sync_at end, coalesce(last_error, ''), '/settings/connectors'
from cloud_connectors
union all
select 'Scheduled report', name, true, case when coalesce(last_error, '') = '' then last_run_at end,
       case when coalesce(last_error, '') <> '' then last_run_at end, coalesce(last_error, ''), '/report-packs'
from report_pack_schedules
order by 1, 2`

// ListIntegrationHealth reads every integration's standing.
func (db *DB) ListIntegrationHealth(ctx context.Context, tenantID uuid.UUID) ([]IntegrationHealth, error) {
	out := []IntegrationHealth{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, integrationHealthSQL)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var h IntegrationHealth
			if err := rows.Scan(&h.Category, &h.Name, &h.Enabled, &h.LastOKAt, &h.LastErrorAt, &h.LastError, &h.Link); err != nil {
				return err
			}
			h.State = integrationState(h)
			out = append(out, h)
		}
		return rows.Err()
	})
	return out, err
}

func integrationState(h IntegrationHealth) string {
	switch {
	case !h.Enabled:
		return "disabled"
	case h.LastError != "" && (h.LastErrorAt == nil || h.LastOKAt == nil || h.LastErrorAt.After(*h.LastOKAt)):
		return "failing"
	case h.LastErrorAt != nil && (h.LastOKAt == nil || h.LastErrorAt.After(*h.LastOKAt)):
		return "failing"
	case h.LastOKAt != nil:
		return "ok"
	}
	return "idle"
}
