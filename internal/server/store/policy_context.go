package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/risk"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Policy context settings and per-device context facts (0490, PRD 3.2).

// SiteCountry is the country of one site a device record can name.
type SiteCountry struct {
	Name    string `json:"name"`
	Country string `json:"country"`
}

// PolicyContextSettings is the workspace's policy_context_settings row.
type PolicyContextSettings struct {
	Configured       bool                     `json:"configured"`
	BusinessDays     []string                 `json:"business_days"`
	BusinessStart    string                   `json:"business_start"`
	BusinessEnd      string                   `json:"business_end"`
	BusinessTimezone string                   `json:"business_timezone"`
	CorporateSubnets []policy.CorporateSubnet `json:"corporate_subnets"`
	DNSSuffixes      []string                 `json:"dns_suffixes"`
	VPNInterfaces    []string                 `json:"vpn_interfaces"`
	Sites            []SiteCountry            `json:"sites"`
	PatchMaxAgeDays  int                      `json:"patch_max_age_days"`
	UpdatedAt        *time.Time               `json:"updated_at,omitempty"`
}

// DefaultPatchMaxAgeDays is os_patched's window when nothing is configured.
const DefaultPatchMaxAgeDays = 30

// BusinessHours is the bundle form, nil when no working week is set.
func (s PolicyContextSettings) BusinessHours() *policy.BusinessHours {
	if len(s.BusinessDays) == 0 || s.BusinessStart == "" || s.BusinessEnd == "" {
		return nil
	}
	return &policy.BusinessHours{Days: s.BusinessDays, Start: s.BusinessStart, End: s.BusinessEnd,
		Timezone: s.BusinessTimezone}
}

// CorporateNetwork is the bundle form, nil when nothing is configured.
func (s PolicyContextSettings) CorporateNetwork() *policy.CorporateNetwork {
	n := &policy.CorporateNetwork{Subnets: s.CorporateSubnets, DNSSuffixes: s.DNSSuffixes, VPNInterfaces: s.VPNInterfaces}
	if n.Empty() {
		return nil
	}
	return n
}

// CountryOf is a site's country from the site list, "" when not listed.
func (s PolicyContextSettings) CountryOf(site string) string {
	for _, sc := range s.Sites {
		if strings.EqualFold(sc.Name, site) {
			return sc.Country
		}
	}
	return ""
}

func emptyPolicyContext() PolicyContextSettings {
	return PolicyContextSettings{
		BusinessDays: []string{}, CorporateSubnets: []policy.CorporateSubnet{}, DNSSuffixes: []string{},
		VPNInterfaces: []string{}, Sites: []SiteCountry{}, PatchMaxAgeDays: DefaultPatchMaxAgeDays,
	}
}

// PolicyContextSettings reads the workspace's settings; an unconfigured
// workspace gets empty lists and the default patch age.
func (db *DB) PolicyContextSettings(ctx context.Context, tenantID uuid.UUID) (PolicyContextSettings, error) {
	s := emptyPolicyContext()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var subnets, sites []byte
		var at time.Time
		err := tx.QueryRow(ctx, `
			select business_days, business_start, business_end, business_timezone,
			       corporate_subnets, dns_suffixes, vpn_interfaces, sites, patch_max_age_days, updated_at
			from policy_context_settings where tenant_id = $1`, tenantID).Scan(
			&s.BusinessDays, &s.BusinessStart, &s.BusinessEnd, &s.BusinessTimezone,
			&subnets, &s.DNSSuffixes, &s.VPNInterfaces, &sites, &s.PatchMaxAgeDays, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		s.Configured, s.UpdatedAt = true, &at
		if err := json.Unmarshal(subnets, &s.CorporateSubnets); err != nil {
			return fmt.Errorf("corporate subnets: %w", err)
		}
		return json.Unmarshal(sites, &s.Sites)
	})
	if err != nil {
		return PolicyContextSettings{}, fmt.Errorf("store: policy context settings: %w", err)
	}
	if s.CorporateSubnets == nil {
		s.CorporateSubnets = []policy.CorporateSubnet{}
	}
	if s.Sites == nil {
		s.Sites = []SiteCountry{}
	}
	return s, nil
}

// SetPolicyContextSettings replaces the settings. The caller validates.
func (db *DB) SetPolicyContextSettings(ctx context.Context, tenantID uuid.UUID, s PolicyContextSettings, by uuid.UUID) error {
	subnets, err := json.Marshal(orEmpty(s.CorporateSubnets))
	if err != nil {
		return err
	}
	sites, err := json.Marshal(orEmpty(s.Sites))
	if err != nil {
		return err
	}
	if s.PatchMaxAgeDays == 0 {
		s.PatchMaxAgeDays = DefaultPatchMaxAgeDays
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into policy_context_settings (tenant_id, business_days, business_start, business_end,
			    business_timezone, corporate_subnets, dns_suffixes, vpn_interfaces, sites, patch_max_age_days,
			    updated_by, updated_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now())
			on conflict (tenant_id) do update set
			    business_days = excluded.business_days, business_start = excluded.business_start,
			    business_end = excluded.business_end, business_timezone = excluded.business_timezone,
			    corporate_subnets = excluded.corporate_subnets, dns_suffixes = excluded.dns_suffixes,
			    vpn_interfaces = excluded.vpn_interfaces, sites = excluded.sites,
			    patch_max_age_days = excluded.patch_max_age_days,
			    updated_by = excluded.updated_by, updated_at = now()`,
			tenantID, orEmpty(s.BusinessDays), s.BusinessStart, s.BusinessEnd, s.BusinessTimezone,
			subnets, orEmpty(s.DNSSuffixes), orEmpty(s.VPNInterfaces), sites, s.PatchMaxAgeDays, by)
		return err
	})
}

func orEmpty[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

// riskWindow is how far back a user's incidents count towards their band.
const riskWindow = 30 * 24 * time.Hour

// DeviceContext gathers what the server knows about one device for the
// context conditions (protocol.DeviceContext): its site and country, the risk
// band of each user seen on it, and its compliance flags.
//
// Risk: the band of the user's highest-scoring incident first seen in the last
// 30 days and not resolved as a false positive -- the server's existing risk
// scores (internal/server/risk), read rather than recomputed. Only users who
// acted on this device in that window are listed; the rest of the workspace's
// bands are none of this device's business.
//
// Compliance, from facts the server already holds; a check with no fact is
// left out, which the endpoint reads as unknown:
//   - disk_encryption: DiskEncryptionStateTx -- the per-volume encryption
//     report (device_encryption_status, 0562) where the device sent one,
//     else device_facts.disk_encryption;
//   - agent_healthy: the agent's own health report on its last heartbeat --
//     the enforcement shim attached when enforcing, the content pack accepted,
//     the spool not blocked, the control plane's certificate verified;
//   - os_patched: a patch verified or installed on the device (Patcher) within
//     the workspace's patch_max_age_days. Absent for a device Patcher does not
//     manage.
func (db *DB) DeviceContext(ctx context.Context, tenantID, deviceID uuid.UUID, now time.Time) (protocol.DeviceContext, error) {
	settings, err := db.PolicyContextSettings(ctx, tenantID)
	if err != nil {
		return protocol.DeviceContext{}, err
	}
	out := protocol.DeviceContext{ComputedAt: now.UTC(), Compliance: map[string]bool{}}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Site: the device record's (patch_endpoints is where sites live).
		var site string
		err := tx.QueryRow(ctx, `select coalesce((select site from patch_endpoints where endpoint_id = $1
		                          and retired_at = '' limit 1), '')`, deviceID.String()).Scan(&site)
		if err != nil {
			return fmt.Errorf("site: %w", err)
		}
		out.Site, out.Country = site, settings.CountryOf(site)

		// Risk bands of this device's recent users.
		rows, err := tx.Query(ctx, `
			with users as (
				select distinct actor_user from events
				where device_id = $1 and occurred_at > $2 and coalesce(actor_user, '') <> ''
				limit $3
			)
			select u.actor_user, coalesce(max(i.risk_score), 0)::int
			from users u
			left join incidents i on i.user_ref = u.actor_user and i.first_seen > $2
			     and coalesce(i.resolution, '') <> 'false_positive'
			group by u.actor_user`, deviceID, now.Add(-riskWindow), protocol.MaxContextUsers)
		if err != nil {
			return fmt.Errorf("risk: %w", err)
		}
		out.UserRisk = map[string]string{}
		for rows.Next() {
			var user string
			var score int
			if err := rows.Scan(&user, &score); err != nil {
				rows.Close()
				return err
			}
			out.UserRisk[user] = string(risk.BandOf(score))
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		out.RiskKnown = true

		// Disk encryption: the same answer Patcher's encryption compliance
		// gives (DiskEncryptionStateTx), so an "only on encrypted devices"
		// condition and the encryption page never disagree about a device.
		disk, err := DiskEncryptionStateTx(ctx, tx, deviceID)
		if err != nil {
			return fmt.Errorf("disk encryption: %w", err)
		}
		switch disk {
		case protocol.DiskEncryptionOn:
			out.Compliance[policy.ComplianceDiskEncryption] = true
		case protocol.DiskEncryptionOff:
			out.Compliance[policy.ComplianceDiskEncryption] = false
		}

		// Agent health, from the last heartbeat.
		var (
			mode                                       string
			seen                                       *time.Time
			shim, rejected, spoolBlocked, insecure, ok bool
		)
		err = tx.QueryRow(ctx, `
			select mode, last_seen_at, health_shim_healthy, health_content_rejected,
			       health_spool_blocked, health_insecure_transport
			from devices where id = $1`, deviceID).Scan(&mode, &seen, &shim, &rejected, &spoolBlocked, &insecure)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return fmt.Errorf("agent health: %w", err)
		case seen != nil:
			ok = !(mode == "enforce" && !shim) && !rejected && !spoolBlocked && !insecure
			out.Compliance[policy.ComplianceAgentHealthy] = ok
		}

		// Patch age, for devices Patcher manages.
		var managed bool
		var last *time.Time
		err = tx.QueryRow(ctx, `
			select exists (select 1 from patch_endpoints where endpoint_id = $1 and retired_at = ''),
			       (select max(reported_at) from patch_endpoint_history
			        where endpoint_id = $1 and state in ('verified', 'installed'))`,
			deviceID.String()).Scan(&managed, &last)
		if err != nil {
			return fmt.Errorf("patch age: %w", err)
		}
		if managed {
			window := time.Duration(settings.PatchMaxAgeDays) * 24 * time.Hour
			out.Compliance[policy.ComplianceOSPatched] = last != nil && now.Sub(*last) <= window
		}
		return nil
	})
	if err != nil {
		return protocol.DeviceContext{}, fmt.Errorf("store: device context: %w", err)
	}
	if len(out.Compliance) == 0 {
		out.Compliance = nil
	}
	if len(out.UserRisk) == 0 {
		out.UserRisk = nil
	}
	return out, nil
}

// DiskEncryptionStateTx is one device's disk encryption as the server best
// knows it: protocol.DiskEncryptionOn, protocol.DiskEncryptionOff, or "" for
// unknown. The per-volume report Patcher keeps (device_encryption_status,
// 0562) wins where it has an answer -- "partial" (some volume unencrypted)
// is off, because a policy that asks for an encrypted device means every
// disk -- and the heartbeat fact (device_facts) answers otherwise. It is the
// one source both the DLP compliance flag (DeviceContext) and Patcher's
// DeviceEncryptionCompliant read.
func DiskEncryptionStateTx(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (string, error) {
	var state string
	err := tx.QueryRow(ctx, `
		select case
			when st.encrypted = 'on' then 'on'
			when st.encrypted in ('off', 'partial') then 'off'
			when f.disk_encryption = 'on' then 'on'
			when f.disk_encryption = 'off' then 'off'
			else '' end
		from devices d
		left join device_encryption_status st on st.tenant_id = d.tenant_id and st.device_id = d.id
		left join device_facts f on f.device_id = d.id
		where d.id = $1`, deviceID).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return state, err
}
