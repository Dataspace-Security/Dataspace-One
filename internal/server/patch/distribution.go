package patch

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Distribution (PRD 35): Wake-on-LAN through a device on the same subnet,
// and the nearest download source remembered per site.
//
// # Wake-on-LAN
//
// A sleeping machine cannot be reached from the server, and a magic packet
// does not cross a router. So the server picks an awake device on the same
// IPv4 network as the sleeping one, from the interfaces devices report on
// their patch sync, and asks it (a wake_on_lan command) to broadcast the
// packet there. The addresses in the command come only from this table: a
// console user names a device, never a hardware address, so no agent is
// ever asked to wake a machine that is not one of the workspace's own. The
// waker checks the broadcast address is its own network's before sending.
//
// # Nearest source
//
// Each device measures its download sources (the site's relays and peers,
// the site mirror, and the vendor's address) with a small timed range
// request, keeps the fastest per site, and reports it on its sync. The
// server keeps the latest per site and passes it in each grant as a hint
// for a device that has not measured yet. The grant itself does not change:
// it stays vendor-first (the approved vendor address, never this server's
// object store), and the hint only orders the sources the device already
// had.

// maxNICs bounds what one sync may report.
const maxNICs = 16

// wakerFresh is how recently a device must have checked in to be asked to
// wake another: an agent that has not been seen for longer is probably
// asleep itself.
const wakerFresh = 15 * time.Minute

// cleanNIC returns the stored form of a reported interface, or false.
func cleanNIC(n protocol.PatchNIC) (mac, cidr string, ok bool) {
	mac = protocol.NormalizeMAC(n.MAC)
	if mac == "" || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
		return "", "", false
	}
	ip, network, err := net.ParseCIDR(strings.TrimSpace(n.CIDR))
	if err != nil || ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return mac, "", true // the address alone is still worth keeping
	}
	return mac, network.String(), true
}

// recordDistribution stores the device's interfaces and its source
// measurement from one sync.
func (s *Service) recordDistribution(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, req SyncRequest) error {
	epID := deviceID.String()
	if len(req.NICs) > 0 {
		if _, err := tx.Exec(ctx, `delete from patch_endpoint_nics where endpoint_id = $1`, epID); err != nil {
			return err
		}
		for i, n := range req.NICs {
			if i == maxNICs {
				break
			}
			mac, cidr, ok := cleanNIC(n)
			if !ok {
				continue
			}
			if _, err := tx.Exec(ctx, `
				insert into patch_endpoint_nics (tenant_id, endpoint_id, mac, cidr, updated_at)
				values ($1, $2, $3, $4, now())
				on conflict (tenant_id, endpoint_id, mac) do update set cidr = excluded.cidr, updated_at = now()`,
				tenantID, epID, mac, cidr); err != nil {
				return err
			}
		}
	}
	if m := req.Source; m != nil {
		switch m.Source {
		case protocol.SourceRelay, protocol.SourcePeer, protocol.SourceMirror, protocol.SourceVendor, protocol.SourceCentral:
		default:
			return nil // an unknown source is ignored, not an error
		}
		ref := truncate(m.Ref, 64)
		if (m.Source == protocol.SourceRelay || m.Source == protocol.SourcePeer) && uuidOrEmpty(ref) == "" {
			return nil
		}
		// The latest measurement for the site wins when it is as good or
		// better, or when the one on file is a day old: a site changes
		// (a relay goes away), and a slow device should not flip it back.
		_, err := tx.Exec(ctx, `
			insert into patch_site_sources (tenant_id, site, source, source_ref, latency_ms, kbps, measured_by, measured_at)
			select $1, e.site, $2, $3, $4, $5, $6, now() from patch_endpoints e
			where e.endpoint_id = $6 and e.site <> ''
			on conflict (tenant_id, site) do update set source = excluded.source, source_ref = excluded.source_ref,
				latency_ms = excluded.latency_ms, kbps = excluded.kbps, measured_by = excluded.measured_by,
				measured_at = excluded.measured_at
			where excluded.kbps >= patch_site_sources.kbps
			   or (patch_site_sources.source = excluded.source and patch_site_sources.source_ref = excluded.source_ref)
			   or patch_site_sources.measured_at < now() - interval '24 hours'`,
			tenantID, m.Source, ref, max(0, min(m.LatencyMS, 600000)), max(0, min(m.Kbps, 100_000_000)), epID)
		return err
	}
	return nil
}

func uuidOrEmpty(s string) string {
	if id, err := uuid.Parse(s); err == nil {
		return id.String()
	}
	return ""
}

// sitePreferredSource is the device's site and the source last measured
// nearest there, as the grant names it.
func sitePreferredSource(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (site, preferred string) {
	var src, ref string
	err := tx.QueryRow(ctx, `
		select e.site, coalesce(ss.source, ''), coalesce(ss.source_ref, '')
		from patch_endpoints e
		left join patch_site_sources ss on ss.tenant_id = e.tenant_id and ss.site = e.site
		where e.endpoint_id = $1`, deviceID.String()).Scan(&site, &src, &ref)
	if err != nil {
		return "", ""
	}
	preferred = src
	if ref != "" && src != "" {
		preferred = src + ":" + ref
	}
	return site, preferred
}

// SiteSource is one site's remembered nearest source.
type SiteSource struct {
	Site       string    `json:"site"`
	Source     string    `json:"source"`
	SourceRef  string    `json:"source_ref,omitempty"`
	LatencyMS  int       `json:"latency_ms"`
	Kbps       int       `json:"kbps"`
	MeasuredBy string    `json:"measured_by"`
	MeasuredAt time.Time `json:"measured_at"`
}

// ListSiteSources returns every site's nearest source.
func (s *Service) ListSiteSources(ctx context.Context, tenantID uuid.UUID) ([]SiteSource, error) {
	out := []SiteSource{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select site, source, source_ref, latency_ms, kbps, measured_by, measured_at
			from patch_site_sources order by site`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x SiteSource
			if err := rows.Scan(&x.Site, &x.Source, &x.SourceRef, &x.LatencyMS, &x.Kbps, &x.MeasuredBy, &x.MeasuredAt); err != nil {
				return err
			}
			out = append(out, x)
		}
		return rows.Err()
	})
	return out, err
}

// WakeRequest is one wake: what was sent and through which device.
type WakeRequest struct {
	ID           uuid.UUID  `json:"id"`
	TargetDevice uuid.UUID  `json:"target_device"`
	WakerDevice  uuid.UUID  `json:"waker_device"`
	MACs         []string   `json:"macs"`
	Broadcast    string     `json:"broadcast"`
	State        string     `json:"state"`
	Error        string     `json:"error,omitempty"`
	RequestedBy  string     `json:"requested_by"`
	CreatedAt    time.Time  `json:"created_at"`
	CompletedAt  *time.Time `json:"completed_at,omitempty"`
}

// WakeDevice asks an awake device on the same network to wake target. The
// hardware addresses are the target's own, as it reported them; nothing in
// the request can name another.
func (s *Service) WakeDevice(ctx context.Context, tenantID uuid.UUID, actor string, target uuid.UUID, reason string) (WakeRequest, error) {
	if err := requireReason(reason); err != nil {
		return WakeRequest{}, err
	}
	var out WakeRequest
	var waker uuid.UUID
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select mac, cidr from patch_endpoint_nics where endpoint_id = $1 order by mac`, target.String())
		if err != nil {
			return err
		}
		byNet := map[string][]string{}
		var nets []string
		for rows.Next() {
			var mac, cidr string
			if err := rows.Scan(&mac, &cidr); err != nil {
				rows.Close()
				return err
			}
			if cidr == "" {
				continue
			}
			if _, ok := byNet[cidr]; !ok {
				nets = append(nets, cidr)
			}
			byNet[cidr] = append(byNet[cidr], mac)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(nets) == 0 {
			return errf(ErrInvalid, "this device has not reported a network address yet; it is reported on the agent's next patch check-in")
		}
		var cidr string
		for _, n := range nets {
			err := tx.QueryRow(ctx, `
				select d.id from patch_endpoint_nics n
				join devices d on d.id::text = n.endpoint_id
				join patch_endpoints e on e.endpoint_id = n.endpoint_id
				where n.cidr = $1 and n.endpoint_id <> $2 and e.retired_at = ''
				  and d.last_seen_at > $3
				order by d.last_seen_at desc limit 1`, n, target.String(), s.now().Add(-wakerFresh)).Scan(&waker)
			if err == nil {
				cidr = n
				break
			}
			if !noRows(err) {
				return err
			}
		}
		if cidr == "" {
			return errf(ErrConflict, "no device on the same network as this one has checked in within %s, so nothing can wake it", wakerFresh)
		}
		bcast, err := protocol.DirectedBroadcast(cidr)
		if err != nil {
			return errf(ErrInvalid, "%s", err.Error())
		}
		macs := byNet[cidr]
		if len(macs) > protocol.MaxWakeMACs {
			macs = macs[:protocol.MaxWakeMACs]
		}
		payload, err := json.Marshal(protocol.WakeOnLANPayload{MACs: macs, Broadcast: bcast, Port: 9})
		if err != nil {
			return err
		}
		cmdID, err := insertCommandTx(ctx, tx, tenantID, waker, protocol.CommandKindWakeOnLAN, payload)
		if err != nil {
			return err
		}
		id := store.NewID()
		reason = truncate(strings.TrimSpace(reason), 500)
		if err := tx.QueryRow(ctx, `
			insert into patch_wake_requests (id, tenant_id, target_device, waker_device, command_id, macs, broadcast, reason, requested_by)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9) returning created_at`,
			id, tenantID, target, waker, cmdID, mustJSON(macs), bcast, reason, actor).Scan(&out.CreatedAt); err != nil {
			return err
		}
		out = WakeRequest{ID: id, TargetDevice: target, WakerDevice: waker, MACs: macs, Broadcast: bcast,
			State: "sent", RequestedBy: actor, CreatedAt: out.CreatedAt}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.wake_sent", ObjectType: "device", ObjectID: target.String(),
			Details: map[string]any{"waker": waker.String(), "macs": macs, "broadcast": bcast, "reason": reason, "command_id": cmdID.String()}})
	})
	if err != nil {
		return WakeRequest{}, err
	}
	if s.notify != nil {
		s.notify(tenantID, waker)
	}
	return out, nil
}

// ListWakeRequests returns the latest wakes, newest first.
func (s *Service) ListWakeRequests(ctx context.Context, tenantID uuid.UUID, target *uuid.UUID) ([]WakeRequest, error) {
	out := []WakeRequest{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := `select id, target_device, waker_device, macs, broadcast, state, error, requested_by, created_at, completed_at
			from patch_wake_requests`
		args := []any{}
		if target != nil {
			q += ` where target_device = $1`
			args = append(args, *target)
		}
		rows, err := tx.Query(ctx, q+` order by created_at desc limit 100`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var w WakeRequest
			var macs []byte
			if err := rows.Scan(&w.ID, &w.TargetDevice, &w.WakerDevice, &macs, &w.Broadcast, &w.State, &w.Error,
				&w.RequestedBy, &w.CreatedAt, &w.CompletedAt); err != nil {
				return err
			}
			_ = json.Unmarshal(macs, &w.MACs)
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}

// settleWake records the waker's answer, when commandID was a wake.
func (s *Service) settleWake(ctx context.Context, tx pgx.Tx, tenantID, deviceID, commandID uuid.UUID, res protocol.CommandResult) (bool, error) {
	var id, target uuid.UUID
	err := tx.QueryRow(ctx, `select id, target_device from patch_wake_requests
		where command_id = $1 and waker_device = $2 and state = 'sent' for update`, commandID, deviceID).Scan(&id, &target)
	if noRows(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	state := "done"
	if res.Error != "" {
		state = "failed"
	}
	if _, err := tx.Exec(ctx, `update patch_wake_requests set state = $2, error = $3, completed_at = now() where id = $1`,
		id, state, truncate(res.Error, 500)); err != nil {
		return true, err
	}
	return true, s.audit(ctx, tx, tenantID, ev{Actor: "device:" + deviceID.String(), Action: "patch.wake_" + state,
		ObjectType: "device", ObjectID: target.String(), Failure: state == "failed",
		Details: map[string]any{"waker": deviceID.String(), "error": truncate(res.Error, 500)}})
}
