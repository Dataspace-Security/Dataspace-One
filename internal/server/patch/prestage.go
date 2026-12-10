package patch

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Pre-download before approval.
//
// A deployment waits in pending_approval with no targets until enough people
// approve it (approvals.go). With pre-download on (the default, per deployment
// and per tenant), each device its REQUESTED scope covers is a provisional
// target here (patch_prestage), and on its next sync it is sent a signed
// prestage ticket: operation "prestage", the package's hash and size, no
// approval evidence. The agent downloads the payload vendor-first (the server
// still does not host it), checks it against the signed hash and keeps it in
// its staging store as "downloaded, waiting for approval". It installs
// nothing: every install, repair and rollback path of the agent refuses a
// prestage ticket, and the server's install check needs an active
// deployment's target besides.
//
// On approval the approved scope is fixed: those devices' rows become
// "converted" and the ordinary target and install ticket take over; the agent
// re-hashes the payload it already holds instead of downloading it again. A
// device outside the approved scope, and every device of a deployment that is
// rejected, cancelled or superseded (or whose package is withdrawn or blocked,
// or whose pre-download is turned off), is told on its next sync to discard
// the payload (SyncResponse.DiscardPrestage). The agent also drops a
// pre-download whose ticket is older than protocol.PatchPrestageTTL.

// Prestage row states (patch_prestage.state, migration 0632).
const (
	PrestagePending     = "pending"
	PrestageDownloading = "downloading"
	PrestageDownloaded  = "downloaded"
	PrestageFailed      = "failed"
	PrestageConverted   = "converted"
	PrestageDiscarded   = "discarded"
)

// prestageLive are the states in which the device may still hold the payload
// under a prestage ticket.
const prestageLive = `('pending','downloading','downloaded','failed')`

// prestageRefresh: a prestage ticket this close to its expiry is re-issued.
const prestageRefresh = 24 * time.Hour

// maxSyncPrestaged bounds the pre-download reports of one sync.
const maxSyncPrestaged = 500

// Prestage is one device's pre-download of a deployment, as the console shows
// it ("Downloaded, waiting for approval").
type Prestage struct {
	DeploymentID    string `json:"deployment_id"`
	DeploymentName  string `json:"deployment_name"`
	DeploymentState string `json:"deployment_state"`
	PackageID       string `json:"package_id"`
	EndpointID      string `json:"endpoint_id"`
	Hostname        string `json:"hostname"`
	State           string `json:"state"`
	Detail          string `json:"detail"`
	BytesDone       int64  `json:"bytes_done"`
	BytesTotal      int64  `json:"bytes_total"`
	// Sent: the device has been given its prestage ticket.
	Sent      bool   `json:"sent"`
	UpdatedAt string `json:"updated_at"`
}

// preDownloadFor resolves a new deployment's pre-download option: what the
// creator asked for, else the tenant default (on).
func preDownloadFor(ctx context.Context, tx pgx.Tx, want *bool) (bool, error) {
	if want != nil {
		return *want, nil
	}
	ps, err := patchSettingsTx(ctx, tx)
	if err != nil {
		return false, err
	}
	return ps.PreDownload == nil || *ps.PreDownload, nil
}

// prestageWanted: d is waiting for approval with pre-download on, and its
// package has a payload to fetch.
func prestageWanted(d Deployment, p Package) bool {
	op := d.Operation
	if op == "" {
		op = protocol.PatchOpInstall
	}
	return d.State == "pending_approval" && (d.PreDownload == nil || *d.PreDownload) &&
		(op == protocol.PatchOpInstall || op == protocol.PatchOpRepair) &&
		d.PackageID == p.PackageID && p.State == "approved" &&
		p.Kind != manifest.KindNative && p.SHA256 != "" && p.Size > 0
}

// prestageEligible: endpoint e is in d's requested scope, the package applies
// to it and it does not have the package already.
func prestageEligible(ctx context.Context, tx pgx.Tx, d Deployment, p Package, e Endpoint) (bool, error) {
	if e.RetiredAt != "" || ringFor(d.Rings, e.ringGroups(), e.EndpointID) < 0 {
		return false, nil
	}
	if ok, _ := applicable(p, e); !ok {
		return false, nil
	}
	if e.InventoryAt != "" {
		sup, err := supersedingKBs(ctx, tx, p.KB)
		if err != nil {
			return false, err
		}
		facts := osFacts(e.OSVersion, e.Build)
		facts.Arch = e.Arch
		if ok, _, _ := presentOn(e.Inventory, facts, p, sup); ok {
			return false, nil
		}
	}
	return true, nil
}

// seedPrestage records the provisional targets of a deployment that has just
// been created waiting for approval. Devices that join the scope later get a
// row on their first sync (syncPrestage).
func (s *Service) seedPrestage(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d Deployment) error {
	if d.State != "pending_approval" {
		return nil
	}
	p, err := getPackage(ctx, tx, d.PackageID)
	if err != nil {
		return err
	}
	if !prestageWanted(d, p) {
		return nil
	}
	if blocked, err := packageBlocked(ctx, tx, p.PackageID); err != nil || blocked {
		return err
	}
	eps, err := listEndpoints(ctx, tx)
	if err != nil {
		return err
	}
	now := s.nowStr()
	n := 0
	for _, e := range eps {
		ok, err := prestageEligible(ctx, tx, d, p, e)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := insertPrestage(ctx, tx, tenantID, d, e.EndpointID, now); err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return nil
	}
	return s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "deployment.prestage_planned", ObjectType: "deployment",
		ObjectID: d.DeploymentID, PackageID: d.PackageID,
		Details: map[string]any{"devices": n, "note": "devices may download the package before approval; nothing installs until it is approved"}})
}

func insertPrestage(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d Deployment, endpointID, now string) error {
	_, err := tx.Exec(ctx, `
		insert into patch_prestage (tenant_id, deployment_id, endpoint_id, package_id, state, created_at, updated_at)
		values ($1, $2, $3, $4, 'pending', $5, $5)
		on conflict (tenant_id, deployment_id, endpoint_id) do nothing`,
		tenantID, d.DeploymentID, endpointID, d.PackageID, now)
	return err
}

// convertPrestage hands the pre-downloads of devices in the approved scope
// over to their ordinary targets. Called at activation, after fixScope.
func convertPrestage(ctx context.Context, tx pgx.Tx, depID, now string) error {
	_, err := tx.Exec(ctx, `
		update patch_prestage set state = 'converted', updated_at = $2
		where deployment_id = $1 and state in `+prestageLive+`
		  and endpoint_id in (select endpoint_id from patch_deployment_scope where deployment_id = $1 and in_scope)`,
		depID, now)
	return err
}

// syncPrestage is the pre-download half of a device's sync: apply its
// reports, tell it what to discard, and send prestage tickets for the
// deployments waiting for approval that it is in scope of.
func (s *Service) syncPrestage(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, req SyncRequest, resp *SyncResponse) error {
	epID := deviceID.String()
	discard := map[string]bool{}
	addDiscard := func(dep string) {
		if !discard[dep] {
			discard[dep] = true
			resp.DiscardPrestage = append(resp.DiscardPrestage, dep)
		}
	}

	// 1. Reports.
	for i, r := range req.Prestaged {
		if i >= maxSyncPrestaged {
			break
		}
		dep, pkg := truncate(r.DeploymentID, 256), truncate(r.PackageID, 256)
		var state, pkgID string
		err := tx.QueryRow(ctx, `
			select state, package_id from patch_prestage where deployment_id = $1 and endpoint_id = $2 for update`,
			dep, epID).Scan(&state, &pkgID)
		if noRows(err) {
			// Nothing here lets this device hold it: drop it.
			addDiscard(dep)
			continue
		}
		if err != nil {
			return err
		}
		if state == PrestageDiscarded {
			addDiscard(dep)
			continue
		}
		if state == PrestageConverted || (pkg != "" && pkg != pkgID) {
			continue
		}
		to := ""
		switch r.State {
		case protocol.PatchPrestageDownloading:
			to = PrestageDownloading
		case protocol.PatchPrestageDownloaded:
			to = PrestageDownloaded
		case protocol.PatchPrestageFailed:
			to = PrestageFailed
		default:
			continue
		}
		if _, err := tx.Exec(ctx, `
			update patch_prestage set state = $3, detail = $4, bytes_done = $5, bytes_total = $6, updated_at = $7
			where deployment_id = $1 and endpoint_id = $2`,
			dep, epID, to, truncate(r.Detail, maxDetailLen), nonNeg(r.BytesDone), nonNeg(r.BytesTotal), s.nowStr()); err != nil {
			return err
		}
		if to != state && (to == PrestageDownloaded || to == PrestageFailed) {
			if err := s.audit(ctx, tx, tenantID, ev{Actor: "device:" + epID, Action: "target.prestage_" + to, ObjectType: "target",
				ObjectID: dep + "/" + epID, PackageID: pkgID, Failure: to == PrestageFailed,
				Details: map[string]any{"deployment": dep, "device": epID, "detail": truncate(r.Detail, maxDetailLen),
					"bytes": nonNeg(r.BytesTotal)}}); err != nil {
				return err
			}
		}
	}

	// 2. Discards: the deployment is no longer waiting for approval (an
	// approved one already converted the in-scope rows, so what is left is
	// out of scope), or it will not be installed as it stands.
	rows, err := tx.Query(ctx, `
		select p.deployment_id, p.package_id, p.ticket_id <> '', d.state
		from patch_prestage p
		  join patch_deployments d on d.tenant_id = p.tenant_id and d.deployment_id = p.deployment_id
		  join patch_packages k on k.tenant_id = p.tenant_id and k.package_id = p.package_id
		where p.endpoint_id = $1 and p.state in `+prestageLive+`
		  and (d.state <> 'pending_approval' or not d.pre_download or k.state <> 'approved'
		       or exists (select 1 from patch_blocklist b where b.tenant_id = p.tenant_id and b.package_id = p.package_id))
		for update of p`, epID)
	if err != nil {
		return err
	}
	type gone struct {
		dep, pkg, depState string
		sent               bool
	}
	var drop []gone
	for rows.Next() {
		var g gone
		if err := rows.Scan(&g.dep, &g.pkg, &g.sent, &g.depState); err != nil {
			rows.Close()
			return err
		}
		drop = append(drop, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, g := range drop {
		why := "deployment is " + g.depState
		if g.depState == "pending_approval" {
			why = "pre-download withdrawn (package withdrawn or blocked, or pre-download turned off)"
		} else if g.depState == "active" || g.depState == "paused" {
			why = "device is outside the approved scope"
		}
		if _, err := tx.Exec(ctx, `
			update patch_prestage set state = 'discarded', detail = $3, updated_at = $4
			where deployment_id = $1 and endpoint_id = $2`, g.dep, epID, why, s.nowStr()); err != nil {
			return err
		}
		if !g.sent {
			continue
		}
		addDiscard(g.dep)
		if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "target.prestage_discard_sent", ObjectType: "target",
			ObjectID: g.dep + "/" + epID, PackageID: g.pkg,
			Details: map[string]any{"deployment": g.dep, "device": epID, "reason": why}}); err != nil {
			return err
		}
	}

	// 3. Prestage tickets, only to an agent that takes them.
	if !req.PrestageCapable {
		return nil
	}
	return s.issuePrestage(ctx, tx, tenantID, deviceID, resp)
}

// issuePrestage sends this device a prestage ticket for every deployment
// waiting for approval with pre-download on that it is in the requested scope
// of, unless one it holds is still good.
func (s *Service) issuePrestage(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, resp *SyncResponse) error {
	epID := deviceID.String()
	rows, err := tx.Query(ctx, `select `+depCols+` from patch_deployments
		where state = 'pending_approval' and pre_download and operation in ('', 'install', 'repair')
		order by created_at`)
	if err != nil {
		return err
	}
	var deps []Deployment
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			rows.Close()
			return err
		}
		deps = append(deps, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(deps) == 0 {
		return err
	}
	eps, err := listEndpointsWhere(ctx, tx, "e.endpoint_id = $1", epID)
	if err != nil || len(eps) == 0 {
		return err
	}
	e := eps[0]
	now := s.now().UTC()
	for _, d := range deps {
		p, err := getPackage(ctx, tx, d.PackageID)
		if err != nil {
			return err
		}
		if !prestageWanted(d, p) {
			continue
		}
		if blocked, err := packageBlocked(ctx, tx, p.PackageID); err != nil {
			return err
		} else if blocked {
			continue
		}
		var state, ticketID, notAfter string
		err = tx.QueryRow(ctx, `
			select state, ticket_id, ticket_not_after from patch_prestage
			where deployment_id = $1 and endpoint_id = $2 for update`, d.DeploymentID, epID).Scan(&state, &ticketID, &notAfter)
		switch {
		case noRows(err):
			ok, eerr := prestageEligible(ctx, tx, d, p, e)
			if eerr != nil {
				return eerr
			}
			if !ok {
				continue
			}
			if err := insertPrestage(ctx, tx, tenantID, d, epID, s.nowStr()); err != nil {
				return err
			}
			state = PrestagePending
		case err != nil:
			return err
		}
		if state == PrestageConverted || state == PrestageDiscarded {
			continue
		}
		if ticketID != "" {
			if na, perr := time.Parse(time.RFC3339, notAfter); perr == nil && na.After(now.Add(prestageRefresh)) {
				continue // the one it holds is still good
			}
		}
		st, err := s.prestageTicketFor(ctx, tx, tenantID, deviceID, d, p)
		if err != nil {
			// Fail-safe: no ticket is better than a wrong one. Say why.
			resp.Reject["prestage:"+d.DeploymentID] = err.Error()
			continue
		}
		id, na := ticketMeta(st)
		if _, err := tx.Exec(ctx, `
			update patch_prestage set ticket_id = $3, ticket_not_after = $4, updated_at = $5
			where deployment_id = $1 and endpoint_id = $2`, d.DeploymentID, epID, id, na, s.nowStr()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:scheduler", Action: "target.prestage_sent", ObjectType: "target",
			ObjectID: d.DeploymentID + "/" + epID, PackageID: d.PackageID,
			Details: map[string]any{"deployment": d.DeploymentID, "device": epID, "ticket_id": id, "not_after": na,
				"note": "download only; install needs approval"}}); err != nil {
			return err
		}
		resp.Prestage = append(resp.Prestage, st)
	}
	return nil
}

// prestageTicketFor mints the prestage ticket for one device, under the same
// bandwidth caps an install ticket gets.
func (s *Service) prestageTicketFor(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, d Deployment, p Package) (protocol.SignedPatchTicket, error) {
	d.BandwidthKbps = effectiveBandwidthTx(ctx, tx, tenantID, "", d.BandwidthKbps)
	sg := s.activeSigner()
	if sg == nil {
		return protocol.SignedPatchTicket{}, errNoTicketSigner
	}
	keyID := manifest.KeyID(sg.Public)
	t, err := buildPrestageTicket(s.now(), tenantID, deviceID, d, p, keyID)
	if err != nil {
		return protocol.SignedPatchTicket{}, err
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return protocol.SignedPatchTicket{}, fmt.Errorf("patch: marshal prestage ticket: %w", err)
	}
	return protocol.SignedPatchTicket{Ticket: raw, Signature: sg.Sign(raw), KeyID: keyID}, nil
}

// buildPrestageTicket assembles a prestage (download-only) ticket. Pure, so
// its rules are unit-testable: only for a deployment waiting for approval
// with pre-download on, an approved package with a payload, and an install or
// repair. It carries no approval evidence, and the agent never installs from
// it.
func buildPrestageTicket(now time.Time, tenantID, deviceID uuid.UUID, d Deployment, p Package, keyID string) (protocol.PatchTicket, error) {
	if d.State != "pending_approval" {
		return protocol.PatchTicket{}, errf(ErrForbidden, "deployment %s is %s; a prestage ticket is only for a deployment waiting for approval", d.DeploymentID, d.State)
	}
	if !prestageWanted(d, p) {
		return protocol.PatchTicket{}, errf(ErrForbidden, "deployment %s does not take a pre-download", d.DeploymentID)
	}
	pkgJSON, err := json.Marshal(manifestPackage(p))
	if err != nil {
		return protocol.PatchTicket{}, err
	}
	now = now.UTC()
	return protocol.PatchTicket{
		V:            protocol.PatchTicketVersion,
		TicketID:     uuid.NewString(),
		TenantID:     tenantID.String(),
		DeviceID:     deviceID.String(),
		DeploymentID: d.DeploymentID,
		PackageID:    p.PackageID,
		Kind:         p.Kind,
		Operation:    protocol.PatchOpPrestage,
		SHA256:       p.SHA256,
		Size:         p.Size,
		FileName:     p.FileName,
		Package:      pkgJSON,
		Policy:       protocol.DeliveryPolicy{BandwidthKbps: d.BandwidthKbps, PolicyRev: d.PolicyRev},
		IssuedAt:     now,
		NotAfter:     now.Add(protocol.PatchPrestageTTL),
		KeyID:        keyID,
	}, nil
}

// prestageAuthorized reports whether this device may download the package of
// a deployment waiting for approval: it holds a live prestage for it.
func prestageAuthorized(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, deploymentID, packageID string) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `
		select exists (
			select 1 from patch_prestage p
			  join patch_deployments d on d.tenant_id = p.tenant_id and d.deployment_id = p.deployment_id
			where p.deployment_id = $1 and p.endpoint_id = $2 and p.package_id = $3
			  and p.state in `+prestageLive+` and p.ticket_id <> ''
			  and d.state = 'pending_approval' and d.pre_download
			  and not exists (select 1 from patch_blocklist b where b.tenant_id = p.tenant_id and b.package_id = p.package_id))`,
		deploymentID, deviceID.String(), packageID).Scan(&ok)
	return ok, err
}

func queryPrestage(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]Prestage, error) {
	rows, err := tx.Query(ctx, `
		select p.deployment_id, d.name, d.state, p.package_id, p.endpoint_id, coalesce(e.hostname, ''),
		       p.state, p.detail, p.bytes_done, p.bytes_total, p.ticket_id <> '', p.updated_at
		from patch_prestage p
		  join patch_deployments d on d.tenant_id = p.tenant_id and d.deployment_id = p.deployment_id
		  left join patch_endpoints e on e.tenant_id = p.tenant_id and e.endpoint_id = p.endpoint_id
		where `+where+` order by e.hostname, p.endpoint_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Prestage{}
	for rows.Next() {
		var r Prestage
		if err := rows.Scan(&r.DeploymentID, &r.DeploymentName, &r.DeploymentState, &r.PackageID, &r.EndpointID, &r.Hostname,
			&r.State, &r.Detail, &r.BytesDone, &r.BytesTotal, &r.Sent, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeploymentPrestage lists the per-device pre-downloads of one deployment.
func (s *Service) DeploymentPrestage(ctx context.Context, tenantID uuid.UUID, deploymentID string) ([]Prestage, error) {
	var out []Prestage
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = queryPrestage(ctx, tx, `p.deployment_id = $1`, deploymentID)
		return err
	})
	return out, err
}

// DevicePrestage lists one device's pre-downloads of deployments still waiting
// for approval.
func (s *Service) DevicePrestage(ctx context.Context, tenantID uuid.UUID, endpointID string) ([]Prestage, error) {
	var out []Prestage
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = queryPrestage(ctx, tx, `p.endpoint_id = $1 and d.state = 'pending_approval' and p.state in `+prestageLive, endpointID)
		return err
	})
	return out, err
}

// fillPrestageCounts sets how many devices of a deployment waiting for
// approval have downloaded the payload already, out of how many may.
func fillPrestageCounts(ctx context.Context, tx pgx.Tx, d *Deployment) error {
	if d.State != "pending_approval" {
		return nil
	}
	return tx.QueryRow(ctx, `
		select count(*) filter (where state = 'downloaded'), count(*) filter (where state in `+prestageLive+`)
		from patch_prestage where deployment_id = $1`, d.DeploymentID).Scan(&d.PrestageDownloaded, &d.PrestageTotal)
}
