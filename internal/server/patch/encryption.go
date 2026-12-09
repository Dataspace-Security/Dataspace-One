package patch

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Disk encryption (PRD 41): status, recovery key escrow, a "require
// encryption" policy and, on Windows, remediation after an approval.
//
// # Escrow
//
// The server asks a device (an "encryption" command, step "escrow") to read
// its recovery secrets: BitLocker recovery passwords and their protector ids
// (manage-bde / the BitLocker WMI class), a FileVault personal recovery key
// when fdesetup or the MDM profile lets the agent have it, and the LUKS
// header version and key slots (status only: a LUKS passphrase is never
// readable). The command carries a public key made for this one request;
// the device seals the secrets to it, so they are never in the clear in the
// command result, the database or a log. The server opens them with the
// private half (kept sealed under the key encryption key) and stores each
// secret sealed under the key encryption key.
//
// # Retrieval
//
// Reading a recovery key needs encryption.recovery_key.read (the owner's by
// default, never an elevation's), a reason, and is audited with the reason,
// the protector and who read it.
//
// # Enforcement
//
// When the workspace requires encryption, a device that reports a volume
// not encrypted has the "disk_not_encrypted" compliance gap. On Windows, an
// administrator may ask to turn BitLocker on; a second administrator
// approves; then the server sends two steps: enable_prepare adds a recovery
// password protector and escrows it, and only once that escrow is stored
// here is enable_start sent, which turns BitLocker on with the TPM. A device
// is never encrypted with a key the workspace does not hold.
//
// # DLP
//
// DeviceEncryptionCompliant is the flag source for a DLP device-compliance
// condition ("only on encrypted devices").

// EncryptionPolicy is the workspace's setting.
type EncryptionPolicy struct {
	RequireEncryption bool      `json:"require_encryption"`
	RemediateWindows  bool      `json:"remediate_windows"`
	UpdatedBy         string    `json:"updated_by,omitempty"`
	UpdatedAt         time.Time `json:"updated_at,omitempty"`
}

// GetEncryptionPolicy reads it; no row is the default (nothing required).
func (s *Service) GetEncryptionPolicy(ctx context.Context, tenantID uuid.UUID) (EncryptionPolicy, error) {
	var p EncryptionPolicy
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		p, err = encryptionPolicyTx(ctx, tx)
		return err
	})
	return p, err
}

func encryptionPolicyTx(ctx context.Context, tx pgx.Tx) (EncryptionPolicy, error) {
	var p EncryptionPolicy
	err := tx.QueryRow(ctx, `select require_encryption, remediate_windows, updated_by, updated_at from encryption_policy`).
		Scan(&p.RequireEncryption, &p.RemediateWindows, &p.UpdatedBy, &p.UpdatedAt)
	if noRows(err) {
		return EncryptionPolicy{}, nil
	}
	return p, err
}

// SetEncryptionPolicy changes it, audited.
func (s *Service) SetEncryptionPolicy(ctx context.Context, tenantID uuid.UUID, actor string, p EncryptionPolicy) (EncryptionPolicy, error) {
	var out EncryptionPolicy
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		before, err := encryptionPolicyTx(ctx, tx)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			insert into encryption_policy (tenant_id, require_encryption, remediate_windows, updated_by, updated_at)
			values ($1, $2, $3, $4, now())
			on conflict (tenant_id) do update set require_encryption = excluded.require_encryption,
				remediate_windows = excluded.remediate_windows, updated_by = excluded.updated_by, updated_at = now()
			returning require_encryption, remediate_windows, updated_by, updated_at`,
			tenantID, p.RequireEncryption, p.RemediateWindows, actor).Scan(&out.RequireEncryption, &out.RemediateWindows,
			&out.UpdatedBy, &out.UpdatedAt); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption.policy_updated", ObjectType: "workspace",
			ObjectID: tenantID.String(), Details: map[string]any{
				"require_encryption": out.RequireEncryption, "remediate_windows": out.RemediateWindows,
				"was_required": before.RequireEncryption, "was_remediating": before.RemediateWindows}})
	})
	return out, err
}

// DeviceEncryption is one device's encryption picture for the console.
type DeviceEncryption struct {
	DeviceID   uuid.UUID                   `json:"device_id"`
	Hostname   string                      `json:"hostname"`
	OS         string                      `json:"os"`
	Encrypted  string                      `json:"encrypted"` // on | off | partial | unknown
	Volumes    []protocol.EncryptionVolume `json:"volumes"`
	ReportedAt *time.Time                  `json:"reported_at,omitempty"`
	// Escrowed counts the current (not superseded) escrowed secrets.
	Escrowed int `json:"escrowed"`
	// Gap is set when the workspace requires encryption and this device is
	// not fully encrypted.
	Gap bool `json:"gap"`
	// Pending is an open request on the device (escrow or enable), if any.
	Pending *EncryptionRequest `json:"pending,omitempty"`
}

// EncryptionRequest is one request sent (or waiting) for a device.
type EncryptionRequest struct {
	ID          uuid.UUID  `json:"id"`
	DeviceID    uuid.UUID  `json:"device_id"`
	Kind        string     `json:"kind"`
	Step        string     `json:"step"`
	State       string     `json:"state"`
	Reason      string     `json:"reason"`
	RequestedBy string     `json:"requested_by"`
	ApprovedBy  string     `json:"approved_by,omitempty"`
	Error       string     `json:"error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// ListDeviceEncryption returns every device, with its status and gap.
func (s *Service) ListDeviceEncryption(ctx context.Context, tenantID uuid.UUID) ([]DeviceEncryption, error) {
	out := []DeviceEncryption{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		pol, err := encryptionPolicyTx(ctx, tx)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select d.id, d.hostname, coalesce(d.os, ''),
			       coalesce(st.encrypted, case f.disk_encryption when 'on' then 'on' when 'off' then 'off' else 'unknown' end),
			       coalesce(st.volumes, '[]'::jsonb), st.reported_at,
			       (select count(*) from encryption_escrow x where x.device_id = d.id and x.superseded_at is null)
			from devices d
			left join device_encryption_status st on st.device_id = d.id
			left join device_facts f on f.device_id = d.id
			order by d.hostname, d.id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x DeviceEncryption
			var vols []byte
			if err := rows.Scan(&x.DeviceID, &x.Hostname, &x.OS, &x.Encrypted, &vols, &x.ReportedAt, &x.Escrowed); err != nil {
				return err
			}
			_ = json.Unmarshal(vols, &x.Volumes)
			if x.Volumes == nil {
				x.Volumes = []protocol.EncryptionVolume{}
			}
			x.Gap = pol.RequireEncryption && x.Encrypted != "on"
			out = append(out, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		reqs, err := openEncryptionRequestsTx(ctx, tx)
		if err != nil {
			return err
		}
		for i := range out {
			if r, ok := reqs[out[i].DeviceID]; ok {
				out[i].Pending = &r
			}
		}
		return nil
	})
	return out, err
}

const encReqCols = `id, device_id, kind, step, state, reason, requested_by, approved_by, error, created_at, completed_at`

func scanEncReq(sc interface{ Scan(...any) error }) (EncryptionRequest, error) {
	var r EncryptionRequest
	err := sc.Scan(&r.ID, &r.DeviceID, &r.Kind, &r.Step, &r.State, &r.Reason, &r.RequestedBy, &r.ApprovedBy,
		&r.Error, &r.CreatedAt, &r.CompletedAt)
	return r, err
}

func openEncryptionRequestsTx(ctx context.Context, tx pgx.Tx) (map[uuid.UUID]EncryptionRequest, error) {
	rows, err := tx.Query(ctx, `select `+encReqCols+` from encryption_requests
		where state in ('awaiting_approval', 'sent') order by created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]EncryptionRequest{}
	for rows.Next() {
		r, err := scanEncReq(rows)
		if err != nil {
			return nil, err
		}
		out[r.DeviceID] = r
	}
	return out, rows.Err()
}

// ListEncryptionRequests returns the latest requests, newest first.
func (s *Service) ListEncryptionRequests(ctx context.Context, tenantID uuid.UUID) ([]EncryptionRequest, error) {
	out := []EncryptionRequest{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+encReqCols+` from encryption_requests order by created_at desc limit 200`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanEncReq(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// DeviceEncryptionCompliant is the DLP flag source: whether the device's
// disks are encrypted. known is false when the device never said.
func (s *Service) DeviceEncryptionCompliant(ctx context.Context, tenantID, deviceID uuid.UUID) (compliant, known bool, err error) {
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var state string
		e := tx.QueryRow(ctx, `
			select coalesce(st.encrypted, case f.disk_encryption when 'on' then 'on' when 'off' then 'off' else 'unknown' end)
			from devices d
			left join device_encryption_status st on st.device_id = d.id
			left join device_facts f on f.device_id = d.id
			where d.id = $1`, deviceID).Scan(&state)
		if noRows(e) {
			return nil
		}
		if e != nil {
			return e
		}
		known = state != "unknown"
		compliant = state == "on"
		return nil
	})
	return compliant, known, err
}

// newEncryptionCommand makes the request key, seals its private half and
// queues the command. The request row is the caller's.
func (s *Service) newEncryptionCommand(ctx context.Context, tx pgx.Tx, tenantID, deviceID, reqID uuid.UUID, step, protector string) (uuid.UUID, []byte, error) {
	p := protocol.EncryptionPayload{RequestID: reqID.String(), Step: step, ProtectorID: protector}
	var sealedKey []byte
	if step != protocol.EncryptionEnableStart {
		pub, priv, err := protocol.NewSealKey()
		if err != nil {
			return uuid.Nil, nil, err
		}
		if sealedKey, err = s.sealer.Seal(ctx, append(append([]byte{}, pub...), priv...)); err != nil {
			return uuid.Nil, nil, err
		}
		p.PublicKey = pub
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return uuid.Nil, nil, err
	}
	cmdID, err := insertCommandTx(ctx, tx, tenantID, deviceID, protocol.CommandKindEncryption, payload)
	return cmdID, sealedKey, err
}

func (s *Service) needSealer() error {
	if s.sealer == nil {
		return errf(ErrConflict, "this server has no key encryption key, so a recovery key could not be kept sealed")
	}
	return nil
}

// RequestEscrow asks a device to read and escrow its recovery keys.
func (s *Service) RequestEscrow(ctx context.Context, tenantID uuid.UUID, actor string, deviceID uuid.UUID, reason string) (EncryptionRequest, error) {
	if err := requireReason(reason); err != nil {
		return EncryptionRequest{}, err
	}
	if err := s.needSealer(); err != nil {
		return EncryptionRequest{}, err
	}
	var out EncryptionRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := requireDeviceTx(ctx, tx, deviceID); err != nil {
			return err
		}
		id := store.NewID()
		cmdID, sealedKey, err := s.newEncryptionCommand(ctx, tx, tenantID, deviceID, id, protocol.EncryptionEscrow, "")
		if err != nil {
			return err
		}
		out, err = scanEncReq(tx.QueryRow(ctx, `
			insert into encryption_requests (id, tenant_id, device_id, kind, step, state, command_id, sealed_key, reason, requested_by)
			values ($1,$2,$3,'escrow','escrow','sent',$4,$5,$6,$7) returning `+encReqCols,
			id, tenantID, deviceID, cmdID, sealedKey, truncate(strings.TrimSpace(reason), 500), actor))
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption.escrow_requested", ObjectType: "device",
			ObjectID: deviceID.String(), Details: map[string]any{"request_id": id.String(), "reason": out.Reason}})
	})
	if err == nil && s.notify != nil {
		s.notify(tenantID, deviceID)
	}
	return out, err
}

func requireDeviceTx(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) error {
	var exists bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from devices where id = $1)`, deviceID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errf(ErrNotFound, "device %s", deviceID)
	}
	return nil
}

// RequestEnable asks to turn BitLocker on for a Windows device with the
// gap. It waits for a second administrator (ApproveEnable).
func (s *Service) RequestEnable(ctx context.Context, tenantID uuid.UUID, actor string, deviceID uuid.UUID, reason string) (EncryptionRequest, error) {
	if err := requireReason(reason); err != nil {
		return EncryptionRequest{}, err
	}
	if err := s.needSealer(); err != nil {
		return EncryptionRequest{}, err
	}
	var out EncryptionRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		pol, err := encryptionPolicyTx(ctx, tx)
		if err != nil {
			return err
		}
		if !pol.RequireEncryption || !pol.RemediateWindows {
			return errf(ErrConflict, "the workspace's encryption policy does not allow turning BitLocker on from here")
		}
		var osName string
		if err := tx.QueryRow(ctx, `select coalesce(os, '') from devices where id = $1`, deviceID).Scan(&osName); noRows(err) {
			return errf(ErrNotFound, "device %s", deviceID)
		} else if err != nil {
			return err
		}
		if !strings.Contains(strings.ToLower(osName), "windows") {
			return errf(ErrInvalid, "encryption can only be turned on from here for Windows devices (BitLocker)")
		}
		var open int
		if err := tx.QueryRow(ctx, `select count(*) from encryption_requests where device_id = $1 and kind = 'enable'
			and state in ('awaiting_approval', 'sent')`, deviceID).Scan(&open); err != nil {
			return err
		}
		if open > 0 {
			return errf(ErrConflict, "a request to turn encryption on is already open for this device")
		}
		id := store.NewID()
		out, err = scanEncReq(tx.QueryRow(ctx, `
			insert into encryption_requests (id, tenant_id, device_id, kind, state, reason, requested_by)
			values ($1,$2,$3,'enable','awaiting_approval',$4,$5) returning `+encReqCols,
			id, tenantID, deviceID, truncate(strings.TrimSpace(reason), 500), actor))
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption.enable_requested", ObjectType: "device",
			ObjectID: deviceID.String(), Details: map[string]any{"request_id": id.String(), "reason": out.Reason}})
	})
	return out, err
}

// DecideEnable approves or rejects a request. The approver must not be the
// requester. Approval sends the first step: add a recovery protector and
// escrow it.
func (s *Service) DecideEnable(ctx context.Context, tenantID uuid.UUID, actor string, reqID uuid.UUID, approve bool, reason string) (EncryptionRequest, error) {
	if err := requireReason(reason); err != nil {
		return EncryptionRequest{}, err
	}
	var out EncryptionRequest
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := scanEncReq(tx.QueryRow(ctx, `select `+encReqCols+` from encryption_requests where id = $1 for update`, reqID))
		if noRows(err) {
			return errf(ErrNotFound, "encryption request %s", reqID)
		}
		if err != nil {
			return err
		}
		if r.Kind != "enable" || r.State != "awaiting_approval" {
			return errf(ErrConflict, "this request is not waiting for approval")
		}
		if strings.EqualFold(r.RequestedBy, actor) {
			return errf(ErrForbidden, "the person who asked cannot approve their own request")
		}
		if !approve {
			out, err = scanEncReq(tx.QueryRow(ctx, `update encryption_requests set state = 'rejected', approved_by = $2,
				error = $3, completed_at = now() where id = $1 returning `+encReqCols, reqID, actor, truncate(reason, 500)))
			if err != nil {
				return err
			}
			return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption.enable_rejected", ObjectType: "device",
				ObjectID: r.DeviceID.String(), Details: map[string]any{"request_id": reqID.String(), "reason": reason}})
		}
		if err := s.needSealer(); err != nil {
			return err
		}
		cmdID, sealedKey, err := s.newEncryptionCommand(ctx, tx, tenantID, r.DeviceID, reqID, protocol.EncryptionEnablePrepare, "")
		if err != nil {
			return err
		}
		out, err = scanEncReq(tx.QueryRow(ctx, `update encryption_requests set state = 'sent', step = 'enable_prepare',
			approved_by = $2, command_id = $3, sealed_key = $4 where id = $1 returning `+encReqCols, reqID, actor, cmdID, sealedKey))
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption.enable_approved", ObjectType: "device",
			ObjectID: r.DeviceID.String(), Details: map[string]any{"request_id": reqID.String(), "requested_by": r.RequestedBy, "reason": reason}})
	})
	if err == nil && approve && s.notify != nil {
		s.notify(tenantID, out.DeviceID)
	}
	return out, err
}

// maxSecrets bounds one answer.
const maxSecrets = 32

// settleEncryption handles the answer to an encryption command. It reports
// whether a follow-up command was queued (enable_start).
func (s *Service) settleEncryption(ctx context.Context, tx pgx.Tx, tenantID, deviceID, commandID uuid.UUID, res protocol.CommandResult) (bool, error) {
	var r EncryptionRequest
	var sealedKey []byte
	err := tx.QueryRow(ctx, `select `+encReqCols+`, sealed_key from encryption_requests
		where command_id = $1 and device_id = $2 and state = 'sent' for update`, commandID, deviceID).Scan(
		&r.ID, &r.DeviceID, &r.Kind, &r.Step, &r.State, &r.Reason, &r.RequestedBy, &r.ApprovedBy, &r.Error, &r.CreatedAt,
		&r.CompletedAt, &sealedKey)
	if noRows(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	actor := "device:" + deviceID.String()
	fail := func(msg string) (bool, error) {
		if _, err := tx.Exec(ctx, `update encryption_requests set state = 'failed', error = $2, completed_at = now() where id = $1`,
			r.ID, truncate(msg, 500)); err != nil {
			return false, err
		}
		return false, s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption." + r.Step + "_failed", ObjectType: "device",
			ObjectID: deviceID.String(), Failure: true, Details: map[string]any{"request_id": r.ID.String(), "error": truncate(msg, 500)}})
	}
	if res.Error != "" {
		return fail(res.Error)
	}
	var out protocol.EncryptionResult
	if err := json.Unmarshal(res.Result, &out); err != nil {
		return fail("the device's answer could not be read")
	}
	if err := storeEncryptionStatus(ctx, tx, tenantID, deviceID, out); err != nil {
		return false, err
	}
	switch r.Step {
	case protocol.EncryptionEscrow, protocol.EncryptionEnablePrepare:
		n, protector, err := s.storeSecrets(ctx, tx, tenantID, deviceID, sealedKey, out.Sealed)
		if err != nil {
			return fail(err.Error())
		}
		if r.Step == protocol.EncryptionEnablePrepare {
			if protector == "" {
				return fail("the device did not escrow a recovery password, so encryption was not turned on")
			}
			// The key is here: only now may the device encrypt.
			cmdID, _, err := s.newEncryptionCommand(ctx, tx, tenantID, deviceID, r.ID, protocol.EncryptionEnableStart, protector)
			if err != nil {
				return false, err
			}
			if _, err := tx.Exec(ctx, `update encryption_requests set step = 'enable_start', command_id = $2, protector_id = $3,
				sealed_key = null where id = $1`, r.ID, cmdID, protector); err != nil {
				return false, err
			}
			return true, s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption.enable_prepared", ObjectType: "device",
				ObjectID: deviceID.String(), Details: map[string]any{"request_id": r.ID.String(), "protector_id": protector, "escrowed": n}})
		}
		if _, err := tx.Exec(ctx, `update encryption_requests set state = 'done', completed_at = now(), sealed_key = null,
			error = $2 where id = $1`, r.ID, truncate(out.Note, 500)); err != nil {
			return false, err
		}
		return false, s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption.escrowed", ObjectType: "device",
			ObjectID: deviceID.String(), Details: map[string]any{"request_id": r.ID.String(), "escrowed": n, "note": truncate(out.Note, 500)}})
	case protocol.EncryptionEnableStart:
		if !out.Started {
			return fail(firstNonEmpty(out.Note, "the device did not start encryption"))
		}
		if _, err := tx.Exec(ctx, `update encryption_requests set state = 'done', completed_at = now() where id = $1`, r.ID); err != nil {
			return false, err
		}
		return false, s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption.enabled", ObjectType: "device",
			ObjectID: deviceID.String(), Details: map[string]any{"request_id": r.ID.String()}})
	}
	return false, nil
}

func storeEncryptionStatus(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, out protocol.EncryptionResult) error {
	if len(out.Volumes) > 64 {
		out.Volumes = out.Volumes[:64]
	}
	state := summariseEncryption(out.Volumes)
	_, err := tx.Exec(ctx, `
		insert into device_encryption_status (tenant_id, device_id, platform, encrypted, volumes, reported_at)
		values ($1, $2, $3, $4, $5, now())
		on conflict (tenant_id, device_id) do update set platform = excluded.platform, encrypted = excluded.encrypted,
			volumes = excluded.volumes, reported_at = now()`,
		tenantID, deviceID, truncate(out.Platform, 32), state, mustJSON(out.Volumes))
	return err
}

// summariseEncryption is the device's single answer: on when every volume
// is encrypted, off when none is, partial in between, unknown when it said
// nothing it could read.
func summariseEncryption(vols []protocol.EncryptionVolume) string {
	on, off := 0, 0
	for _, v := range vols {
		switch v.Encrypted {
		case protocol.DiskEncryptionOn:
			on++
		case protocol.DiskEncryptionOff:
			off++
		}
	}
	switch {
	case on > 0 && off == 0:
		return "on"
	case off > 0 && on == 0:
		return "off"
	case on > 0 && off > 0:
		return "partial"
	}
	return "unknown"
}

// storeSecrets opens the device's sealed box with the request key and keeps
// each secret sealed under the key encryption key. It returns how many it
// stored and the first BitLocker recovery protector among them.
func (s *Service) storeSecrets(ctx context.Context, tx pgx.Tx, tenantID, deviceID uuid.UUID, sealedKey, sealed []byte) (int, string, error) {
	if len(sealed) == 0 {
		return 0, "", nil
	}
	if s.sealer == nil || len(sealedKey) == 0 {
		return 0, "", errf(ErrConflict, "the request key is not available")
	}
	keys, err := s.sealer.Open(ctx, sealedKey)
	if err != nil || len(keys) != 64 {
		return 0, "", errf(ErrConflict, "the request key could not be opened")
	}
	plain, err := protocol.OpenSealed(keys[:32], keys[32:], sealed)
	if err != nil {
		return 0, "", errf(ErrInvalid, "the device's sealed answer does not open with the request key")
	}
	var secrets []protocol.EncryptionSecret
	if err := json.Unmarshal(plain, &secrets); err != nil {
		return 0, "", errf(ErrInvalid, "the device's sealed answer could not be read")
	}
	n, firstBL := 0, ""
	for _, sec := range secrets {
		if n == maxSecrets {
			break
		}
		if (sec.Kind != "bitlocker" && sec.Kind != "filevault") || strings.TrimSpace(sec.Secret) == "" || len(sec.Secret) > 512 {
			continue
		}
		box, err := s.sealer.Seal(ctx, []byte(sec.Secret))
		if err != nil {
			return n, firstBL, err
		}
		vol, prot := truncate(sec.Volume, 64), truncate(sec.ProtectorID, 128)
		if _, err := tx.Exec(ctx, `update encryption_escrow set superseded_at = now()
			where device_id = $1 and kind = $2 and volume = $3 and protector_id = $4 and superseded_at is null`,
			deviceID, sec.Kind, vol, prot); err != nil {
			return n, firstBL, err
		}
		if _, err := tx.Exec(ctx, `insert into encryption_escrow (id, tenant_id, device_id, kind, volume, protector_id, sealed_secret)
			values ($1,$2,$3,$4,$5,$6,$7)`, store.NewID(), tenantID, deviceID, sec.Kind, vol, prot, box); err != nil {
			return n, firstBL, err
		}
		if sec.Kind == "bitlocker" && firstBL == "" {
			firstBL = prot
		}
		n++
	}
	return n, firstBL, nil
}

// EscrowedKey is one escrowed secret's metadata.
type EscrowedKey struct {
	ID          uuid.UUID  `json:"id"`
	Kind        string     `json:"kind"`
	Volume      string     `json:"volume"`
	ProtectorID string     `json:"protector_id"`
	EscrowedAt  time.Time  `json:"escrowed_at"`
	LastReadAt  *time.Time `json:"last_read_at,omitempty"`
	LastReadBy  string     `json:"last_read_by,omitempty"`
	// Secret is filled only by ReadRecoveryKey.
	Secret string `json:"secret,omitempty"`
}

// ListEscrowedKeys returns what is escrowed for a device, without secrets.
func (s *Service) ListEscrowedKeys(ctx context.Context, tenantID, deviceID uuid.UUID) ([]EscrowedKey, error) {
	out := []EscrowedKey{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id, kind, volume, protector_id, escrowed_at, last_read_at, last_read_by
			from encryption_escrow where device_id = $1 and superseded_at is null order by escrowed_at desc`, deviceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k EscrowedKey
			if err := rows.Scan(&k.ID, &k.Kind, &k.Volume, &k.ProtectorID, &k.EscrowedAt, &k.LastReadAt, &k.LastReadBy); err != nil {
				return err
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

// ReadRecoveryKey opens one escrowed secret. The caller has checked
// encryption.recovery_key.read; this audits the read with the reason.
func (s *Service) ReadRecoveryKey(ctx context.Context, tenantID uuid.UUID, actor string, deviceID, keyID uuid.UUID, reason string) (EscrowedKey, error) {
	if err := requireReason(reason); err != nil {
		return EscrowedKey{}, err
	}
	if err := s.needSealer(); err != nil {
		return EscrowedKey{}, err
	}
	var k EscrowedKey
	var box []byte
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `update encryption_escrow set last_read_at = now(), last_read_by = $3
			where id = $1 and device_id = $2
			returning id, kind, volume, protector_id, escrowed_at, last_read_at, last_read_by, sealed_secret`,
			keyID, deviceID, actor).Scan(&k.ID, &k.Kind, &k.Volume, &k.ProtectorID, &k.EscrowedAt, &k.LastReadAt, &k.LastReadBy, &box)
		if noRows(err) {
			return errf(ErrNotFound, "recovery key %s", keyID)
		}
		if err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "encryption.recovery_key_read", ObjectType: "device",
			ObjectID: deviceID.String(), Details: map[string]any{"key_id": keyID.String(), "kind": k.Kind, "volume": k.Volume,
				"protector_id": k.ProtectorID, "reason": strings.TrimSpace(reason)}})
	})
	if err != nil {
		return EscrowedKey{}, err
	}
	plain, err := s.sealer.Open(ctx, box)
	if err != nil {
		return EscrowedKey{}, errf(ErrConflict, "the escrowed key could not be opened")
	}
	k.Secret = string(plain)
	return k, nil
}
