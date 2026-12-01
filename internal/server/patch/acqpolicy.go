package patch

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acqpolicy"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AcqPolicyPending is a pending auto-download policy change awaiting second admin approval.
type AcqPolicyPending struct {
	ID          uuid.UUID        `json:"id"`
	BaseVersion int              `json:"base_version"`
	Policy      acqpolicy.Policy `json:"policy"`
	SHA256      string           `json:"sha256"`
	Reason      string           `json:"reason,omitempty"`
	ProposedBy  string           `json:"proposed_by"`
	ProposedAt  time.Time        `json:"proposed_at"`
	State       string           `json:"state"`
	DecidedBy   string           `json:"decided_by,omitempty"`
	DecidedAt   *time.Time       `json:"decided_at,omitempty"`
}

// AcqPolicyState is the response returned by GET /api/v1/admin/patch/acquisition-policy.
type AcqPolicyState struct {
	File               acqpolicy.File    `json:"file"`
	RunNowRequestedAt  string            `json:"run_now_requested_at,omitempty"`
	RunNowRequestedBy  string            `json:"run_now_requested_by,omitempty"`
	Pending            *AcqPolicyPending `json:"pending,omitempty"`
	PolicySigningKeyID string            `json:"policy_signing_key_id,omitempty"`
	RequiresApproval   bool              `json:"requires_approval"`
	// OutboundEnabled is true only when this process is allowed to fetch
	// from Microsoft and winget (DLP_PATCH_ACQUIRE=1). The console uses it
	// so Run now does not look like a download that will not happen.
	OutboundEnabled bool `json:"outbound_enabled"`
}

// GetAcquisitionPolicy returns the tenant's active auto-download policy and any pending proposal.
func (s *Service) GetAcquisitionPolicy(ctx context.Context, tenantID uuid.UUID) (AcqPolicyState, error) {
	var out AcqPolicyState
	out.File = acqpolicy.File{
		Format:  acqpolicy.Format,
		Version: acqpolicy.Version,
		Policy: acqpolicy.Policy{
			Windows: []acqpolicy.Windows{},
			Apps:    []acqpolicy.App{},
			Sources: []acqpolicy.Source{},
		},
	}
	if s.signer != nil {
		out.PolicySigningKeyID = manifest.KeyID(s.signer.Public)
	}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var ver int
		var polJSON []byte
		var sha, editedBy, editedAt, runAt, runBy string
		var sigJSON []byte
		rowErr := tx.QueryRow(ctx, `
			select version, policy, sha256, edited_by, edited_at, signature,
				run_now_requested_at, run_now_requested_by
			from patch_acq_policies where tenant_id = $1`, tenantID).
			Scan(&ver, &polJSON, &sha, &editedBy, &editedAt, &sigJSON, &runAt, &runBy)
		if rowErr != nil && !errors.Is(rowErr, pgx.ErrNoRows) {
			return rowErr
		}
		if rowErr == nil {
			var p acqpolicy.Policy
			if err := json.Unmarshal(polJSON, &p); err == nil {
				out.File.Policy = p
			}
			out.File.PolicyVersion = ver
			out.File.SHA256 = sha
			out.File.EditedBy = editedBy
			out.File.EditedAt = editedAt
			if len(sigJSON) > 0 && string(sigJSON) != "null" {
				var sig acqpolicy.Signature
				if err := json.Unmarshal(sigJSON, &sig); err == nil {
					out.File.Signature = &sig
				}
			}
			out.RunNowRequestedAt = runAt
			out.RunNowRequestedBy = runBy
		}

		var pend AcqPolicyPending
		var pJSON []byte
		err := tx.QueryRow(ctx, `
			select id, base_version, policy, sha256, reason, proposed_by, proposed_at, state, decided_by, decided_at
			from patch_acq_policy_pending
			where tenant_id = $1 and state = 'pending'
			order by proposed_at desc limit 1`, tenantID).
			Scan(&pend.ID, &pend.BaseVersion, &pJSON, &pend.SHA256, &pend.Reason,
				&pend.ProposedBy, &pend.ProposedAt, &pend.State, &pend.DecidedBy, &pend.DecidedAt)
		if err == nil {
			_ = json.Unmarshal(pJSON, &pend.Policy)
			out.Pending = &pend
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return nil
	})
	out.OutboundEnabled = os.Getenv("DLP_PATCH_ACQUIRE") == "1"
	return out, err
}

// SetAcquisitionPolicy saves or proposes an auto-download policy update.
// Adding or altering download sources requires two-person approval when twoPerson is true.
func (s *Service) SetAcquisitionPolicy(ctx context.Context, tenantID uuid.UUID, actor, reason string, pol acqpolicy.Policy, twoPerson bool) (AcqPolicyState, error) {
	if err := pol.Normalize(); err != nil {
		return AcqPolicyState{}, errf(ErrInvalid, "%v", err)
	}
	sha := acqpolicy.Hash(pol)
	polBytes, err := json.Marshal(pol)
	if err != nil {
		return AcqPolicyState{}, err
	}

	cur, err := s.GetAcquisitionPolicy(ctx, tenantID)
	if err != nil {
		return AcqPolicyState{}, err
	}
	changes := acqpolicy.SourceChanges(cur.File.Policy, pol)

	now := s.now().UTC()
	nowStr := now.Format(time.RFC3339)

	// The caller does not get to turn the two-person rule off. Once a policy
	// exists, a change to where packages are downloaded from waits for a
	// second person. twoPerson is ignored; it used to come from the request.
	if len(changes) > 0 && cur.File.PolicyVersion > 0 {
		pid := store.NewID()
		if err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `
				insert into patch_acq_policy_pending
					(id, tenant_id, base_version, policy, sha256, reason, proposed_by, proposed_at, state)
				values ($1,$2,$3,$4,$5,$6,$7,$8,'pending')`,
				pid, tenantID, cur.File.PolicyVersion, polBytes, sha, reason, actor, now); err != nil {
				return err
			}
			return s.audit(ctx, tx, tenantID, ev{
				Actor:      actor,
				Action:     "patch.acq_policy.propose",
				ObjectType: "patch_acq_policy",
				ObjectID:   pid.String(),
				Details:    map[string]any{"source_changes": changes, "reason": reason},
			})
		}); err != nil {
			return AcqPolicyState{}, err
		}
		st, err := s.GetAcquisitionPolicy(ctx, tenantID)
		st.RequiresApproval = true
		return st, err
	}

	nextVer := cur.File.PolicyVersion + 1
	file := acqpolicy.File{
		Format:        acqpolicy.Format,
		Version:       acqpolicy.Version,
		PolicyVersion: nextVer,
		EditedBy:      actor,
		EditedAt:      nowStr,
		SHA256:        sha,
		Policy:        pol,
	}
	if sig := s.signAcqPolicyFile(&file); sig != nil {
		file.Signature = sig
	}
	sigBytes, _ := json.Marshal(file.Signature)

	if err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into patch_acq_policies
				(tenant_id, version, policy, sha256, edited_by, edited_at, signature, updated_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8)
			on conflict (tenant_id) do update set
				version = $2, policy = $3, sha256 = $4, edited_by = $5,
				edited_at = $6, signature = $7, updated_at = $8`,
			tenantID, nextVer, polBytes, sha, actor, nowStr, sigBytes, now); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor:      actor,
			Action:     "patch.acq_policy.update",
			ObjectType: "patch_acq_policy",
			ObjectID:   fmt.Sprintf("v%d", nextVer),
			Details:    map[string]any{"version": nextVer, "sha256": sha},
		})
	}); err != nil {
		return AcqPolicyState{}, err
	}
	return s.GetAcquisitionPolicy(ctx, tenantID)
}

func (s *Service) signAcqPolicyFile(f *acqpolicy.File) *acqpolicy.Signature {
	s.signerMu.RLock()
	sk := s.signer
	s.signerMu.RUnlock()
	if sk == nil {
		return nil
	}
	sig := sk.Sign(f.SigningPayload())
	keyID := manifest.KeyID(ed25519.PublicKey(sk.Public))
	return &acqpolicy.Signature{
		Alg:   acqpolicy.SignatureAlg,
		KeyID: keyID,
		Value: base64.StdEncoding.EncodeToString(sig),
	}
}

// ApproveAcquisitionPolicy approves a pending source change from a distinct admin.
func (s *Service) ApproveAcquisitionPolicy(ctx context.Context, tenantID, pendingID uuid.UUID, approver string) (AcqPolicyState, error) {
	now := s.now().UTC()
	nowStr := now.Format(time.RFC3339)

	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var pJSON []byte
		var sha, proposedBy, state string
		if err := tx.QueryRow(ctx, `
			select policy, sha256, proposed_by, state
			from patch_acq_policy_pending
			where tenant_id = $1 and id = $2 for update`,
			tenantID, pendingID).Scan(&pJSON, &sha, &proposedBy, &state); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if state != "pending" {
			return errf(ErrConflict, "pending policy %s is already %s", pendingID, state)
		}
		if strings.EqualFold(strings.TrimSpace(proposedBy), strings.TrimSpace(approver)) {
			return errf(ErrForbidden, "a second administrator must approve source changes")
		}
		var ver int
		_ = tx.QueryRow(ctx, `select coalesce((select version from patch_acq_policies where tenant_id = $1), 0)`, tenantID).Scan(&ver)
		nextVer := ver + 1

		var pol acqpolicy.Policy
		_ = json.Unmarshal(pJSON, &pol)
		file := acqpolicy.File{
			Format: acqpolicy.Format, Version: acqpolicy.Version,
			PolicyVersion: nextVer, EditedBy: approver, EditedAt: nowStr, SHA256: sha, Policy: pol,
		}
		if sig := s.signAcqPolicyFile(&file); sig != nil {
			file.Signature = sig
		}
		sigBytes, _ := json.Marshal(file.Signature)

		if _, err := tx.Exec(ctx, `
			insert into patch_acq_policies
				(tenant_id, version, policy, sha256, edited_by, edited_at, signature, updated_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8)
			on conflict (tenant_id) do update set
				version = $2, policy = $3, sha256 = $4, edited_by = $5,
				edited_at = $6, signature = $7, updated_at = $8`,
			tenantID, nextVer, pJSON, sha, approver, nowStr, sigBytes, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			update patch_acq_policy_pending set state = 'approved', decided_by = $3, decided_at = $4
			where tenant_id = $1 and id = $2`, tenantID, pendingID, approver, now); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor:      approver,
			Action:     "patch.acq_policy.approve",
			ObjectType: "patch_acq_policy",
			ObjectID:   pendingID.String(),
			Details:    map[string]any{"version": nextVer, "proposed_by": proposedBy},
		})
	})
	if err != nil {
		return AcqPolicyState{}, err
	}
	return s.GetAcquisitionPolicy(ctx, tenantID)
}

// RejectAcquisitionPolicy rejects a pending policy change.
func (s *Service) RejectAcquisitionPolicy(ctx context.Context, tenantID, pendingID uuid.UUID, actor, reason string) error {
	now := s.now().UTC()
	return s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update patch_acq_policy_pending set state = 'rejected', decided_by = $3, decided_at = $4
			where tenant_id = $1 and id = $2 and state = 'pending'`, tenantID, pendingID, actor, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "patch.acq_policy.reject", ObjectType: "patch_acq_policy",
			ObjectID: pendingID.String(), Details: map[string]any{"reason": reason},
		})
	})
}

// RequestAcquisitionRunNow marks an immediate acquisition run request and executes pending server-side requests.
func (s *Service) RequestAcquisitionRunNow(ctx context.Context, tenantID uuid.UUID, actor string) (AcqPolicyState, error) {
	now := s.now().UTC()
	nowStr := now.Format(time.RFC3339)
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into patch_acq_policies (tenant_id, version, policy, run_now_requested_at, run_now_requested_by, updated_at)
			values ($1, 1, '{}', $2, $3, $4)
			on conflict (tenant_id) do update set
				run_now_requested_at = $2, run_now_requested_by = $3, updated_at = $4`,
			tenantID, nowStr, actor, now); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "patch.acq_policy.run_now", ObjectType: "patch_acq_policy",
			ObjectID: tenantID.String(),
		})
	})
	if err != nil {
		return AcqPolicyState{}, err
	}
	return s.GetAcquisitionPolicy(ctx, tenantID)
}
