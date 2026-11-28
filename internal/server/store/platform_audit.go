package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The platform audit trail: a single deployment-wide, hash-chained,
// append-only record of every superadmin act. See 0073_platform_audit.sql for
// why this is distinct from the per-tenant chain in audit.go -- a superadmin
// act is a platform act, and attributing it to a tenant principal or splicing
// it into a tenant's own evidence chain would break separation of duty.
//
// The hashing discipline is the same one audit.go uses (length-prefixed
// fields over the predecessor's row_hash, reusing canonicalJSON and
// genesisHash), so the platform log is itself tamper-evident. The one chain is
// global, so it is serialised with a single transaction-scoped advisory lock
// over a constant key rather than a per-tenant one.

// platformAuditLockKey is the constant advisory-lock key that serialises
// appends to the single global platform chain. Any fixed value works; this is
// a crc-free, human-recognisable constant distinct from any tenant id (which
// audit.go locks by its uuid string).
const platformAuditLockKey int64 = 0x504C4154464F524D // "PLATFORM"

// PlatformAuditEntry is one row of the platform audit log.
//
// The JSON tags are the platform console's wire shape (GET /api/v1/platform/
// audit): snake_case like every other response, and the two hashes left out --
// they are the chain's own bookkeeping, verified server-side, not display data.
type PlatformAuditEntry struct {
	ID           uuid.UUID       `json:"id"`
	Seq          int64           `json:"seq"`
	OccurredAt   time.Time       `json:"occurred_at"`
	Actor        string          `json:"actor"`
	Action       string          `json:"action"`
	TargetType   string          `json:"target_type"`
	TargetID     string          `json:"target_id"`
	TargetTenant *uuid.UUID      `json:"target_tenant"`
	Detail       json.RawMessage `json:"detail"`
	PrevHash     []byte          `json:"-"`
	RowHash      []byte          `json:"-"`
}

// AppendPlatformAudit writes one platform audit row, chained to the previous
// one. System-scoped: the table has no RLS and the superadmin console reaches
// it through the system role. A transaction-scoped advisory lock over a
// constant key serialises the single global chain, exactly as AppendAuditTx
// locks per tenant.
func (db *DB) AppendPlatformAudit(ctx context.Context, e PlatformAuditEntry) (PlatformAuditEntry, error) {
	e.ID = NewID()
	if e.Actor == "" {
		e.Actor = "platform"
	}
	// As in enrichAudit: nothing a client sent may make the row unstorable.
	e.Actor = auditText(e.Actor, 0)
	e.Action = auditText(e.Action, 0)
	e.TargetType = auditText(e.TargetType, 0)
	e.TargetID = auditText(e.TargetID, 0)
	detail, err := canonicalJSON(e.Detail)
	if err != nil {
		return PlatformAuditEntry{}, fmt.Errorf("store: append platform audit: %w", err)
	}
	e.Detail = detail

	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now()
	}
	// timestamptz holds microseconds; round so a row hashed here still verifies
	// after a round trip through PostgreSQL.
	e.OccurredAt = e.OccurredAt.UTC().Truncate(time.Microsecond)

	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, platformAuditLockKey); err != nil {
			return fmt.Errorf("lock platform audit chain: %w", err)
		}

		var (
			prevSeq  *int64
			prevHash []byte
		)
		if err := tx.QueryRow(ctx, `
			select seq, row_hash from platform_audit order by seq desc limit 1`,
		).Scan(&prevSeq, &prevHash); err != nil && err != pgx.ErrNoRows {
			return fmt.Errorf("read platform audit head: %w", err)
		}

		e.Seq = 1
		e.PrevHash = genesisHash
		if prevSeq != nil {
			e.Seq = *prevSeq + 1
			e.PrevHash = prevHash
		}
		e.RowHash = platformAuditRowHash(e)

		_, err := tx.Exec(ctx, `
			insert into platform_audit
			    (id, seq, occurred_at, actor, action, target_type, target_id,
			     target_tenant, detail, prev_hash, row_hash)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			e.ID, e.Seq, e.OccurredAt, e.Actor, e.Action, e.TargetType, e.TargetID,
			e.TargetTenant, e.Detail, e.PrevHash, e.RowHash)
		return err
	})
	if err != nil {
		return PlatformAuditEntry{}, fmt.Errorf("store: append platform audit: %w", err)
	}
	return e, nil
}

// platformAuditRowHash hashes a row over its predecessor and its own fields,
// length-prefixing each the same way auditRowHash does, so "delete"+"policy-1"
// cannot collide with "deletepolicy"+"-1". target_tenant is included as its
// uuid string, empty when nil.
func platformAuditRowHash(e PlatformAuditEntry) []byte {
	h := sha256.New()
	h.Write(e.PrevHash)

	writeField := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}

	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], uint64(e.Seq))
	writeField(seq[:])

	writeField([]byte(e.OccurredAt.UTC().Format(time.RFC3339Nano)))
	writeField([]byte(e.Actor))
	writeField([]byte(e.Action))
	writeField([]byte(e.TargetType))
	writeField([]byte(e.TargetID))

	tenant := ""
	if e.TargetTenant != nil {
		tenant = e.TargetTenant.String()
	}
	writeField([]byte(tenant))
	writeField(e.Detail)

	return h.Sum(nil)
}

// PlatformAuditFilter narrows the platform audit log. Every field is optional.
type PlatformAuditFilter struct {
	Action       string
	TargetTenant *uuid.UUID
	Before       *int64
	Limit        int
}

// ListPlatformAudit reads the platform audit log, newest first. Readable
// through either pool; it is system-scoped here because the superadmin console
// reaches it through the platform seam, which is not a tenant principal.
func (db *DB) ListPlatformAudit(ctx context.Context, f PlatformAuditFilter) ([]PlatformAuditEntry, error) {
	f.Limit = AuditPageSize(f.Limit)
	var tenant *string
	if f.TargetTenant != nil {
		s := f.TargetTenant.String()
		tenant = &s
	}

	var out []PlatformAuditEntry
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, seq, occurred_at, actor, action,
			       coalesce(target_type, ''), coalesce(target_id, ''),
			       target_tenant, detail, prev_hash, row_hash
			from platform_audit
			where ($1::text = '' or action = $1)
			  and ($2::uuid is null or target_tenant = $2)
			  and ($3::bigint is null or seq < $3)
			order by seq desc
			limit $4`,
			f.Action, tenant, f.Before, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e PlatformAuditEntry
			var detail string
			if err := rows.Scan(&e.ID, &e.Seq, &e.OccurredAt, &e.Actor, &e.Action,
				&e.TargetType, &e.TargetID, &e.TargetTenant, &detail,
				&e.PrevHash, &e.RowHash); err != nil {
				return err
			}
			e.Detail = json.RawMessage(detail)
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list platform audit: %w", err)
	}
	return out, nil
}

// VerifyPlatformAuditChain recomputes the single global chain from genesis,
// the platform-log counterpart of VerifyAuditChain. It turns the table from
// "a log we promise not to edit" into evidence a reviewer can check.
func (db *DB) VerifyPlatformAuditChain(ctx context.Context) (int64, error) {
	var checked int64
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, seq, occurred_at, actor, action,
			       coalesce(target_type, ''), coalesce(target_id, ''),
			       target_tenant, detail, prev_hash, row_hash
			from platform_audit
			order by seq`)
		if err != nil {
			return err
		}
		defer rows.Close()

		expectedPrev := genesisHash
		expectedSeq := int64(1)
		for rows.Next() {
			var e PlatformAuditEntry
			var detail string
			if err := rows.Scan(&e.ID, &e.Seq, &e.OccurredAt, &e.Actor, &e.Action,
				&e.TargetType, &e.TargetID, &e.TargetTenant, &detail,
				&e.PrevHash, &e.RowHash); err != nil {
				return err
			}
			e.Detail = json.RawMessage(detail)
			// detail round-tripped through jsonb, which renders its own
			// canonical text (a space after each colon). The row was hashed
			// over the compact canonicalJSON bytes at append time, so
			// re-canonicalise before re-hashing or every row "breaks".
			if e.Detail, err = canonicalJSON(e.Detail); err != nil {
				return err
			}

			if e.Seq != expectedSeq {
				return &AuditChainError{Seq: e.Seq, Reason: fmt.Sprintf("expected seq %d", expectedSeq)}
			}
			if !bytes.Equal(e.PrevHash, expectedPrev) {
				return &AuditChainError{Seq: e.Seq, Reason: "prev_hash does not match the previous row"}
			}
			if want := platformAuditRowHash(e); !bytes.Equal(e.RowHash, want) {
				return &AuditChainError{Seq: e.Seq, Reason: "row_hash does not match the row contents"}
			}
			expectedPrev = e.RowHash
			expectedSeq++
			checked++
		}
		return rows.Err()
	})
	return checked, err
}
