package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// genesisHash is the predecessor of a tenant's first audit row.
var genesisHash = make([]byte, sha256.Size)

// AppendAudit writes one audit row, chained to the tenant's previous row.
//
// Serialised per tenant with a transaction-scoped advisory lock. A hash chain is
// inherently sequential -- two concurrent appends reading the same predecessor
// would produce two rows claiming the same position, and the chain would verify
// for only one of them. The lock is per tenant, so tenants do not contend.
func (db *DB) AppendAudit(ctx context.Context, e AuditEntry) (AuditEntry, error) {
	e.ID = NewID()
	detail, err := canonicalJSON(e.Detail)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("store: append audit: %w", err)
	}
	e.Detail = detail

	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now()
	}
	// PostgreSQL timestamptz holds microseconds. Hashing a nanosecond-precision
	// value here would produce a row that never verifies again once it has been
	// read back, so round to what the column can actually store.
	e.OccurredAt = e.OccurredAt.UTC().Truncate(time.Microsecond)
	err = db.InTenant(ctx, e.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`,
			e.TenantID.String()); err != nil {
			return fmt.Errorf("lock audit chain: %w", err)
		}

		// No tenant predicate needed; RLS scopes this to the caller's tenant.
		var (
			prevSeq  *int64
			prevHash []byte
		)
		if err := tx.QueryRow(ctx, `
			select seq, row_hash from audit_log order by seq desc limit 1`,
		).Scan(&prevSeq, &prevHash); err != nil && err != pgx.ErrNoRows {
			return fmt.Errorf("read audit head: %w", err)
		}

		e.Seq = 1
		e.PrevHash = genesisHash
		if prevSeq != nil {
			e.Seq = *prevSeq + 1
			e.PrevHash = prevHash
		}
		e.RowHash = auditRowHash(e)

		_, err := tx.Exec(ctx, `
			insert into audit_log (id, tenant_id, seq, occurred_at, actor_id, actor_email,
			                       action, target_type, target_id, detail, prev_hash, row_hash)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			e.ID, e.TenantID, e.Seq, e.OccurredAt, e.ActorID, e.ActorEmail,
			e.Action, e.TargetType, e.TargetID, e.Detail, e.PrevHash, e.RowHash)
		return err
	})
	if err != nil {
		return AuditEntry{}, fmt.Errorf("store: append audit: %w", err)
	}
	return e, nil
}

// canonicalJSON produces a deterministic encoding of an audit detail payload.
//
// The stored bytes and the hashed bytes must be identical, so the caller's
// formatting cannot be trusted: two callers logging the same change with keys in
// a different order would otherwise produce different hashes for the same event.
// Decoding with UseNumber keeps numeric literals exactly as written, so a large
// account identifier is not quietly rounded through float64 on its way into the
// evidence record.
func canonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return json.RawMessage("{}"), nil
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("audit detail is not valid JSON: %w", err)
	}
	if dec.More() {
		return nil, errors.New("audit detail contains trailing content")
	}

	// encoding/json sorts map keys, which is the property being relied on here.
	out, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonicalise audit detail: %w", err)
	}
	return out, nil
}

// auditRowHash computes a row's hash over its predecessor and its own fields.
//
// Every field is length-prefixed. Plain concatenation would let an action of
// "delete" with target "policy-1" hash identically to an action of
// "deletepolicy" with target "-1", which is exactly the kind of ambiguity a
// tamper-evidence scheme cannot afford.
func auditRowHash(e AuditEntry) []byte {
	h := sha256.New()
	h.Write(e.PrevHash)

	writeField := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}

	writeField([]byte(e.TenantID.String()))

	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], uint64(e.Seq))
	writeField(seq[:])

	// UTC and nanosecond precision, so a row hashed here and re-hashed after a
	// round trip through PostgreSQL's timestamptz agree.
	writeField([]byte(e.OccurredAt.UTC().Format(time.RFC3339Nano)))

	actor := ""
	if e.ActorID != nil {
		actor = e.ActorID.String()
	}
	writeField([]byte(actor))
	writeField([]byte(e.ActorEmail))
	writeField([]byte(e.Action))
	writeField([]byte(e.TargetType))
	writeField([]byte(e.TargetID))
	writeField(e.Detail)

	return h.Sum(nil)
}

// AuditChainError describes where verification failed.
type AuditChainError struct {
	Seq    int64
	Reason string
}

func (e *AuditChainError) Error() string {
	return fmt.Sprintf("store: audit chain broken at seq %d: %s", e.Seq, e.Reason)
}

// VerifyAuditChain recomputes a tenant's chain from the genesis hash.
//
// This is what turns the audit log from "a table we promise not to edit" into
// evidence: an auditor can be shown that every row still hashes to its
// successor's prev_hash, so nothing was altered or removed after the fact.
func (db *DB) VerifyAuditChain(ctx context.Context, tenantID uuid.UUID) (int64, error) {
	var checked int64

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, seq, occurred_at, actor_id, coalesce(actor_email, ''),
			       action, coalesce(target_type, ''), coalesce(target_id, ''),
			       detail, prev_hash, row_hash
			from audit_log
			order by seq`)
		if err != nil {
			return err
		}
		defer rows.Close()

		expectedPrev := genesisHash
		expectedSeq := int64(1)

		for rows.Next() {
			var e AuditEntry
			if err := rows.Scan(&e.ID, &e.TenantID, &e.Seq, &e.OccurredAt, &e.ActorID,
				&e.ActorEmail, &e.Action, &e.TargetType, &e.TargetID, &e.Detail,
				&e.PrevHash, &e.RowHash); err != nil {
				return err
			}

			if e.Seq != expectedSeq {
				// A gap means rows were deleted, which the grants are supposed
				// to prevent -- so if it happens, something bypassed them.
				return &AuditChainError{Seq: e.Seq, Reason: fmt.Sprintf("expected seq %d", expectedSeq)}
			}
			if !bytes.Equal(e.PrevHash, expectedPrev) {
				return &AuditChainError{Seq: e.Seq, Reason: "prev_hash does not match the previous row"}
			}
			if want := auditRowHash(e); !bytes.Equal(e.RowHash, want) {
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
