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
//
// This is the one-shot form: it opens its own tenant transaction. A caller that
// must write its audit row in the same transaction as the change it is
// recording -- the invariant the absorbed patch domain relies on, where every
// state change and its audit event commit together -- uses AppendAuditTx
// instead, passing the transaction it is already in.
func (db *DB) AppendAudit(ctx context.Context, e AuditEntry) (AuditEntry, error) {
	err := db.InTenant(ctx, e.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		e, err = db.AppendAuditTx(ctx, tx, e)
		return err
	})
	if err != nil {
		return AuditEntry{}, err
	}
	return e, nil
}

// AppendAuditTx writes one audit row inside an existing tenant transaction,
// chained to the tenant's previous row, and returns the completed entry.
//
// The caller must already be inside db.InTenant for e.TenantID (so RLS scopes
// the reads and the insert, and the advisory lock serialises this tenant's
// chain). Use this when the audit event must commit atomically with the
// mutation it records: if the surrounding transaction rolls back, so does the
// audit row, and no gap is left in the chain. AppendAudit is the convenience
// wrapper that supplies its own transaction.
func (db *DB) AppendAuditTx(ctx context.Context, tx pgx.Tx, e AuditEntry) (AuditEntry, error) {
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

	if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock(hashtextextended($1, 0))`,
		e.TenantID.String()); err != nil {
		return AuditEntry{}, fmt.Errorf("store: append audit: lock audit chain: %w", err)
	}

	// No tenant predicate needed; RLS scopes this to the caller's tenant.
	var (
		prevSeq  *int64
		prevHash []byte
	)
	if err := tx.QueryRow(ctx, `
		select seq, row_hash from audit_log order by seq desc limit 1`,
	).Scan(&prevSeq, &prevHash); err != nil && err != pgx.ErrNoRows {
		return AuditEntry{}, fmt.Errorf("store: append audit: read audit head: %w", err)
	}

	e.Seq = 1
	e.PrevHash = genesisHash
	if prevSeq != nil {
		e.Seq = *prevSeq + 1
		e.PrevHash = prevHash
	}
	e.RowHash = auditRowHash(e)

	if _, err := tx.Exec(ctx, `
		insert into audit_log (id, tenant_id, seq, occurred_at, actor_id, actor_email,
		                       action, target_type, target_id, detail, prev_hash, row_hash)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		e.ID, e.TenantID, e.Seq, e.OccurredAt, e.ActorID, e.ActorEmail,
		e.Action, e.TargetType, e.TargetID, e.Detail, e.PrevHash, e.RowHash); err != nil {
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
			// detail round-tripped through jsonb, which renders its own
			// canonical text (a space after each colon). The row was hashed
			// over the compact canonicalJSON bytes at append time, so
			// re-canonicalise before re-hashing or every row "breaks".
			if e.Detail, err = canonicalJSON(e.Detail); err != nil {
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

// AuditFilter narrows the audit log. Every field is optional.
type AuditFilter struct {
	// Action is an exact match on the action name: "evidence.view".
	Action string
	// ActorEmail is an exact match. "Everything this person did" is the
	// question an investigation opens with, and a substring search would
	// quietly answer a wider one.
	ActorEmail string
	// TargetType and TargetID narrow to one object: every entry about one
	// device, one policy, one incident.
	TargetType string
	TargetID   string

	Since *time.Time
	Until *time.Time

	// Before pages backwards: only entries strictly below this sequence
	// number. A keyset cursor rather than an OFFSET, so a page stays correct
	// while new entries keep arriving at the head.
	//
	// Sequence rather than a timestamp, because seq is unique per tenant and
	// occurred_at is not: two actions in the same millisecond would make an
	// offset-free cursor skip one or repeat it.
	Before *int64

	Limit int
}

// AuditPageSize clamps a requested page size.
func AuditPageSize(n int) int {
	switch {
	case n <= 0:
		return 100
	case n > 500:
		return 500
	}
	return n
}

// ListAuditEntries reads the tenant's audit log, newest first.
//
// Until this existed the log was write-only from inside the product: AppendAudit
// put rows in, VerifyAuditChain confirmed the chain was intact, and nothing
// could show anybody what the rows said. Twenty-seven distinct actions are
// recorded -- who viewed match evidence and who was refused it, who retired a
// device, who turned a policy off, who changed how long a tenant's data is kept
// -- and reading any of them meant a DBA with a psql prompt.
//
// That is the gap between having an audit trail and having one an auditor can
// use, and it is the whole point of the table. A control that can only be
// demonstrated by someone with database credentials is not a control the people
// who need it can exercise.
//
// Ordered and paged on seq rather than occurred_at. It is unique per tenant,
// it is the chain position, and the `unique (tenant_id, seq)` constraint from
// 0001 already provides the index -- scanned backwards. No new index: the
// filters below narrow a tenant-scoped range scan, and an index added for a
// query nobody has measured is the pattern this codebase has recorded twice.
func (db *DB) ListAuditEntries(ctx context.Context, tenantID uuid.UUID, f AuditFilter) ([]AuditEntry, error) {
	f.Limit = AuditPageSize(f.Limit)

	var out []AuditEntry
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, seq, occurred_at, actor_id,
			       coalesce(actor_email, ''), action,
			       coalesce(target_type, ''), coalesce(target_id, ''),
			       detail, prev_hash, row_hash
			from audit_log
			where ($1::text = '' or action = $1)
			  and ($2::text = '' or actor_email = $2)
			  and ($3::text = '' or target_type = $3)
			  and ($4::text = '' or target_id = $4)
			  and ($5::timestamptz is null or occurred_at >= $5)
			  and ($6::timestamptz is null or occurred_at < $6)
			  and ($7::bigint is null or seq < $7)
			order by seq desc
			limit $8`,
			f.Action, f.ActorEmail, f.TargetType, f.TargetID,
			f.Since, f.Until, f.Before, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e AuditEntry
			var detail string
			if err := rows.Scan(&e.ID, &e.TenantID, &e.Seq, &e.OccurredAt,
				&e.ActorID, &e.ActorEmail, &e.Action, &e.TargetType, &e.TargetID,
				&detail, &e.PrevHash, &e.RowHash); err != nil {
				return err
			}
			// Stored as text so the exact bytes that were hashed survive; handed
			// back as raw JSON so a client receives an object rather than a
			// string holding one. See the column comment in 0001.
			e.Detail = json.RawMessage(detail)
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list audit entries: %w", err)
	}
	return out, nil
}

// AuditActions lists the action names this tenant's log actually contains.
//
// So the console can offer a filter of what happened here rather than a
// hardcoded list of what the product can write. The two drift, and the
// direction they drift in matters: an action missing from a hardcoded list is
// an action an auditor cannot search for and will conclude never happened.
func (db *DB) AuditActions(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`select distinct action from audit_log order by action`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: audit actions: %w", err)
	}
	return out, nil
}
