package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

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
	if err := enrichAudit(ctx, &e); err != nil {
		return AuditEntry{}, fmt.Errorf("store: append audit: %w", err)
	}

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
		                       action, target_type, target_id, detail, prev_hash, row_hash,
		                       hash_version, actor_role, ip, user_agent, result, sensitive,
		                       before_state, after_state)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
		        $13, $14, $15, $16, $17, $18, $19, $20)`,
		e.ID, e.TenantID, e.Seq, e.OccurredAt, e.ActorID, e.ActorEmail,
		e.Action, e.TargetType, e.TargetID, e.Detail, e.PrevHash, e.RowHash,
		e.HashVersion, e.ActorRole, e.IP, e.UserAgent, e.Result, e.Sensitive,
		nullableJSON(e.Before), nullableJSON(e.After)); err != nil {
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

	// A NUL inside a string marshals to \u0000, which the column's jsonb
	// check refuses; an audit row must never be refusable by what a client
	// typed, so it is stored as U+FFFD. (Invalid UTF-8 already decodes to
	// U+FFFD.) No stored row can hold \u0000, so verification, which runs
	// stored details back through here, is unaffected.
	v = stripJSONNul(v)

	// encoding/json sorts map keys, which is the property being relied on here.
	out, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonicalise audit detail: %w", err)
	}
	return out, nil
}

// stripJSONNul replaces NUL characters in every string and key of a decoded
// JSON value.
func stripJSONNul(v any) any {
	switch t := v.(type) {
	case string:
		return strings.ReplaceAll(t, "\x00", "\uFFFD")
	case []any:
		for i := range t {
			t[i] = stripJSONNul(t[i])
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[strings.ReplaceAll(k, "\x00", "\uFFFD")] = stripJSONNul(val)
		}
		return out
	}
	return v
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

	// Version 1 stops here: every row written before 0210 hashes exactly
	// these fields, and must keep doing so. Version 2 goes on to cover the
	// enrichment, after a marker field, so a version-2 row relabelled as
	// version 1 (to strip its role, address or before/after) no longer
	// matches its own row_hash.
	if e.HashVersion >= 2 {
		writeField([]byte("dssone-audit-v2"))
		writeField([]byte(e.ActorRole))
		writeField([]byte(e.IP))
		writeField([]byte(e.UserAgent))
		writeField([]byte(e.Result))
		sensitive := []byte{0}
		if e.Sensitive {
			sensitive[0] = 1
		}
		writeField(sensitive)
		writeField(e.Before)
		writeField(e.After)
	}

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
			       detail, prev_hash, row_hash, `+auditEnrichCols+`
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
			var before, after string
			if err := rows.Scan(&e.ID, &e.TenantID, &e.Seq, &e.OccurredAt, &e.ActorID,
				&e.ActorEmail, &e.Action, &e.TargetType, &e.TargetID, &e.Detail,
				&e.PrevHash, &e.RowHash, &e.HashVersion, &e.ActorRole, &e.IP,
				&e.UserAgent, &e.Result, &e.Sensitive, &before, &after); err != nil {
				return err
			}
			e.Before, e.After = rawOrNil(before), rawOrNil(after)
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

// auditEnrichCols are the GC2 columns, read with the empty value standing in
// for NULL so a version-1 row scans into zero values.
const auditEnrichCols = `hash_version, coalesce(actor_role, ''), coalesce(ip, ''),
       coalesce(user_agent, ''), coalesce(result, ''), coalesce(sensitive, false),
       coalesce(before_state, ''), coalesce(after_state, '')`

func rawOrNil(s string) json.RawMessage {
	if s == "" {
		return nil
	}
	return json.RawMessage(s)
}

func nullableJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

// AuditContext is what the request knows about the person acting that an
// audit writer three calls down does not: the role they act in, the address
// they came from and the client they used. The API's authentication
// middleware puts it on the request context; AppendAuditTx reads it.
type AuditContext struct {
	ActorRole string
	IP        string
	UserAgent string
}

type auditContextKey struct{}

// WithAuditContext attaches the acting request's details for AppendAuditTx.
func WithAuditContext(ctx context.Context, ac AuditContext) context.Context {
	return context.WithValue(ctx, auditContextKey{}, ac)
}

// AuditContextFrom returns the details attached by WithAuditContext.
func AuditContextFrom(ctx context.Context) (AuditContext, bool) {
	ac, ok := ctx.Value(auditContextKey{}).(AuditContext)
	return ac, ok
}

// enrichAudit fills the GC2 fields of an entry being appended. Every new row
// is hash version 2.
func enrichAudit(ctx context.Context, e *AuditEntry) error {
	e.HashVersion = 2
	if ac, ok := AuditContextFrom(ctx); ok {
		if e.ActorRole == "" {
			e.ActorRole = ac.ActorRole
		}
		if e.IP == "" {
			e.IP = ac.IP
		}
		if e.UserAgent == "" {
			e.UserAgent = ac.UserAgent
		}
	}
	// The user agent and the forwarded address are headers the client
	// chose, and the target can come from a URL path: any of them can hold
	// bytes that are not UTF-8, or a NUL, which PostgreSQL's text type
	// refuses -- and a refused insert would lose the row for a change that
	// was already made. Make every text field storable, and keep the
	// header-derived ones bounded, cut on a character boundary.
	e.ActorEmail = auditText(e.ActorEmail, 0)
	e.Action = auditText(e.Action, 0)
	e.TargetType = auditText(e.TargetType, 0)
	e.TargetID = auditText(e.TargetID, 0)
	e.ActorRole = auditText(e.ActorRole, 0)
	e.IP = auditText(e.IP, maxAuditIP)
	e.UserAgent = auditText(e.UserAgent, maxAuditUserAgent)
	if e.Result == "" {
		e.Result = AuditResultFor(e.Action)
	}
	switch e.Result {
	case "success", "denied", "failed":
	default:
		return fmt.Errorf("audit result %q is not success, denied or failed", e.Result)
	}
	if !e.Sensitive {
		e.Sensitive = AuditSensitive(e.Action)
	}
	for _, b := range []*json.RawMessage{&e.Before, &e.After} {
		if len(*b) == 0 || string(*b) == "null" {
			*b = nil
			continue
		}
		c, err := canonicalJSON(*b)
		if err != nil {
			return err
		}
		*b = c
	}
	return nil
}

// Bounds, in bytes, on the header-derived audit fields.
const (
	maxAuditUserAgent = 512
	maxAuditIP        = 128
)

// auditText makes s storable in a PostgreSQL text column: invalid UTF-8
// becomes U+FFFD, a NUL becomes U+FFFD, and when max > 0 the result is cut
// to at most max bytes without splitting a character.
func auditText(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "\x00", "\uFFFD")
	if max > 0 && len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}

// AuditResultFor derives an entry's result from its action name, for writers
// that do not say: the product names refusals and failures in the action
// itself ("evidence.denied", "auth.ip_refused", "device.isolation.failed").
func AuditResultFor(action string) string {
	last := action
	if i := strings.LastIndexAny(action, "._"); i >= 0 {
		last = action[i+1:]
	}
	switch last {
	case "denied", "refused", "rejected":
		return "denied"
	case "failed":
		return "failed"
	}
	return "success"
}

// auditSensitivePrefixes are the kinds of change the Audit log counts as
// sensitive: policies, retention and legal hold, sign-in, enrollment, remote
// access, and the agent's own protection -- the changes an owner wants to
// hear about even when they did not make them.
var auditSensitivePrefixes = []string{
	// policies
	"policy.", "bundle.publish", "bundle.restore",
	// retention, legal hold, data requests
	"retention.", "dsar.erase", "privacy.update",
	// sign-in
	"identity.", "saml.", "oidc.", "signin.", "mfa.reset", "mfa.totp_remove",
	"mfa.passkey_remove", "session.break_glass", "support_access.",
	"user.role", "scim.user.role", "rbac.",
	"api_key.create", "service_account.",
	// enrollment
	"enrollment_token.", "device.retire", "device.remove_agent", "device.revoke_certificates",
	// remote access
	"remote.",
	// the agent's own protection
	"agent.secrets.", "agent.tamper", "enforcement.", "device.uninstall_code",
	"capability.", "change_approval.configure",
}

// AuditSensitive says whether an action is a sensitive change.
func AuditSensitive(action string) bool {
	for _, p := range auditSensitivePrefixes {
		if strings.HasPrefix(action, p) {
			return true
		}
	}
	return false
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

	// GC2 additions. Actions matches any of several action names (Action,
	// when set, is added to them). Result is success, denied or failed.
	// Ascending reads oldest first, paging forward with After.
	//
	// Query is a case-insensitive substring of what the Audit log shows for
	// an entry (AUD-1): the action, actor, target type and id, IP address,
	// the recorded detail and before/after state (names, file names,
	// hostnames, reasons), and the target's own name -- a device's hostname,
	// a policy's name, a person's email or display name. QueryActions are
	// the actions whose console sentence contains the query ("Removed MFA"
	// is how the console words mfa.totp_remove); the console works that
	// out from its own wording and sends them, and an entry with one of
	// those actions matches too. Ignored without a Query.
	Actions      []string
	Result       string
	Query        string
	QueryActions []string
	Sensitive    *bool
	Ascending    bool
	After        *int64

	// NewestFirst makes an export follow the Audit log's default view,
	// newest first (AUD-4). Exports are oldest first, in chain order, unless
	// it is set. The list ignores it: it pages with Ascending.
	NewestFirst bool

	Limit int
}

// actionList is the filter's action names, one list for the query.
func (f AuditFilter) actionList() []string {
	out := make([]string, 0, len(f.Actions)+1)
	if f.Action != "" {
		out = append(out, f.Action)
	}
	for _, a := range f.Actions {
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

// auditWhere is the filter as SQL, shared by the list, the export and the
// stats so the three agree on what "these filters" means. Arguments start at
// $1.
func (f AuditFilter) auditWhere() (string, []any) {
	actions := f.actionList()
	q := strings.TrimSpace(f.Query)
	queryActions := []string{}
	if q != "" {
		for _, a := range f.QueryActions {
			if a != "" {
				queryActions = append(queryActions, a)
			}
		}
	}
	return `(cardinality($1::text[]) = 0 or action = any($1))
	  and ($2::text = '' or actor_email = $2)
	  and ($3::text = '' or target_type = $3)
	  and ($4::text = '' or target_id = $4)
	  and ($5::timestamptz is null or occurred_at >= $5)
	  and ($6::timestamptz is null or occurred_at < $6)
	  and ($7::bigint is null or seq < $7)
	  and ($8::bigint is null or seq > $8)
	  and ($9::text = '' or coalesce(result, 'success') = $9)
	  and ($10::boolean is null or coalesce(sensitive, false) = $10)
	  and ($11::text = '' or ` + auditSearchMatch + `)`,
		[]any{actions, f.ActorEmail, f.TargetType, f.TargetID, f.Since, f.Until,
			f.Before, f.After, f.Result, f.Sensitive, q, queryActions}
}

// auditSearchMatch is the free-text search ($11, with $12 the actions whose
// console sentence matches): see AuditFilter.Query. The target-name lookups
// are uncorrelated, so each runs once per query (a hashed subplan) and the
// row filter is a set membership, not a join per row; RLS keeps them to the
// tenant the transaction is bound to.
const auditSearchMatch = `(strpos(lower(action || ' ' || coalesce(actor_email, '') || ' ' ||
	        coalesce(target_type, '') || ' ' || coalesce(target_id, '') || ' ' ||
	        coalesce(ip, '') || ' ' || coalesce(detail, '') || ' ' ||
	        coalesce(before_state, '') || ' ' || coalesce(after_state, '')), lower($11)) > 0
	   or action = any($12::text[])
	   or (target_type = 'device' and target_id in (
	         select d.id::text from devices d where strpos(lower(d.hostname), lower($11)) > 0))
	   or (target_type = 'policy' and target_id in (
	         select pl.id::text from policies pl where strpos(lower(pl.name), lower($11)) > 0))
	   or (target_type = 'user' and target_id in (
	         select u.id::text from users u
	         where strpos(lower(u.email || ' ' || coalesce(u.display_name, '')), lower($11)) > 0))
	   or (target_type = 'incident' and target_id in (
	         select i.id::text from incidents i where strpos(lower(coalesce(i.user_ref, '')), lower($11)) > 0)))`

// auditSelectCols are the columns scanAuditRow reads, in order.
const auditSelectCols = `id, tenant_id, seq, occurred_at, actor_id,
       coalesce(actor_email, ''), action,
       coalesce(target_type, ''), coalesce(target_id, ''),
       detail, prev_hash, row_hash, ` + auditEnrichCols

func scanAuditRow(rows pgx.Rows) (AuditEntry, error) {
	var e AuditEntry
	var detail, before, after string
	if err := rows.Scan(&e.ID, &e.TenantID, &e.Seq, &e.OccurredAt,
		&e.ActorID, &e.ActorEmail, &e.Action, &e.TargetType, &e.TargetID,
		&detail, &e.PrevHash, &e.RowHash, &e.HashVersion, &e.ActorRole, &e.IP,
		&e.UserAgent, &e.Result, &e.Sensitive, &before, &after); err != nil {
		return AuditEntry{}, err
	}
	// Stored as text so the exact bytes that were hashed survive; handed
	// back as raw JSON so a client receives an object rather than a string
	// holding one. See the column comment in 0001.
	e.Detail = json.RawMessage(detail)
	e.Before, e.After = rawOrNil(before), rawOrNil(after)
	if e.Result == "" {
		// A version-1 row predates the column; its action name still says
		// whether it was a refusal.
		e.Result = AuditResultFor(e.Action)
	}
	if e.HashVersion < 2 && !e.Sensitive {
		e.Sensitive = AuditSensitive(e.Action)
	}
	return e, nil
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
	where, args := f.auditWhere()
	order := "desc"
	if f.Ascending {
		order = "asc"
	}
	args = append(args, f.Limit)

	var out []AuditEntry
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+auditSelectCols+`
			from audit_log where `+where+`
			order by seq `+order+`
			limit $13`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanAuditRow(rows)
			if err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list audit entries: %w", err)
	}
	return out, nil
}

// AuditExportMax caps one CSV export. A log larger than this is exported in
// date ranges; the header row says when the cap was reached.
const AuditExportMax = 50000

// ExportAuditEntries reads every entry matching the filter, oldest first (or
// newest first with NewestFirst), up to AuditExportMax, calling fn for each. The paging fields of the filter are
// ignored: an export is the whole filtered range.
func (db *DB) ExportAuditEntries(ctx context.Context, tenantID uuid.UUID, f AuditFilter, fn func(AuditEntry) error) (int, error) {
	f.Before, f.After, f.Ascending = nil, nil, true
	where, args := f.auditWhere()
	args = append(args, AuditExportMax)
	order := "asc"
	if f.NewestFirst {
		order = "desc"
	}
	n := 0
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+auditSelectCols+`
			from audit_log where `+where+`
			order by seq `+order+` limit $13`, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanAuditRow(rows)
			if err != nil {
				return err
			}
			if err := fn(e); err != nil {
				return err
			}
			n++
		}
		return rows.Err()
	})
	if err != nil {
		return n, fmt.Errorf("store: export audit entries: %w", err)
	}
	return n, nil
}

// ExportAuditSince reads audit rows with seq strictly above after, oldest
// first, at most limit. The WORM exporter uses this so a daily pass resumes
// from the last checkpoint instead of re-reading the oldest AuditExportMax
// rows and skipping them in memory. Once the log is longer than that cap,
// the oldest window no longer contains anything new and the checkpoint
// would stop moving.
func (db *DB) ExportAuditSince(ctx context.Context, tenantID uuid.UUID, after int64, limit int, fn func(AuditEntry) error) (int, error) {
	if limit <= 0 || limit > AuditExportMax {
		limit = AuditExportMax
	}
	n := 0
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+auditSelectCols+`
			from audit_log where seq > $1
			order by seq asc limit $2`, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanAuditRow(rows)
			if err != nil {
				return err
			}
			if err := fn(e); err != nil {
				return err
			}
			n++
		}
		return rows.Err()
	})
	if err != nil {
		return n, fmt.Errorf("store: export audit since: %w", err)
	}
	return n, nil
}

// AuditStats is the Audit log's stat band.
type AuditStats struct {
	// Entries, Actors and Sensitive count the entries since the window start:
	// all of them, the distinct people who acted (system rows excluded), and
	// the sensitive changes.
	Entries   int64 `json:"entries"`
	Actors    int64 `json:"actors"`
	Sensitive int64 `json:"sensitive"`
	// Total is every entry in the log, and HeadSeq the newest position.
	Total   int64 `json:"total"`
	HeadSeq int64 `json:"head_seq"`
}

// AuditStatsSince counts the tenant's log since a time. Version-1 rows have
// no stored sensitive flag, so it is derived from the action for them, the
// same rule AppendAuditTx applies to new rows.
func (db *DB) AuditStatsSince(ctx context.Context, tenantID uuid.UUID, since time.Time) (AuditStats, error) {
	var st AuditStats
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			select count(*), coalesce(max(seq), 0) from audit_log`).Scan(&st.Total, &st.HeadSeq); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select action, actor_id is not null and coalesce(actor_email, '') <> '',
			       coalesce(actor_email, ''), hash_version, coalesce(sensitive, false)
			from audit_log where occurred_at >= $1`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		actors := map[string]bool{}
		for rows.Next() {
			var (
				action, email string
				person        bool
				version       int16
				sensitive     bool
			)
			if err := rows.Scan(&action, &person, &email, &version, &sensitive); err != nil {
				return err
			}
			st.Entries++
			if person {
				actors[strings.ToLower(email)] = true
			}
			if version < 2 {
				sensitive = AuditSensitive(action)
			}
			if sensitive {
				st.Sensitive++
			}
		}
		st.Actors = int64(len(actors))
		return rows.Err()
	})
	if err != nil {
		return AuditStats{}, fmt.Errorf("store: audit stats: %w", err)
	}
	return st, nil
}

// AuditVerification is one recorded run of the chain check.
type AuditVerification struct {
	VerifiedAt  time.Time `json:"verified_at"`
	Verified    bool      `json:"verified"`
	RowsChecked int64     `json:"rows_checked"`
	HeadSeq     int64     `json:"head_seq"`
	HeadHash    string    `json:"head_hash,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	// VerifiedBy is the person who asked, or empty for the nightly check.
	VerifiedBy string `json:"verified_by,omitempty"`
}

// VerifyAndRecordAuditChain runs VerifyAuditChain and records the outcome,
// with the head it reached, in audit_verifications.
func (db *DB) VerifyAndRecordAuditChain(ctx context.Context, tenantID uuid.UUID, by string) (AuditVerification, error) {
	checked, verr := db.VerifyAuditChain(ctx, tenantID)
	v := AuditVerification{VerifiedAt: time.Now().UTC(), Verified: verr == nil,
		RowsChecked: checked, VerifiedBy: by}
	var chainErr *AuditChainError
	if verr != nil {
		if !errors.As(verr, &chainErr) {
			return v, verr
		}
		v.Detail = verr.Error()
		if len(v.Detail) > 2000 {
			v.Detail = v.Detail[:2000]
		}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var head []byte
		if err := tx.QueryRow(ctx, `
			select seq, row_hash from audit_log where seq = $1`, checked).
			Scan(&v.HeadSeq, &head); err != nil && err != pgx.ErrNoRows {
			return err
		}
		if len(head) > 0 {
			v.HeadHash = fmt.Sprintf("%x", head)
		}
		_, err := tx.Exec(ctx, `
			insert into audit_verifications (id, tenant_id, verified_at, verified,
			       rows_checked, head_seq, head_hash, detail, verified_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			NewID(), tenantID, v.VerifiedAt, v.Verified, v.RowsChecked, v.HeadSeq,
			head, v.Detail, by)
		return err
	})
	if err != nil {
		return v, fmt.Errorf("store: record audit verification: %w", err)
	}
	return v, verr
}

// LastAuditVerification is the newest recorded chain check, or nil.
func (db *DB) LastAuditVerification(ctx context.Context, tenantID uuid.UUID) (*AuditVerification, error) {
	var out *AuditVerification
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var v AuditVerification
		var head []byte
		err := tx.QueryRow(ctx, `
			select verified_at, verified, rows_checked, head_seq, head_hash, detail, verified_by
			from audit_verifications order by verified_at desc limit 1`).
			Scan(&v.VerifiedAt, &v.Verified, &v.RowsChecked, &v.HeadSeq, &head, &v.Detail, &v.VerifiedBy)
		if err == pgx.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		if len(head) > 0 {
			v.HeadHash = fmt.Sprintf("%x", head)
		}
		out = &v
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: last audit verification: %w", err)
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

// AuditCountMax caps CountAuditEntries: past it the Audit log says "more
// than", which is all a reader needs from a count that large.
const AuditCountMax = 100000

// CountAuditEntries counts the entries matching the filter, ignoring its
// paging, up to AuditCountMax. capped is true when there are more (AUD-4:
// the Audit log's "1–25 of N" names the range's real size).
func (db *DB) CountAuditEntries(ctx context.Context, tenantID uuid.UUID, f AuditFilter) (n int, capped bool, err error) {
	f.Before, f.After = nil, nil
	where, args := f.auditWhere()
	args = append(args, AuditCountMax+1)
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from (
			select 1 from audit_log where `+where+` limit $13) matched`, args...).Scan(&n)
	})
	if err != nil {
		return 0, false, fmt.Errorf("store: count audit entries: %w", err)
	}
	if n > AuditCountMax {
		return AuditCountMax, true, nil
	}
	return n, false, nil
}

// AuditActorsMax caps AuditActors.
const AuditActorsMax = 1000

// AuditActors lists the people this tenant's log names as actors, so the
// Audit log's Actor filter offers all of them, not only those on the page
// it has loaded (AUD-3). Scheduled jobs (no actor) are not listed.
func (db *DB) AuditActors(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select distinct actor_email from audit_log
			where coalesce(actor_email, '') <> '' order by actor_email limit $1`, AuditActorsMax)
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
		return nil, fmt.Errorf("store: audit actors: %w", err)
	}
	return out, nil
}

// AuditNamesMax caps how many ids AuditNames resolves in one call.
const AuditNamesMax = 500

// AuditNames resolves ids an audit page mentions -- as a target or inside the
// detail -- to what a reader knows them by: a person's email, a device's
// hostname, a policy's name, an incident's record number (INC-0006). Ids it
// cannot resolve (deleted, or not one of these kinds) are left out, and the
// console shows the id as before (AUD-2). RLS keeps every lookup to the
// tenant.
func (db *DB) AuditNames(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	if len(ids) > AuditNamesMax {
		ids = ids[:AuditNamesMax]
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id::text, email from users where tenant_id = $2 and id = any($1::uuid[])
			union all
			select id::text, hostname from devices
			where tenant_id = $2 and id = any($1::uuid[]) and coalesce(hostname, '') <> ''
			union all
			select id::text, name from policies where tenant_id = $2 and id = any($1::uuid[])
			union all
			select id::text, 'INC-' || lpad(number::text, 4, '0') from incidents
			where tenant_id = $2 and id = any($1::uuid[]) and number is not null`, ids, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, name string
			if err := rows.Scan(&id, &name); err != nil {
				return err
			}
			out[id] = name
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: audit names: %w", err)
	}
	return out, nil
}
