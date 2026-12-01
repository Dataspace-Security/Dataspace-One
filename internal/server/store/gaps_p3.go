package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// gaps-p3: request expiry and settings (0160), notification claims and the
// filtered feed (0161), verified email domains (0162).

// matchCounts reads an event's matches column -- {"aadhaar": {"count": 412,
// ...}} -- into counts per detector. Anything else is dropped: the console
// shows a count, never a value, and a malformed row shows nothing.
func matchCounts(raw []byte) map[string]int {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(raw, &m); err != nil || len(m) == 0 {
		return nil
	}
	out := make(map[string]int, len(m))
	for k, v := range m {
		if v.Count > 0 {
			out[k] = v.Count
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// --- Request settings and expiry (GA10) ------------------------------------

// Request settings defaults and bounds; 0160 checks the same.
const (
	DefaultApprovalExpiryHours = 48
	MaxApprovalExpiryHours     = 720
)

// ApprovalDeciderRoles are the built-in roles that hold approval.decide and
// so may be named as deciders.
var ApprovalDeciderRoles = []string{"owner", "admin", "analyst"}

// ApprovalSettings is how long requests wait and which built-in roles decide
// them.
type ApprovalSettings struct {
	ExpiryHours  int        `json:"expiry_hours"`
	DeciderRoles []string   `json:"decider_roles"`
	UpdatedBy    *uuid.UUID `json:"updated_by,omitempty"`
	UpdatedAt    *time.Time `json:"updated_at,omitempty"`
}

// DefaultApprovalSettings is what a tenant that never saved settings has.
func DefaultApprovalSettings() ApprovalSettings {
	return ApprovalSettings{ExpiryHours: DefaultApprovalExpiryHours,
		DeciderRoles: append([]string(nil), ApprovalDeciderRoles...)}
}

// ApprovalSettingsFor reads a tenant's request settings, or the defaults.
func (db *DB) ApprovalSettingsFor(ctx context.Context, tenantID uuid.UUID) (ApprovalSettings, error) {
	out := DefaultApprovalSettings()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var (
			by *uuid.UUID
			at time.Time
		)
		err := tx.QueryRow(ctx, `
			select expiry_hours, decider_roles, updated_by, updated_at
			from approval_request_settings where tenant_id = $1`, tenantID).
			Scan(&out.ExpiryHours, &out.DeciderRoles, &by, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.UpdatedBy, out.UpdatedAt = by, &at
		return nil
	})
	if err != nil {
		return ApprovalSettings{}, fmt.Errorf("store: approval settings: %w", err)
	}
	return out, nil
}

// SetApprovalSettings saves a tenant's request settings. The window applies
// to requests filed from now on; ones already pending keep theirs.
func (db *DB) SetApprovalSettings(ctx context.Context, tenantID uuid.UUID, in ApprovalSettings, by uuid.UUID, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into approval_request_settings (tenant_id, expiry_hours, decider_roles, updated_by, updated_at)
			values ($1, $2, $3, $4, $5)
			on conflict (tenant_id) do update
				set expiry_hours = excluded.expiry_hours, decider_roles = excluded.decider_roles,
				    updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
			tenantID, in.ExpiryHours, in.DeciderRoles, by, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set approval settings: %w", err)
	}
	return nil
}

// ExpiredApproval is one request the expiry sweep closed.
type ExpiredApproval struct {
	TenantID  uuid.UUID
	ID        uuid.UUID
	DeviceID  uuid.UUID
	Kind      string
	ExpiresAt time.Time
}

// ExpireDueApprovals moves every pending request whose expires_at has passed
// to 'expired', across tenants, and returns them. decided_at is the expiry
// itself, so the decided list orders it where it happened; decided_by stays
// empty, because nobody decided.
//
// Each tenant's requests expire in one transaction with their audit rows
// (approval.expire, no actor: the window ran out), so an expiry is never
// recorded without its audit row, nor the other way round. Two replicas
// sweeping at once each close a disjoint set: the UPDATE locks what it
// closes, and the other re-checks status after the lock and skips it. A
// tenant whose transaction fails is left pending for the next pass and its
// error returned; the other tenants still expire.
func (db *DB) ExpireDueApprovals(ctx context.Context, now time.Time) ([]ExpiredApproval, error) {
	var tenants []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select distinct tenant_id from approval_requests
			where status = 'pending' and expires_at is not null and expires_at <= $1`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			tenants = append(tenants, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: expire approvals: %w", err)
	}
	var (
		out      []ExpiredApproval
		firstErr error
	)
	for _, tenantID := range tenants {
		var mine []ExpiredApproval
		err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
			mine = mine[:0]
			rows, err := tx.Query(ctx, `
				update approval_requests
				set status = 'expired', decided_at = expires_at
				where tenant_id = $1 and status = 'pending' and expires_at is not null and expires_at <= $2
				returning tenant_id, id, device_id, kind, expires_at`, tenantID, now)
			if err != nil {
				return err
			}
			for rows.Next() {
				var e ExpiredApproval
				if err := rows.Scan(&e.TenantID, &e.ID, &e.DeviceID, &e.Kind, &e.ExpiresAt); err != nil {
					rows.Close()
					return err
				}
				mine = append(mine, e)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for _, e := range mine {
				detail, _ := json.Marshal(map[string]any{
					"kind": e.Kind, "device_id": e.DeviceID.String(), "expires_at": e.ExpiresAt,
				})
				if _, err := db.AppendAuditTx(ctx, tx, AuditEntry{
					TenantID: e.TenantID, OccurredAt: now, Action: "approval.expire",
					TargetType: "approval_request", TargetID: e.ID.String(), Detail: detail,
				}); err != nil {
					return fmt.Errorf("audit expired request: %w", err)
				}
			}
			return nil
		})
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("store: expire approvals: %w", err)
			}
			continue
		}
		out = append(out, mine...)
	}
	return out, firstErr
}

// --- Notification claims and the filtered feed (GA3, GA4) -------------------

// ClaimNotification records that the notice for (kind, key) has been sent and
// reports whether this call was the first: only the first sends it.
func (db *DB) ClaimNotification(ctx context.Context, tenantID uuid.UUID, kind, key string) (bool, error) {
	var claimed bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			insert into notification_claims (tenant_id, kind, claim_key) values ($1, $2, $3)
			on conflict do nothing`, tenantID, kind, key)
		if err != nil {
			return err
		}
		claimed = tag.RowsAffected() == 1
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: claim notification: %w", err)
	}
	return claimed, nil
}

// NotificationClaim is one claim, for a sweep that pairs a later notice with
// an earlier one (an outage and its end).
type NotificationClaim struct {
	Key       string
	ClaimedAt time.Time
}

// NotificationClaims lists a tenant's claims of one kind whose key starts
// with prefix.
func (db *DB) NotificationClaims(ctx context.Context, tenantID uuid.UUID, kind, prefix string) ([]NotificationClaim, error) {
	var out []NotificationClaim
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select claim_key, claimed_at from notification_claims
			where tenant_id = $1 and kind = $2 and starts_with(claim_key, $3)
			order by claimed_at`, tenantID, kind, prefix)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c NotificationClaim
			if err := rows.Scan(&c.Key, &c.ClaimedAt); err != nil {
				return err
			}
			out = append(out, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: notification claims: %w", err)
	}
	return out, nil
}

// NotificationFilter narrows a person's feed. Kinds empty means every kind;
// Since and Before bound created_at (Before is exclusive, for paging back).
type NotificationFilter struct {
	Kinds []string
	// ExcludeKinds drops these kinds (the inbox's System tab: every kind
	// another tab does not hold).
	ExcludeKinds []string
	UnreadOnly   bool
	Since        *time.Time
	Before       *time.Time
	Limit        int
}

// NotificationFeed is one page of a person's feed plus the counts the inbox
// shows: unread overall (the bell), unread per kind (the tabs, over all time)
// and how many rows match the filter (the footer).
type NotificationFeed struct {
	Rows         []Notification
	Unread       int
	UnreadByKind map[string]int
	Matching     int
}

// FilteredNotifications reads a person's feed under a filter. Scoped to the
// caller's own rows by user_id as well as by tenant, like ListNotifications.
func (db *DB) FilteredNotifications(ctx context.Context, tenantID, userID uuid.UUID, f NotificationFilter) (NotificationFeed, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	out := NotificationFeed{UnreadByKind: map[string]int{}}
	kinds := f.Kinds
	if kinds == nil {
		kinds = []string{}
	}
	exclude := f.ExcludeKinds
	if exclude == nil {
		exclude = []string{}
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select kind, count(*) from notifications
			where user_id = $1 and read_at is null group by kind`, userID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				rows.Close()
				return err
			}
			out.UnreadByKind[k] = n
			out.Unread += n
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		const where = `where user_id = $1
			  and (cardinality($2::text[]) = 0 or kind = any($2))
			  and ($3 = false or read_at is null)
			  and ($4::timestamptz is null or created_at >= $4)
			  and ($5::timestamptz is null or created_at < $5)
			  and not (kind = any($6::text[]))`
		if err := tx.QueryRow(ctx, `select count(*) from notifications `+where,
			userID, kinds, f.UnreadOnly, f.Since, f.Before, exclude).Scan(&out.Matching); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `
			select id, tenant_id, user_id, kind, title, body, link, created_at, read_at,
			       email_timing, email_after, emailed_at, kind_class,
			       acknowledged_at, acknowledged_by
			from notifications `+where+`
			order by created_at desc, id desc
			limit $7`, userID, kinds, f.UnreadOnly, f.Since, f.Before, exclude, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n Notification
			if err := rows.Scan(&n.ID, &n.TenantID, &n.UserID, &n.Kind, &n.Title, &n.Body, &n.Link,
				&n.CreatedAt, &n.ReadAt, &n.EmailTiming, &n.EmailAfter, &n.EmailedAt,
				&n.KindClass, &n.AcknowledgedAt, &n.AcknowledgedBy); err != nil {
				return err
			}
			out.Rows = append(out.Rows, n)
		}
		return rows.Err()
	})
	if err != nil {
		return NotificationFeed{}, fmt.Errorf("store: filtered notifications: %w", err)
	}
	return out, nil
}

// SIEMDeliveryState is one SIEM destination's delivery health, for the
// delivery notice sweep.
type SIEMDeliveryState struct {
	ID          uuid.UUID
	Name        string
	Kind        string
	Enabled     bool
	LastOKAt    *time.Time
	LastErrorAt *time.Time
	LastError   string
	CreatedAt   time.Time
}

// SIEMDeliveryStates lists a tenant's SIEM destinations with their health.
func (db *DB) SIEMDeliveryStates(ctx context.Context, tenantID uuid.UUID) ([]SIEMDeliveryState, error) {
	var out []SIEMDeliveryState
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, name, kind, enabled, last_ok_at, last_error_at, coalesce(last_error, ''), created_at
			from siem_destinations order by created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s SIEMDeliveryState
			if err := rows.Scan(&s.ID, &s.Name, &s.Kind, &s.Enabled, &s.LastOKAt, &s.LastErrorAt,
				&s.LastError, &s.CreatedAt); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: siem delivery states: %w", err)
	}
	return out, nil
}

// TenantsWithSIEMDestinations lists tenants that have any SIEM destination.
func (db *DB) TenantsWithSIEMDestinations(ctx context.Context) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select distinct tenant_id from siem_destinations`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: tenants with siem destinations: %w", err)
	}
	return out, nil
}

// EnabledNotificationRoutes counts the workspace routes that are on -- the
// "alerts routed" onboarding step.
func (db *DB) EnabledNotificationRoutes(ctx context.Context, tenantID uuid.UUID) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select count(*) from notification_routes where enabled`).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("store: enabled notification routes: %w", err)
	}
	return n, nil
}

// --- Verified email domains (GA1, GA8) --------------------------------------

var (
	// ErrDomainNotFound is a domain id that is not the tenant's.
	ErrDomainNotFound = errors.New("store: domain not found")
	// ErrDomainExists is a domain the tenant already added.
	ErrDomainExists = errors.New("store: that domain is already added")
	// ErrDomainTaken is a domain another workspace has verified.
	ErrDomainTaken = errors.New("store: that domain is verified by another workspace")
)

// TenantDomain is one email domain a workspace added, verified or not.
type TenantDomain struct {
	ID              uuid.UUID  `json:"id"`
	Domain          string     `json:"domain"`
	Token           string     `json:"token"`
	CreatedAt       time.Time  `json:"created_at"`
	VerifiedAt      *time.Time `json:"verified_at,omitempty"`
	VerifiedBy      *uuid.UUID `json:"verified_by,omitempty"`
	VerifiedByEmail string     `json:"verified_by_email,omitempty"`
	LastCheckedAt   *time.Time `json:"last_checked_at,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	// NetBIOSName is the Windows domain this domain's people sign in under
	// (CORP for corp.example), set by an administrator; "" when unset. Only
	// a verified domain's mapping counts (IdentityDomains, 0241).
	NetBIOSName string `json:"netbios_name,omitempty"`
}

const domainCols = `d.id, d.domain, d.token, d.created_at, d.verified_at, d.verified_by,
	coalesce(u.email, ''), d.last_checked_at, coalesce(d.last_error, ''), coalesce(d.netbios_name, '')`

const domainFrom = `from tenant_domains d left join users u on u.id = d.verified_by`

func scanDomain(row pgx.Row) (TenantDomain, error) {
	var d TenantDomain
	err := row.Scan(&d.ID, &d.Domain, &d.Token, &d.CreatedAt, &d.VerifiedAt, &d.VerifiedBy,
		&d.VerifiedByEmail, &d.LastCheckedAt, &d.LastError, &d.NetBIOSName)
	return d, err
}

// ListTenantDomains returns a tenant's domains, verified first.
func (db *DB) ListTenantDomains(ctx context.Context, tenantID uuid.UUID) ([]TenantDomain, error) {
	out := []TenantDomain{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+domainCols+` `+domainFrom+`
			where d.tenant_id = $1
			order by d.verified_at is null, d.domain`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			d, err := scanDomain(rows)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list domains: %w", err)
	}
	return out, nil
}

// GetTenantDomain reads one of a tenant's domains.
func (db *DB) GetTenantDomain(ctx context.Context, tenantID, id uuid.UUID) (TenantDomain, error) {
	var d TenantDomain
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		d, err = scanDomain(tx.QueryRow(ctx, `select `+domainCols+` `+domainFrom+`
			where d.tenant_id = $1 and d.id = $2`, tenantID, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDomainNotFound
		}
		return err
	})
	if err != nil {
		if errors.Is(err, ErrDomainNotFound) {
			return TenantDomain{}, err
		}
		return TenantDomain{}, fmt.Errorf("store: get domain: %w", err)
	}
	return d, nil
}

// AddTenantDomain adds an unverified domain with the token its TXT record
// must carry.
func (db *DB) AddTenantDomain(ctx context.Context, tenantID uuid.UUID, domain, token string, by uuid.UUID) (TenantDomain, error) {
	id := NewID()
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_domains (id, tenant_id, domain, token, created_by)
			values ($1, $2, $3, $4, $5)`, id, tenantID, domain, token, by)
		return err
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return TenantDomain{}, ErrDomainExists
		}
		return TenantDomain{}, fmt.Errorf("store: add domain: %w", err)
	}
	return db.GetTenantDomain(ctx, tenantID, id)
}

// RecordDomainCheck stores a check's outcome. verified true marks the domain
// verified (keeping the first verification time); a domain another workspace
// already holds is ErrDomainTaken and stays unverified.
func (db *DB) RecordDomainCheck(ctx context.Context, tenantID, id uuid.UUID, verified bool, checkErr string, by uuid.UUID, now time.Time) (TenantDomain, error) {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var tag pgconn.CommandTag
		var err error
		if verified {
			tag, err = tx.Exec(ctx, `
				update tenant_domains
				set verified_at = coalesce(verified_at, $3), verified_by = coalesce(verified_by, $4),
				    last_checked_at = $3, last_error = null
				where tenant_id = $1 and id = $2`, tenantID, id, now, by)
		} else {
			tag, err = tx.Exec(ctx, `
				update tenant_domains
				set last_checked_at = $3, last_error = $4
				where tenant_id = $1 and id = $2`, tenantID, id, now, nullable(clip(checkErr, 480)))
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrDomainNotFound
		}
		return nil
	})
	if err != nil {
		var pgErr *pgconn.PgError
		switch {
		case errors.As(err, &pgErr) && pgErr.Code == "23505":
			return TenantDomain{}, ErrDomainTaken
		case errors.Is(err, ErrDomainNotFound):
			return TenantDomain{}, err
		}
		return TenantDomain{}, fmt.Errorf("store: record domain check: %w", err)
	}
	return db.GetTenantDomain(ctx, tenantID, id)
}

// ErrNetBIOSTaken is a NetBIOS name another of the workspace's domains is
// already mapped from.
var ErrNetBIOSTaken = errors.New("store: that NetBIOS name is already mapped to another domain")

// SetDomainNetBIOS maps (or, with "", unmaps) the NetBIOS domain whose
// sign-ins are this domain's people, writing the audit row in the same
// The caller has checked the domain is verified and the name's shape, and
// audits the change; the schema checks the shape again, and an unverified
// domain can only be unmapped.
func (db *DB) SetDomainNetBIOS(ctx context.Context, tenantID, id uuid.UUID, name string) (TenantDomain, error) {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update tenant_domains set netbios_name = nullif($3, '')
			where tenant_id = $1 and id = $2 and (verified_at is not null or $3 = '')`, tenantID, id, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrDomainNotFound
		}
		return nil
	})
	if err != nil {
		var pgErr *pgconn.PgError
		switch {
		case errors.As(err, &pgErr) && pgErr.Code == "23505":
			return TenantDomain{}, ErrNetBIOSTaken
		case errors.Is(err, ErrDomainNotFound):
			return TenantDomain{}, err
		}
		return TenantDomain{}, fmt.Errorf("store: set domain netbios name: %w", err)
	}
	return db.GetTenantDomain(ctx, tenantID, id)
}

// IdentityDomains is the workspace's NetBIOS -> verified email domain
// mapping, lower-cased (policy.IdentityDomains): what ties CORP\jdoe to
// jdoe@corp.example. Nil when nothing is mapped.
func (db *DB) IdentityDomains(ctx context.Context, tenantID uuid.UUID) (policy.IdentityDomains, error) {
	var out policy.IdentityDomains
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = IdentityDomainsTx(ctx, tx)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: identity domains: %w", err)
	}
	return out, nil
}

// IdentityDomainsTx is IdentityDomains inside a tenant transaction.
func IdentityDomainsTx(ctx context.Context, tx pgx.Tx) (policy.IdentityDomains, error) {
	rows, err := tx.Query(ctx, `select `+identityDomainCols+` `+identityDomainFrom)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out policy.IdentityDomains
	for rows.Next() {
		var nb, dom string
		if err := rows.Scan(&nb, &dom); err != nil {
			return nil, err
		}
		if out == nil {
			out = policy.IdentityDomains{}
		}
		out[nb] = dom
	}
	return out, rows.Err()
}

// identityDomainCols/From is the mapping as SQL rows (nb, dom), lower-cased,
// verified domains only: shared by IdentityDomainsTx and the directory-group
// count (ListDirectoryGroups) so both read the same mapping.
const (
	identityDomainCols = `lower(netbios_name) as nb, lower(domain) as dom`
	identityDomainFrom = `from tenant_domains where netbios_name is not null and verified_at is not null`
)

// DeleteTenantDomain removes a domain, verified or not. Removing a verified
// domain stops sign-in discovery for it; it does not touch the corporate
// domain list, which is edited on its own.
func (db *DB) DeleteTenantDomain(ctx context.Context, tenantID, id uuid.UUID) (TenantDomain, error) {
	d, err := db.GetTenantDomain(ctx, tenantID, id)
	if err != nil {
		return TenantDomain{}, err
	}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `delete from tenant_domains where tenant_id = $1 and id = $2`, tenantID, id)
		return err
	})
	if err != nil {
		return TenantDomain{}, fmt.Errorf("store: delete domain: %w", err)
	}
	return d, nil
}

// TenantSlugForVerifiedDomain resolves a verified email domain to the slug of
// the workspace that verified it, for sign-in discovery. Unauthenticated
// callers reach this, so it runs in the system context and answers only for
// verified domains. ok is false for anything else.
func (db *DB) TenantSlugForVerifiedDomain(ctx context.Context, domain string) (slug string, ok bool, err error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return "", false, nil
	}
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select t.slug from tenant_domains d join tenants t on t.id = d.tenant_id
			where d.domain = $1 and d.verified_at is not null
			limit 1`, domain).Scan(&slug)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: domain discovery: %w", err)
	}
	return slug, true, nil
}

// VerifiedDomainSummary is how many domains a tenant has verified, and the
// first one with when -- the onboarding step.
func (db *DB) VerifiedDomainSummary(ctx context.Context, tenantID uuid.UUID) (count int, first string, at *time.Time, err error) {
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select count(*) from tenant_domains where verified_at is not null`).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			return nil
		}
		var t time.Time
		if err := tx.QueryRow(ctx, `
			select domain, verified_at from tenant_domains where verified_at is not null
			order by verified_at limit 1`).Scan(&first, &t); err != nil {
			return err
		}
		at = &t
		return nil
	})
	if err != nil {
		return 0, "", nil, fmt.Errorf("store: verified domains: %w", err)
	}
	return count, first, at, nil
}
