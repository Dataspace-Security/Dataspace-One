package store

import (
	"context"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CreateTenant provisions a tenant.
//
// System-scoped by necessity: there is no tenant to bind to until this row
// exists. This is one of the few legitimate uses of the BYPASSRLS pool.
func (db *DB) CreateTenant(ctx context.Context, slug, name, edition string) (Tenant, error) {
	t := Tenant{ID: NewID(), Slug: slug, Name: name, Edition: edition}
	if t.Edition == "" {
		t.Edition = "saas"
	}

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into tenants (id, slug, name, edition)
			values ($1, $2, $3, $4)
			returning created_at`,
			t.ID, t.Slug, t.Name, t.Edition,
		).Scan(&t.CreatedAt)
	})
	if isUniqueViolation(err) {
		// The id is fresh, so the clash is the slug.
		return Tenant{}, ErrSlugTaken
	}
	if err != nil {
		return Tenant{}, fmt.Errorf("store: create tenant: %w", err)
	}
	return t, nil
}

// GetTenant reads the caller's own tenant. RLS makes any other tenant's id
// return pgx.ErrNoRows rather than a row, so no explicit check is needed here --
// which is the entire point of putting the boundary in the database.
func (db *DB) GetTenant(ctx context.Context, tenantID uuid.UUID) (Tenant, error) {
	var t Tenant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, slug, name, edition, created_at
			from tenants
			where id = $1`, tenantID,
		).Scan(&t.ID, &t.Slug, &t.Name, &t.Edition, &t.CreatedAt)
	})
	if err != nil {
		return Tenant{}, err
	}
	return t, nil
}

func (db *DB) CreateUser(ctx context.Context, u User) (User, error) {
	u.ID = NewID()
	if u.Role == "" {
		u.Role = "analyst"
	}
	err := db.InTenant(ctx, u.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into users (id, tenant_id, email, display_name, role, may_view_evidence)
			values ($1, $2, $3, $4, $5, $6)`,
			u.ID, u.TenantID, u.Email, u.DisplayName, u.Role, u.MayViewEvidence)
		return err
	})
	if err != nil {
		return User{}, fmt.Errorf("store: create user: %w", err)
	}
	return u, nil
}

// ResolveTenantSlug turns what a person typed into a sign-in form's
// Organisation field into the slug of the live tenant they mean.
//
// People type the name they know their workspace by, not its identifier:
// "QA Operator Demo" for qa-operator-demo, or "ACME-Bank" for acme-bank. Every
// slug lookup on the sign-in path is exact, so without this those requests
// matched no tenant and, by design, said nothing about it: the code simply
// never arrived. In order, it accepts:
//
//  1. the slug in any letter case;
//  2. the slug form of the input (slugForm, the signup slugify of it), so
//     "QA Operator Demo" finds qa-operator-demo;
//  3. the tenant's display name in any letter case, only when exactly one live
//     tenant has it. Names are not unique; an ambiguous one resolves to none.
//
// pgx.ErrNoRows when nothing matches. System-scoped for the reason FindUser
// is: no tenant is known yet. It reveals nothing to the caller on its own --
// the sign-in endpoints answer the same whether or not it found a tenant.
func (db *DB) ResolveTenantSlug(ctx context.Context, input, slugForm string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", pgx.ErrNoRows
	}
	type candidate struct {
		slug string
		rank int // 1 exact slug (any case), 2 slug form, 3 display name
	}
	var found []candidate
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select slug,
			       case when lower(slug) = lower($1) then 1
			            when $2 <> '' and lower(slug) = $2 then 2
			            else 3 end as rank
			from tenants
			where deleted_at is null
			  and (lower(slug) = lower($1)
			       or ($2 <> '' and lower(slug) = $2)
			       or lower(btrim(name)) = lower($1))
			order by rank, slug
			limit 3`,
			input, strings.ToLower(slugForm))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c candidate
			if err := rows.Scan(&c.slug, &c.rank); err != nil {
				return err
			}
			found = append(found, c)
		}
		return rows.Err()
	})
	if err != nil {
		return "", fmt.Errorf("store: resolve tenant slug: %w", err)
	}
	if len(found) == 0 {
		return "", pgx.ErrNoRows
	}
	if found[0].rank < 3 {
		return found[0].slug, nil
	}
	// Only display-name matches from here: one tenant, or none.
	if len(found) > 1 {
		return "", pgx.ErrNoRows
	}
	return found[0].slug, nil
}

// FindUser looks up a user by tenant slug and email.
//
// System-scoped, and one of the few places that legitimately is: authentication
// happens before a tenant is known, so there is no tenant to bind to yet. This
// is the only cross-tenant read on the login path, it matches on an exact slug
// and email, and it returns one row.
func (db *DB) FindUser(ctx context.Context, tenantSlug, email string) (User, error) {
	var u User
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select u.id, u.tenant_id, u.email, coalesce(u.display_name, ''),
			       u.role, u.may_view_evidence, u.disabled
			from users u
			join tenants t on t.id = u.tenant_id
			where t.slug = $1 and u.email = $2 and t.deleted_at is null`,
			tenantSlug, email,
		).Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role, &u.MayViewEvidence, &u.Disabled)
	})
	if err != nil {
		return User{}, err
	}
	if u.Disabled {
		return User{}, pgx.ErrNoRows
	}
	return u, nil
}

// ListUsers lists a tenant's human console users.
//
// Excludes service accounts (see service_accounts.go's ListServiceAccounts):
// the compliance probes that call this to bound the admin population and
// measure evidence-access grants (internal/server/compliance/probes.go) are
// asking about standing human access, and a service account answering either
// would skew both silently.
func (db *DB) ListUsers(ctx context.Context, tenantID uuid.UUID) ([]User, error) {
	var out []User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// No tenant predicate beyond is_service_account. That is deliberate:
		// RLS supplies the tenant scoping, and a test in isolation_test.go
		// proves that omitting it is safe.
		rows, err := tx.Query(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role, may_view_evidence, disabled
			from users
			where not is_service_account
			order by email`)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var u User
			if err := rows.Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName,
				&u.Role, &u.MayViewEvidence, &u.Disabled); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// FindUserByID looks a user up within a tenant.
//
// Tenant-scoped rather than global: RLS means another tenant's user id simply
// does not resolve here, so a caller cannot use this to confirm that an id
// exists somewhere in the system.
func (db *DB) FindUserByID(ctx context.Context, tenantID, userID uuid.UUID) (User, error) {
	var u User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role,
			       may_view_evidence, disabled
			from users where id = $1`, userID,
		).Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role,
			&u.MayViewEvidence, &u.Disabled)
	})
	return u, err
}

// TenantWorkingHours is a tenant's ordinary working week, in its own timezone.
type TenantWorkingHours struct {
	StartMinute int
	EndMinute   int
	Days        int
	Timezone    string
}

// WorkingHours reads the tenant's working week.
//
// System-scoped: ingest authenticates a device, not a console user, and the
// tenant row is not visible under the agent's principal.
func (db *DB) WorkingHours(ctx context.Context, tenantID uuid.UUID) (TenantWorkingHours, error) {
	var w TenantWorkingHours
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select work_start_minute, work_end_minute, work_days, work_timezone
			from tenants where id = $1`, tenantID).
			Scan(&w.StartMinute, &w.EndMinute, &w.Days, &w.Timezone)
	})
	if err != nil {
		return TenantWorkingHours{}, fmt.Errorf("store: working hours: %w", err)
	}
	return w, nil
}

// SetWorkingHours records the tenant's working week.
//
// Validated here as well as by the column constraints: a start at or after the
// end would make every hour of every day count as outside, which quietly adds
// points to every event in the deployment rather than failing visibly.
func (db *DB) SetWorkingHours(ctx context.Context, tenantID uuid.UUID, w TenantWorkingHours) error {
	if w.StartMinute < 0 || w.EndMinute > 1440 || w.StartMinute >= w.EndMinute {
		return fmt.Errorf("store: working hours must start before they end")
	}
	if w.Days < 0 || w.Days > 127 {
		return fmt.Errorf("store: working days is a 7-bit mask")
	}
	if _, err := time.LoadLocation(w.Timezone); err != nil {
		return fmt.Errorf("store: unknown timezone %q", w.Timezone)
	}

	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update tenants
			set work_start_minute = $2, work_end_minute = $3,
			    work_days = $4, work_timezone = $5
			where id = $1`,
			tenantID, w.StartMinute, w.EndMinute, w.Days, w.Timezone)
		return err
	})
}

// RiskTicketThreshold reads the tenant's risk-score auto-file-ticket
// threshold -- nil when the tenant has not opted in.
//
// System-scoped, the same reasoning WorkingHours already gives: the sweep
// that reads this (internal/server/maintenance) has no console-session
// tenant context of its own.
func (db *DB) RiskTicketThreshold(ctx context.Context, tenantID uuid.UUID) (*int, error) {
	var threshold *int
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select risk_ticket_threshold from tenants where id = $1`, tenantID).
			Scan(&threshold)
	})
	if err != nil {
		return nil, fmt.Errorf("store: risk ticket threshold: %w", err)
	}
	return threshold, nil
}

// SetRiskTicketThreshold records the tenant's risk-score auto-file-ticket
// threshold, or clears it when threshold is nil.
//
// Validated here against risk.Score's own documented range ([0, 100],
// stated in that function's own doc comment) the same way SetWorkingHours
// validates its own shape before writing -- a threshold above 100 could
// never fire, and one below 0 would fire on every incident, neither of
// which is a real setting.
func (db *DB) SetRiskTicketThreshold(ctx context.Context, tenantID uuid.UUID, threshold *int) error {
	if threshold != nil && (*threshold < 0 || *threshold > 100) {
		return fmt.Errorf("store: risk ticket threshold must be between 0 and 100")
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update tenants set risk_ticket_threshold = $2 where id = $1`,
			tenantID, threshold)
		return err
	})
}

// PrivilegedUsers reads the tenant's configured list of privileged actor
// identifiers -- the fuel for risk.Input.PrivilegedUser, a factor declared
// since the scorer was written and never reachable because nothing told the
// server which actor held elevated rights for a given tenant.
//
// System-scoped, the same reasoning WorkingHours already gives: ingest
// authenticates a device, not a console user, and the tenant row is not
// visible under the agent's principal.
func (db *DB) PrivilegedUsers(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var identifiers []string
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select privileged_users from tenants where id = $1`, tenantID).
			Scan(&identifiers)
	})
	if err != nil {
		return nil, fmt.Errorf("store: privileged users: %w", err)
	}
	return identifiers, nil
}

// SetPrivilegedUsers replaces the tenant's list wholesale -- a console
// settings form always submits the full list it is showing, not a delta.
//
// Validated here the same way SetWorkingHours validates its own shape
// before writing: an empty identifier or one long enough to be a mistake
// (a pasted paragraph, not a username) is rejected rather than stored, so
// a caller who got the input wrong sees why immediately instead of a
// scorer that silently never matches it. Duplicates are merged
// case-insensitively rather than rejected, since submitting the same name
// twice is a harmless mistake, not a malformed request.
func (db *DB) SetPrivilegedUsers(ctx context.Context, tenantID uuid.UUID, identifiers []string) error {
	if len(identifiers) > 500 {
		return fmt.Errorf("store: at most 500 privileged user identifiers")
	}
	cleaned := make([]string, 0, len(identifiers))
	seen := make(map[string]bool, len(identifiers))
	for _, id := range identifiers {
		id = strings.TrimSpace(id)
		if id == "" {
			return fmt.Errorf("store: privileged user identifier cannot be empty")
		}
		if len(id) > 320 {
			return fmt.Errorf("store: privileged user identifier exceeds 320 characters")
		}
		key := strings.ToLower(id)
		if seen[key] {
			continue
		}
		seen[key] = true
		cleaned = append(cleaned, id)
	}

	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update tenants set privileged_users = $2 where id = $1`,
			tenantID, cleaned)
		return err
	})
}

// EscalationContacts reads the tenant's configured notification list -- a
// manager or an on-call rotation to copy on an escalation email, beyond the
// incident's own assignee. docs/features/05-incident-response-risk.md's own
// SOAR-playbooks gap named this as unbuilt.
//
// System-scoped, the same reasoning WorkingHours already gives: the sweep
// that reads this (internal/server/maintenance) has no console-session
// tenant context of its own.
func (db *DB) EscalationContacts(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var emails []string
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select escalation_contact_emails from tenants where id = $1`, tenantID).
			Scan(&emails)
	})
	if err != nil {
		return nil, fmt.Errorf("store: escalation contacts: %w", err)
	}
	return emails, nil
}

// SetEscalationContacts replaces the tenant's list wholesale -- a console
// settings form always submits the full list it is showing, not a delta,
// the same reasoning SetPrivilegedUsers already gives for the identical
// shape.
//
// Validated with net/mail.ParseAddress rather than a hand-rolled pattern:
// an address a mail client would refuse to send to is not a setting worth
// storing, and the standard library already knows the shape better than a
// regex this codebase would have to maintain.
func (db *DB) SetEscalationContacts(ctx context.Context, tenantID uuid.UUID, emails []string) error {
	if len(emails) > 50 {
		return fmt.Errorf("store: at most 50 escalation contacts")
	}
	cleaned := make([]string, 0, len(emails))
	seen := make(map[string]bool, len(emails))
	for _, e := range emails {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		addr, err := mail.ParseAddress(e)
		if err != nil {
			return fmt.Errorf("store: invalid escalation contact email %q", e)
		}
		key := strings.ToLower(addr.Address)
		if seen[key] {
			continue
		}
		seen[key] = true
		cleaned = append(cleaned, addr.Address)
	}

	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update tenants set escalation_contact_emails = $2 where id = $1`,
			tenantID, cleaned)
		return err
	})
}
