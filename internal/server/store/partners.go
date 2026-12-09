package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PRD 45 (0411): partners, their staff, and their customers.

// Partner staff roles, and the customer-tenant role each acts with (before
// the link's max_role caps it).
const (
	PartnerAdmin    = "partner_admin"
	PartnerAnalyst  = "partner_analyst"
	PartnerReadOnly = "partner_readonly"
)

var (
	ErrNotPartner        = errors.New("store: this workspace is not a partner")
	ErrNoPartnerLink     = errors.New("store: no active partner link to that customer")
	ErrPartnerScope      = errors.New("store: this staff member does not cover that customer")
	ErrLinkCodeInvalid   = errors.New("store: the link code is not valid")
	ErrPartnerEmailClash = errors.New("store: the customer already has a user with the partner user's address")
)

// roleRank orders customer roles; partner users never become owners.
var roleRank = map[string]int{"auditor": 1, "analyst": 2, "admin": 3}

// PartnerCustomerRole is the role a staff member acts with in a customer:
// their partner role's equivalent, capped by the customer's max_role.
func PartnerCustomerRole(staffRole, maxRole string) string {
	r := map[string]string{PartnerAdmin: "admin", PartnerAnalyst: "analyst", PartnerReadOnly: "auditor"}[staffRole]
	if r == "" {
		return ""
	}
	if roleRank[r] > roleRank[maxRole] {
		return maxRole
	}
	return r
}

// PartnerUserEmail is the address of the partner user a staff member acts as
// in a customer tenant. It cannot receive mail, so nobody can request a
// sign-in code for it: the only way in is entering from the partner.
func PartnerUserEmail(partnerSlug string, staffID uuid.UUID) string {
	return fmt.Sprintf("partner-%s@%s.partner.invalid", strings.ReplaceAll(staffID.String(), "-", "")[:12], partnerSlug)
}

// IsPartner reports whether a tenant is a partner.
func (db *DB) IsPartner(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	var p bool
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select partner from tenants where id = $1 and deleted_at is null`, tenantID).Scan(&p)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return p, err
}

// SetPartner marks or unmarks a tenant as a partner (a platform act).
// Unmarking revokes every link it holds.
func (db *DB) SetPartner(ctx context.Context, tenantID uuid.UUID, partner bool, now time.Time) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update tenants set partner = $2 where id = $1 and deleted_at is null`, tenantID, partner)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		if !partner {
			if _, err := tx.Exec(ctx, `
				update partner_customers set revoked_at = $2, revoked_by = 'platform'
				where partner_tenant_id = $1 and revoked_at is null`, tenantID, now); err != nil {
				return err
			}
			return endPartnerSessions(ctx, tx, tenantID, nil, nil, now)
		}
		return nil
	})
}

// endPartnerSessions revokes partner-user sessions: of this partner, for one
// staff member (or all), in one customer (or all), and disables those users
// when a link ended. Called with a system transaction.
func endPartnerSessions(ctx context.Context, tx pgx.Tx, partnerID uuid.UUID, staffID, customerID *uuid.UUID, now time.Time) error {
	_, err := tx.Exec(ctx, `
		update sessions s set revoked_at = $4
		from users u
		where u.tenant_id = s.tenant_id and u.id = s.user_id and s.revoked_at is null
		  and u.partner_tenant_id = $1
		  and ($2::uuid is null or u.partner_staff_id = $2)
		  and ($3::uuid is null or u.tenant_id = $3)`, partnerID, staffID, customerID, now)
	return err
}

// PartnerStaff is one staff member's partner role and reach.
type PartnerStaff struct {
	UserID       uuid.UUID   `json:"user_id"`
	Email        string      `json:"email"`
	Role         string      `json:"role"`
	AllCustomers bool        `json:"all_customers"`
	Customers    []uuid.UUID `json:"customers"`
}

// PutPartnerStaff sets a staff member's role and reach, and ends their
// sessions in customers: a narrowed role or scope takes effect at once.
func (db *DB) PutPartnerStaff(ctx context.Context, partnerID, userID uuid.UUID, role string, all bool, customers []uuid.UUID, now time.Time) error {
	switch role {
	case PartnerAdmin, PartnerAnalyst, PartnerReadOnly:
	default:
		return fmt.Errorf("store: unknown partner role %q", role)
	}
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `
			select exists (select 1 from users u join tenants t on t.id = u.tenant_id
			               where u.tenant_id = $1 and u.id = $2 and t.partner and not u.disabled
			                 and u.removed_at is null and not u.is_service_account and u.partner_tenant_id is null)`,
			partnerID, userID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrNotPartner
		}
		if _, err := tx.Exec(ctx, `
			insert into partner_staff (partner_tenant_id, user_id, role, all_customers, updated_at)
			values ($1, $2, $3, $4, $5)
			on conflict (partner_tenant_id, user_id) do update
			set role = excluded.role, all_customers = excluded.all_customers, updated_at = excluded.updated_at`,
			partnerID, userID, role, all, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from partner_staff_customers where partner_tenant_id = $1 and user_id = $2`, partnerID, userID); err != nil {
			return err
		}
		if !all && len(customers) > 0 {
			if _, err := tx.Exec(ctx, `
				insert into partner_staff_customers (partner_tenant_id, user_id, customer_tenant_id)
				select $1, $2, c from unnest($3::uuid[]) c
				where exists (select 1 from partner_customers l
				              where l.partner_tenant_id = $1 and l.customer_tenant_id = c and l.revoked_at is null)`,
				partnerID, userID, customers); err != nil {
				return err
			}
		}
		return endPartnerSessions(ctx, tx, partnerID, &userID, nil, now)
	})
}

// RemovePartnerStaff takes a staff member's partner role away.
func (db *DB) RemovePartnerStaff(ctx context.Context, partnerID, userID uuid.UUID, now time.Time) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from partner_staff where partner_tenant_id = $1 and user_id = $2`, partnerID, userID); err != nil {
			return err
		}
		return endPartnerSessions(ctx, tx, partnerID, &userID, nil, now)
	})
}

// ListPartnerStaff lists a partner's staff.
func (db *DB) ListPartnerStaff(ctx context.Context, partnerID uuid.UUID) ([]PartnerStaff, error) {
	var out []PartnerStaff
	err := db.InTenant(ctx, partnerID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select ps.user_id, u.email, ps.role, ps.all_customers,
			       coalesce(array(select c.customer_tenant_id from partner_staff_customers c
			                      where c.partner_tenant_id = ps.partner_tenant_id and c.user_id = ps.user_id), '{}')
			from partner_staff ps join users u on u.tenant_id = ps.partner_tenant_id and u.id = ps.user_id
			where ps.partner_tenant_id = $1 order by u.email`, partnerID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s PartnerStaff
			if err := rows.Scan(&s.UserID, &s.Email, &s.Role, &s.AllCustomers, &s.Customers); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	return out, err
}

// PartnerLink is a partner-customer link with both names.
type PartnerLink struct {
	PartnerID    uuid.UUID  `json:"partner_id"`
	PartnerName  string     `json:"partner_name"`
	PartnerSlug  string     `json:"partner_slug"`
	CustomerID   uuid.UUID  `json:"customer_id"`
	CustomerName string     `json:"customer_name"`
	CustomerSlug string     `json:"customer_slug"`
	MaxRole      string     `json:"max_role"`
	How          string     `json:"how"`
	LinkedAt     time.Time  `json:"linked_at"`
	LinkedBy     string     `json:"linked_by"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokedBy    string     `json:"revoked_by,omitempty"`
	// Organization is the customer organisation the workspace belongs to,
	// if any, so a partner sees one customer's workspaces together.
	Organization string `json:"organization,omitempty"`
}

func scanLinks(rows pgx.Rows) ([]PartnerLink, error) {
	defer rows.Close()
	var out []PartnerLink
	for rows.Next() {
		var l PartnerLink
		if err := rows.Scan(&l.PartnerID, &l.PartnerName, &l.PartnerSlug, &l.CustomerID, &l.CustomerName,
			&l.CustomerSlug, &l.MaxRole, &l.How, &l.LinkedAt, &l.LinkedBy, &l.RevokedAt, &l.RevokedBy, &l.Organization); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

const linkSelect = `
	select l.partner_tenant_id, p.name, p.slug, l.customer_tenant_id, c.name, c.slug,
	       l.max_role, l.how, l.linked_at, l.linked_by, l.revoked_at, l.revoked_by,
	       coalesce((select o.name from organizations o where o.id = c.organization_id), '')
	from partner_customers l
	join tenants p on p.id = l.partner_tenant_id
	join tenants c on c.id = l.customer_tenant_id and c.deleted_at is null`

// PartnerCustomers lists a partner's active customers that a staff member
// reaches (staffID nil: all of them).
func (db *DB) PartnerCustomers(ctx context.Context, partnerID uuid.UUID, staffID *uuid.UUID) ([]PartnerLink, error) {
	var out []PartnerLink
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, linkSelect+`
			where l.partner_tenant_id = $1 and l.revoked_at is null
			  and ($2::uuid is null or exists (
			      select 1 from partner_staff ps where ps.partner_tenant_id = l.partner_tenant_id and ps.user_id = $2
			        and (ps.all_customers or exists (select 1 from partner_staff_customers sc
			             where sc.partner_tenant_id = ps.partner_tenant_id and sc.user_id = ps.user_id
			               and sc.customer_tenant_id = l.customer_tenant_id))))
			order by coalesce((select o.name from organizations o where o.id = c.organization_id), c.name), c.name`, partnerID, staffID)
		if err != nil {
			return err
		}
		out, err = scanLinks(rows)
		return err
	})
	return out, err
}

// CustomerPartners lists the partners linked to a customer, revoked ones too.
func (db *DB) CustomerPartners(ctx context.Context, customerID uuid.UUID) ([]PartnerLink, error) {
	var out []PartnerLink
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, linkSelect+` where l.customer_tenant_id = $1 order by l.revoked_at nulls first, l.linked_at desc`, customerID)
		if err != nil {
			return err
		}
		out, err = scanLinks(rows)
		return err
	})
	return out, err
}

// ProvisionCustomer creates a customer tenant linked to the partner.
func (db *DB) ProvisionCustomer(ctx context.Context, partnerID uuid.UUID, slug, name, by string, now time.Time) (Tenant, error) {
	if ok, err := db.IsPartner(ctx, partnerID); err != nil || !ok {
		if err == nil {
			err = ErrNotPartner
		}
		return Tenant{}, err
	}
	t, err := db.CreateTenant(ctx, slug, name, "")
	if err != nil {
		return Tenant{}, err
	}
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into partner_customers (partner_tenant_id, customer_tenant_id, max_role, linked_at, linked_by, how)
			values ($1, $2, 'admin', $3, $4, 'provisioned')`, partnerID, t.ID, now, by)
		return err
	})
	return t, err
}

// CreatePartnerLinkCode issues a one-time code a customer's administrator
// gives their partner. The plaintext is returned once.
func (db *DB) CreatePartnerLinkCode(ctx context.Context, customerID uuid.UUID, maxRole, by string, ttl time.Duration, now time.Time) (string, time.Time, error) {
	if roleRank[maxRole] == 0 {
		return "", time.Time{}, fmt.Errorf("store: max role must be admin, analyst or auditor")
	}
	if ttl <= 0 || ttl > 7*24*time.Hour {
		ttl = 72 * time.Hour
	}
	code, hash, err := pki.NewToken("dsone_plink_")
	if err != nil {
		return "", time.Time{}, err
	}
	exp := now.Add(ttl)
	err = db.InTenant(ctx, customerID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into partner_link_codes (id, customer_tenant_id, code_hash, max_role, created_by, created_at, expires_at)
			values ($1, $2, $3, $4, $5, $6, $7)`, NewID(), customerID, hash, maxRole, by, now, exp)
		return err
	})
	return code, exp, err
}

// RedeemPartnerLinkCode links the customer that issued code to the partner.
// One use; a link that was revoked is re-activated with the new limit.
func (db *DB) RedeemPartnerLinkCode(ctx context.Context, partnerID uuid.UUID, code, by string, now time.Time) (PartnerLink, error) {
	if ok, err := db.IsPartner(ctx, partnerID); err != nil || !ok {
		if err == nil {
			err = ErrNotPartner
		}
		return PartnerLink{}, err
	}
	var customerID uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var maxRole string
		err := tx.QueryRow(ctx, `
			update partner_link_codes set used_at = $2, used_by_partner = $3
			where code_hash = $1 and used_at is null and expires_at > $2 and customer_tenant_id <> $3
			returning customer_tenant_id, max_role`, pki.HashToken(strings.TrimSpace(code)), now, partnerID).
			Scan(&customerID, &maxRole)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLinkCodeInvalid
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			insert into partner_customers (partner_tenant_id, customer_tenant_id, max_role, linked_at, linked_by, how)
			values ($1, $2, $3, $4, $5, 'code')
			on conflict (partner_tenant_id, customer_tenant_id) do update
			set max_role = excluded.max_role, linked_at = excluded.linked_at, linked_by = excluded.linked_by,
			    how = 'code', revoked_at = null, revoked_by = ''`, partnerID, customerID, maxRole, now, by)
		return err
	})
	if err != nil {
		return PartnerLink{}, err
	}
	links, err := db.CustomerPartners(ctx, customerID)
	for _, l := range links {
		if l.PartnerID == partnerID {
			return l, err
		}
	}
	return PartnerLink{}, err
}

// RevokePartner ends a partner's access to a customer: the link is revoked,
// its partner users disabled and their sessions ended, in one transaction.
func (db *DB) RevokePartner(ctx context.Context, customerID, partnerID uuid.UUID, by string, now time.Time) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update partner_customers set revoked_at = $3, revoked_by = $4
			where customer_tenant_id = $1 and partner_tenant_id = $2 and revoked_at is null`, customerID, partnerID, now, by)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoPartnerLink
		}
		if _, err := tx.Exec(ctx, `
			update users set disabled = true where tenant_id = $1 and partner_tenant_id = $2`, customerID, partnerID); err != nil {
			return err
		}
		return endPartnerSessions(ctx, tx, partnerID, nil, &customerID, now)
	})
}

// SetPartnerMaxRole changes the most a customer allows a partner, ending the
// partner's sessions there so the new limit applies at once.
func (db *DB) SetPartnerMaxRole(ctx context.Context, customerID, partnerID uuid.UUID, maxRole string, now time.Time) error {
	if roleRank[maxRole] == 0 {
		return fmt.Errorf("store: max role must be admin, analyst or auditor")
	}
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update partner_customers set max_role = $3
			where customer_tenant_id = $1 and partner_tenant_id = $2 and revoked_at is null`, customerID, partnerID, maxRole)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNoPartnerLink
		}
		return endPartnerSessions(ctx, tx, partnerID, nil, &customerID, now)
	})
}

// PartnerEntry is what entering a customer resolves to.
type PartnerEntry struct {
	Customer Tenant
	User     User
	Role     string
}

// EnterCustomer resolves a staff member entering a customer: the link must
// be live and the staff member must reach that customer. It creates or
// updates their partner user there with the role they act with now.
func (db *DB) EnterCustomer(ctx context.Context, partnerID, staffID, customerID uuid.UUID) (PartnerEntry, error) {
	var e PartnerEntry
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var staffRole, maxRole, partnerSlug, partnerName string
		var all, listed bool
		err := tx.QueryRow(ctx, `
			select ps.role, ps.all_customers,
			       exists (select 1 from partner_staff_customers sc where sc.partner_tenant_id = ps.partner_tenant_id
			               and sc.user_id = ps.user_id and sc.customer_tenant_id = $3),
			       l.max_role, p.slug, p.name
			from partner_staff ps
			join tenants p on p.id = ps.partner_tenant_id and p.partner and p.deleted_at is null
			join users su on su.tenant_id = ps.partner_tenant_id and su.id = ps.user_id
			     and not su.disabled and su.removed_at is null
			join partner_customers l on l.partner_tenant_id = ps.partner_tenant_id
			     and l.customer_tenant_id = $3 and l.revoked_at is null
			where ps.partner_tenant_id = $1 and ps.user_id = $2`, partnerID, staffID, customerID).
			Scan(&staffRole, &all, &listed, &maxRole, &partnerSlug, &partnerName)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoPartnerLink
		}
		if err != nil {
			return err
		}
		if !all && !listed {
			return ErrPartnerScope
		}
		e.Role = PartnerCustomerRole(staffRole, maxRole)
		if err := tx.QueryRow(ctx, `select id, slug, name, edition, created_at from tenants where id = $1 and deleted_at is null`, customerID).
			Scan(&e.Customer.ID, &e.Customer.Slug, &e.Customer.Name, &e.Customer.Edition, &e.Customer.CreatedAt); err != nil {
			return err
		}
		email := PartnerUserEmail(partnerSlug, staffID)
		var staffEmail string
		_ = tx.QueryRow(ctx, `select email from users where tenant_id = $1 and id = $2`, partnerID, staffID).Scan(&staffEmail)
		display := staffEmail + " (" + partnerName + ")"
		err = tx.QueryRow(ctx, `
			insert into users (id, tenant_id, email, display_name, role, partner_tenant_id, partner_staff_id, email_verified_at)
			values ($1, $2, $3, $4, $5, $6, $7, now())
			on conflict (tenant_id, email) do update
			set role = excluded.role, display_name = excluded.display_name, disabled = false
			where users.partner_tenant_id = excluded.partner_tenant_id and users.partner_staff_id = excluded.partner_staff_id
			returning id`, NewID(), customerID, email, display, e.Role, partnerID, staffID).Scan(&e.User.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPartnerEmailClash
		}
		if err != nil {
			return err
		}
		e.User.TenantID, e.User.Email, e.User.Role = customerID, email, e.Role
		return nil
	})
	return e, err
}

// IsPartnerUser reports whether a user is a partner user (0411): an
// account a partner's staff member acts as inside this customer.
func (db *DB) IsPartnerUser(ctx context.Context, tenantID, userID uuid.UUID) (bool, error) {
	var yes bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select partner_tenant_id is not null from users where id = $1`, userID).Scan(&yes)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return yes, err
}

// PartnerStaffRole is a staff member's partner role, "" when they have none.
func (db *DB) PartnerStaffRole(ctx context.Context, partnerID, userID uuid.UUID) (string, error) {
	var role string
	err := db.InTenant(ctx, partnerID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select role from partner_staff where partner_tenant_id = $1 and user_id = $2`, partnerID, userID).Scan(&role)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return role, err
}

// CustomerRollup is one customer's headline numbers, each computed inside
// that customer's tenant: the partner view lists them side by side and never
// combines one customer's records with another's.
type CustomerRollup struct {
	WorkspaceCounts
	PatchCompliancePercent *float64 `json:"patch_compliance_percent"`
	PatchEndpoints         int      `json:"patch_endpoints"`
}

// PartnerCustomerRollup reads one customer's rollup.
func (db *DB) PartnerCustomerRollup(ctx context.Context, customerID uuid.UUID, now time.Time) (CustomerRollup, error) {
	var r CustomerRollup
	c, err := db.WorkspaceCounts(ctx, customerID, now)
	if err != nil {
		return r, err
	}
	r.WorkspaceCounts = c
	err = db.InTenant(ctx, customerID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select compliance_pct::float8, total from patch_fleet_daily
			where tenant_id = $1 order by date desc limit 1`, customerID).Scan(&r.PatchCompliancePercent, &r.PatchEndpoints)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return r, err
}
