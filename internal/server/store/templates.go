package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PRD 45 (0412): partner templates.

// TemplateOverridable is what a template may let customers set themselves,
// by kind.
var TemplateOverridable = map[string]bool{"enabled": true, "severity": true, "stage": true, "eval_order": true}

// PlaybookOverridable is what a playbook template may let customers set.
var PlaybookOverridable = map[string]bool{"enabled": true, "min_severity": true, "min_risk": true}

var (
	ErrTemplateNotFound = errors.New("store: template not found")
	ErrTemplateName     = errors.New("store: a template with that name already exists")
)

// PartnerTemplate is a template with its latest version.
type PartnerTemplate struct {
	ID            uuid.UUID `json:"id"`
	PartnerID     uuid.UUID `json:"partner_id"`
	PartnerName   string    `json:"partner_name,omitempty"`
	Kind          string    `json:"kind"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	CreatedAt     time.Time `json:"created_at"`
	LatestVersion int       `json:"latest_version"`
	Overridable   []string  `json:"overridable"`
	LatestNotes   string    `json:"latest_notes,omitempty"`
	// Adoptions (partner side): how many customers follow it.
	Adoptions int `json:"adoptions"`
	// AdoptedVersion (customer side): the version this customer follows, 0
	// when it has not adopted the template.
	AdoptedVersion int `json:"adopted_version,omitempty"`
}

// TemplateVersion is one published version.
type TemplateVersion struct {
	TemplateID  uuid.UUID       `json:"template_id"`
	Kind        string          `json:"kind"`
	Version     int             `json:"version"`
	Document    json.RawMessage `json:"document"`
	Overridable []string        `json:"overridable"`
	Notes       string          `json:"notes"`
	PublishedAt time.Time       `json:"published_at"`
	PublishedBy string          `json:"published_by"`
}

// Template kinds (0412, 0416).
const (
	TemplatePolicies  = "policies"
	TemplatePlaybooks = "playbooks"
)

// CreateTemplate names a new template in a partner workspace. kind is
// TemplatePolicies (the default) or TemplatePlaybooks.
func (db *DB) CreateTemplate(ctx context.Context, partnerID uuid.UUID, kind, name, description, by string, now time.Time) (PartnerTemplate, error) {
	if kind == "" {
		kind = TemplatePolicies
	}
	if kind != TemplatePolicies && kind != TemplatePlaybooks {
		return PartnerTemplate{}, fmt.Errorf("store: a template is of policies or playbooks")
	}
	t := PartnerTemplate{ID: NewID(), PartnerID: partnerID, Kind: kind, Name: strings.TrimSpace(name),
		Description: strings.TrimSpace(description), CreatedAt: now, Overridable: []string{}}
	if t.Name == "" || len(t.Name) > 120 || len(t.Description) > 2000 {
		return PartnerTemplate{}, fmt.Errorf("store: a template needs a name of up to 120 characters")
	}
	err := db.InTenant(ctx, partnerID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into partner_templates (id, partner_tenant_id, kind, name, description, created_at, created_by)
			values ($1, $2, $3, $4, $5, $6, $7)`, t.ID, partnerID, kind, t.Name, t.Description, now, by)
		return err
	})
	if isUniqueViolation(err) {
		return PartnerTemplate{}, ErrTemplateName
	}
	return t, err
}

// PublishTemplateVersion adds the next version. Versions never change once
// published: a customer adopting version 3 adopts exactly what was reviewed.
func (db *DB) PublishTemplateVersion(ctx context.Context, partnerID, templateID uuid.UUID, document []byte, overridable []string, notes, by string, now time.Time) (int, error) {
	kind, err := db.PartnerTemplateKind(ctx, partnerID, templateID)
	if err != nil {
		return 0, err
	}
	allowed := TemplateOverridable
	if kind == TemplatePlaybooks {
		allowed = PlaybookOverridable
	}
	for _, f := range overridable {
		if !allowed[f] {
			return 0, fmt.Errorf("store: %q cannot be overridable in a %s template", f, kind)
		}
	}
	if len(notes) > 2000 {
		return 0, fmt.Errorf("store: release notes are longer than 2000 characters")
	}
	var v int
	err = db.InTenant(ctx, partnerID, func(ctx context.Context, tx pgx.Tx) error {
		var archived *time.Time
		if err := tx.QueryRow(ctx, `select archived_at from partner_templates where id = $1 for update`, templateID).Scan(&archived); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTemplateNotFound
			}
			return err
		}
		if archived != nil {
			return ErrTemplateNotFound
		}
		if err := tx.QueryRow(ctx, `select coalesce(max(version), 0) + 1 from partner_template_versions where template_id = $1`, templateID).Scan(&v); err != nil {
			return err
		}
		if overridable == nil {
			overridable = []string{}
		}
		_, err := tx.Exec(ctx, `
			insert into partner_template_versions (template_id, partner_tenant_id, version, document, overridable, notes, published_at, published_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8)`, templateID, partnerID, v, document, overridable, notes, now, by)
		return err
	})
	return v, err
}

// ArchiveTemplate stops a template being offered. Customers that adopted it
// keep their policies; they can no longer adopt a new version of it.
func (db *DB) ArchiveTemplate(ctx context.Context, partnerID, templateID uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, partnerID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update partner_templates set archived_at = $2 where id = $1 and archived_at is null`, templateID, now)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrTemplateNotFound
		}
		return err
	})
}

const templateLatest = `
	select t.id, t.partner_tenant_id, p.name as partner_name, t.kind, t.name, t.description, t.created_at,
	       coalesce(v.version, 0) as latest_version, coalesce(v.overridable, '{}') as overridable,
	       coalesce(v.notes, '') as notes
	from partner_templates t
	join tenants p on p.id = t.partner_tenant_id
	left join lateral (select version, overridable, notes from partner_template_versions
	                   where template_id = t.id order by version desc limit 1) v on true`

// PartnerTemplates lists a partner's live templates with how many customers
// follow each.
func (db *DB) PartnerTemplates(ctx context.Context, partnerID uuid.UUID) ([]PartnerTemplate, error) {
	var out []PartnerTemplate
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select x.*, (select count(*) from customer_template_adoptions a
			             join partner_customers l on l.customer_tenant_id = a.customer_tenant_id
			                  and l.partner_tenant_id = $1 and l.revoked_at is null
			             where a.template_id = x.id)
			from (`+templateLatest+` where t.partner_tenant_id = $1 and t.archived_at is null) x
			order by x.name`, partnerID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t PartnerTemplate
			if err := rows.Scan(&t.ID, &t.PartnerID, &t.PartnerName, &t.Kind, &t.Name, &t.Description, &t.CreatedAt,
				&t.LatestVersion, &t.Overridable, &t.LatestNotes, &t.Adoptions); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// CustomerTemplates lists the templates a customer is offered: the live,
// published templates of every partner it is actively linked to, with the
// version it follows.
func (db *DB) CustomerTemplates(ctx context.Context, customerID uuid.UUID) ([]PartnerTemplate, error) {
	var out []PartnerTemplate
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select x.*, coalesce((select a.version from customer_template_adoptions a
			                      where a.customer_tenant_id = $1 and a.template_id = x.id), 0)
			from (`+templateLatest+`
			      join partner_customers l on l.partner_tenant_id = t.partner_tenant_id
			           and l.customer_tenant_id = $1 and l.revoked_at is null
			      where t.archived_at is null) x
			where x.latest_version > 0
			order by x.name`, customerID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t PartnerTemplate
			if err := rows.Scan(&t.ID, &t.PartnerID, &t.PartnerName, &t.Kind, &t.Name, &t.Description, &t.CreatedAt,
				&t.LatestVersion, &t.Overridable, &t.LatestNotes, &t.AdoptedVersion); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// TemplateVersionFor reads a version as a customer may: only of a live
// template from a partner it is actively linked to. version 0 is the latest.
func (db *DB) TemplateVersionFor(ctx context.Context, customerID, templateID uuid.UUID, version int) (TemplateVersion, error) {
	var v TemplateVersion
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select v.template_id, t.kind, v.version, v.document, v.overridable, v.notes, v.published_at, v.published_by
			from partner_template_versions v
			join partner_templates t on t.id = v.template_id and t.archived_at is null
			join partner_customers l on l.partner_tenant_id = t.partner_tenant_id
			     and l.customer_tenant_id = $1 and l.revoked_at is null
			where v.template_id = $2 and ($3 = 0 or v.version = $3)
			order by v.version desc limit 1`, customerID, templateID, version).
			Scan(&v.TemplateID, &v.Kind, &v.Version, &v.Document, &v.Overridable, &v.Notes, &v.PublishedAt, &v.PublishedBy)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrTemplateNotFound
		}
		return err
	})
	return v, err
}

// TemplateAdoption is a customer following a template.
type TemplateAdoption struct {
	TemplateID  uuid.UUID                             `json:"template_id"`
	Version     int                                   `json:"version"`
	Overrides   map[string]map[string]json.RawMessage `json:"overrides"`
	PolicyNames []string                              `json:"policy_names"`
	AdoptedAt   time.Time                             `json:"adopted_at"`
	AdoptedBy   string                                `json:"adopted_by"`
}

// Adoptions lists every template a customer follows.
func (db *DB) Adoptions(ctx context.Context, customerID uuid.UUID) ([]TemplateAdoption, error) {
	var out []TemplateAdoption
	err := db.InTenant(ctx, customerID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select template_id, version, overrides, policy_names, adopted_at, adopted_by
			from customer_template_adoptions where customer_tenant_id = $1`, customerID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a TemplateAdoption
			var ov []byte
			if err := rows.Scan(&a.TemplateID, &a.Version, &ov, &a.PolicyNames, &a.AdoptedAt, &a.AdoptedBy); err != nil {
				return err
			}
			_ = json.Unmarshal(ov, &a.Overrides)
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// SaveAdoption records that a customer follows a template version.
func (db *DB) SaveAdoption(ctx context.Context, customerID uuid.UUID, a TemplateAdoption) error {
	ov, err := json.Marshal(a.Overrides)
	if err != nil {
		return err
	}
	if a.PolicyNames == nil {
		a.PolicyNames = []string{}
	}
	return db.InTenant(ctx, customerID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into customer_template_adoptions (customer_tenant_id, template_id, version, overrides, policy_names, adopted_at, adopted_by)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (customer_tenant_id, template_id) do update
			set version = excluded.version, overrides = excluded.overrides, policy_names = excluded.policy_names,
			    adopted_at = excluded.adopted_at, adopted_by = excluded.adopted_by`,
			customerID, a.TemplateID, a.Version, ov, a.PolicyNames, a.AdoptedAt, a.AdoptedBy)
		return err
	})
}

// DeleteAdoption stops following a template. The policies stay, as the
// customer's own.
func (db *DB) DeleteAdoption(ctx context.Context, customerID, templateID uuid.UUID) error {
	return db.InTenant(ctx, customerID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from customer_template_adoptions where customer_tenant_id = $1 and template_id = $2`, customerID, templateID)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrTemplateNotFound
		}
		return err
	})
}

// PartnerTemplateKind is a partner's own template's kind.
func (db *DB) PartnerTemplateKind(ctx context.Context, partnerID, templateID uuid.UUID) (string, error) {
	var kind string
	err := db.InTenant(ctx, partnerID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select kind from partner_templates where id = $1`, templateID).Scan(&kind)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrTemplateNotFound
	}
	return kind, err
}
