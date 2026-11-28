package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DestinationGroup is a curated, named set of host patterns with a
// destination-kind tag, referenced by policies by name. See
// 0099_destination_groups.sql for why it is identified by slug: the policy
// document names it in text, so the name is the join.
type DestinationGroup struct {
	ID uuid.UUID `json:"-"`
	// TenantID is the owning workspace. RLS enforces the boundary; the field
	// is here so a raw row that ever escapes InTenant still carries it.
	TenantID uuid.UUID `json:"tenant_id"`
	// Slug is the name policies carry in destination.groups.
	Slug string `json:"slug"`
	// Name is the display name; the slug is the identity, the name is a
	// label. Two groups with the same name and different slugs may coexist.
	Name string `json:"name"`
	// Domains are the host patterns, matched the way destination.domains is:
	// "*.example.com" matches every subdomain and the bare domain.
	Domains []string `json:"domains"`
	// Kind is the type tag: one of policy.DestinationKinds, or "" when the
	// group matches on its host patterns only.
	Kind string `json:"kind,omitempty"`
	// AccountKind is whose account the destinations are: "personal",
	// "corporate" or "mixed". It keys the group, not an event: the endpoint
	// does not report which account is signed in, so the distinction a DLP
	// admin means by "personal Gmail versus the company Workspace" is
	// modelled on the group's own metadata and shown in the console. It
	// travels to the endpoint with the rule and is recorded on the event
	// that matched through it; it changes no matching.
	AccountKind string     `json:"account_kind"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	CreatedBy   *uuid.UUID `json:"created_by,omitempty"`
}

// Spec is the compiled form the bundle carries for one group: its host
// patterns, kind tag and account kind -- what a destination rule matched
// through it needs to know, and nothing more. It is the policy package's own
// type, so the bundle carries exactly what the endpoint and the manifest see.
func (g DestinationGroup) Spec() policy.DestinationGroupSpec {
	domains := g.Domains
	if domains == nil {
		domains = []string{}
	}
	return policy.DestinationGroupSpec{Slug: g.Slug, Domains: domains, Kind: g.Kind, AccountKind: g.AccountKind}
}

const destinationGroupColumns = `id, tenant_id, slug, name, domains, kind, account_kind,
	created_at, updated_at, created_by`

func scanDestinationGroup(row pgx.Row) (DestinationGroup, error) {
	var g DestinationGroup
	err := row.Scan(&g.ID, &g.TenantID, &g.Slug, &g.Name, &g.Domains, &g.Kind,
		&g.AccountKind, &g.CreatedAt, &g.UpdatedAt, &g.CreatedBy)
	return g, err
}

// PutDestinationGroup creates or replaces a group, matched by slug.
//
// Replace, not version: a group is a maintained list, and the question a
// change to it answers ("does the rule still catch this URL now") is about
// the list's contents today, not its history. The audit trail records who
// changed it; the bundle's manifest records what it compiled in.
func (db *DB) PutDestinationGroup(ctx context.Context, g DestinationGroup) (DestinationGroup, error) {
	if g.Domains == nil {
		g.Domains = []string{}
	}
	if g.AccountKind == "" {
		g.AccountKind = "mixed"
	}
	var out DestinationGroup
	err := db.InTenant(ctx, g.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = scanDestinationGroup(tx.QueryRow(ctx, `
			insert into destination_groups (id, tenant_id, slug, name, domains, kind, account_kind, created_by)
			values ($1, $2, $3, $4, $5, $6, $7, $8)
			on conflict (tenant_id, slug) do update
			set name = excluded.name, domains = excluded.domains, kind = excluded.kind,
			    account_kind = excluded.account_kind, updated_at = now()
			returning `+destinationGroupColumns,
			NewID(), g.TenantID, g.Slug, g.Name, g.Domains, g.Kind, g.AccountKind, g.CreatedBy))
		return err
	})
	if err != nil {
		return DestinationGroup{}, fmt.Errorf("store: put destination group: %w", err)
	}
	return out, nil
}

// GetDestinationGroup reads one by slug; pgx.ErrNoRows when absent.
func (db *DB) GetDestinationGroup(ctx context.Context, tenantID uuid.UUID, slug string) (DestinationGroup, error) {
	var g DestinationGroup
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		g, err = scanDestinationGroup(tx.QueryRow(ctx,
			`select `+destinationGroupColumns+` from destination_groups where slug = $1`, slug))
		return err
	})
	if err != nil {
		return DestinationGroup{}, err
	}
	return g, nil
}

// ListDestinationGroups returns a tenant's groups by slug.
func (db *DB) ListDestinationGroups(ctx context.Context, tenantID uuid.UUID) ([]DestinationGroup, error) {
	out := []DestinationGroup{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+destinationGroupColumns+` from destination_groups order by slug`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanDestinationGroup(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list destination groups: %w", err)
	}
	return out, nil
}

// DeleteDestinationGroup removes one by slug; pgx.ErrNoRows when absent.
// The API refuses the delete while an enabled policy names the group, for
// the same reason it does for datasets and detectors: the rule would ship to
// every agent and match no group.
func (db *DB) DeleteDestinationGroup(ctx context.Context, tenantID uuid.UUID, slug string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `delete from destination_groups where slug = $1`, slug)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// GroupSlugSpecs returns the compiled specs of the named groups, keyed by
// slug. A slug that was deleted between the two reads contributes nothing:
// the rule that named it simply matches no group, the same fail-open stance
// a deleted dataset takes.
func (db *DB) GroupSlugSpecs(ctx context.Context, tenantID uuid.UUID, slugs []string) (map[string]policy.DestinationGroupSpec, error) {
	out := make(map[string]policy.DestinationGroupSpec, len(slugs))
	if len(slugs) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select slug, domains, kind, account_kind
			from destination_groups where slug = any($1)`, slugs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var spec policy.DestinationGroupSpec
			if err := rows.Scan(&spec.Slug, &spec.Domains, &spec.Kind, &spec.AccountKind); err != nil {
				return err
			}
			if spec.Domains == nil {
				spec.Domains = []string{}
			}
			out[spec.Slug] = spec
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: destination group specs: %w", err)
	}
	return out, nil
}

// EnabledPoliciesNamingGroup names the enabled policies whose current rule
// matches on the given group slug. It is the delete-refusal list: the group
// goes away, these rules stop matching it.
func (db *DB) EnabledPoliciesNamingGroup(ctx context.Context, tenantID uuid.UUID, slug string) ([]string, error) {
	enabled, err := db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled policies: %w", err)
	}
	var names []string
	for _, p := range enabled {
		var doc policy.PolicyDocument
		if err := json.Unmarshal(p.Document, &doc); err != nil {
			return nil, fmt.Errorf("store: policy %s: %w", p.ID, err)
		}
		if destinationNamesGroup(doc.Match, slug) {
			names = append(names, p.Name)
		}
	}
	return names, nil
}

// destinationNamesGroup walks a condition the way the evaluator does and
// reports whether it names the group anywhere, however deep under all/any/not.
func destinationNamesGroup(c policy.Condition, slug string) bool {
	if c.Destination != nil && slices.Contains(c.Destination.Groups, slug) {
		return true
	}
	for _, sub := range c.All {
		if destinationNamesGroup(sub, slug) {
			return true
		}
	}
	for _, sub := range c.Any {
		if destinationNamesGroup(sub, slug) {
			return true
		}
	}
	if c.Not != nil && destinationNamesGroup(*c.Not, slug) {
		return true
	}
	return false
}
