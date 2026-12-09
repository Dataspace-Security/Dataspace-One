package store

// Policies list summary, provenance and discarding a draft (gaps GA20, GA22,
// GA25; migration 0180).

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PolicySummary is what the Policies list shows about one policy beyond its
// row: the line under its name, how often it matched in a window, where it
// came from and who changed it last.
type PolicySummary struct {
	ID          uuid.UUID `json:"id"`
	Description string    `json:"description"`
	TemplateID  string    `json:"template_id,omitempty"`
	// Matches is events this policy decided in the window, on any device
	// mode: the same events the event log lists under the policy.
	Matches int `json:"matches"`
	// LastChangedAt / LastChangedBy are the newest policy change in the audit
	// log (create, update, enable, disable, stage, discard), falling back to
	// the newest version's author for a policy with no such row. By is the
	// actor's email, empty when it is not known.
	LastChangedAt *time.Time `json:"last_changed_at,omitempty"`
	LastChangedBy string     `json:"last_changed_by"`
	LastChange    string     `json:"last_change,omitempty"`
}

// policyChangeActions are the audit actions that change a policy.
var policyChangeActions = []string{
	"policy.create", "policy.update", "policy.enable", "policy.disable",
	"policy.stage", "policy.discard_draft",
}

// PolicySummaries reads the summary of every policy in the tenant, counting
// matches from since.
func (db *DB) PolicySummaries(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]PolicySummary, error) {
	var out []PolicySummary
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with m as (
				select e.policy_id, count(*)::integer as n
				from events e
				where e.occurred_at >= $1 and e.policy_id is not null
				group by e.policy_id
			)
			select p.id, p.description, coalesce(p.template_id, ''),
			       coalesce(m.n, 0),
			       coalesce(a.occurred_at, v.created_at),
			       coalesce(a.actor_email, vu.email, ''),
			       coalesce(a.action, case when v.created_at is not null then 'policy.update' end, '')
			from policies p
			left join m on m.policy_id = p.id
			left join lateral (
				select al.occurred_at, al.actor_email, al.action
				from audit_log al
				where al.target_type = 'policy' and al.target_id = p.id::text
				  and al.action = any($2)
				order by al.occurred_at desc
				limit 1
			) a on true
			left join lateral (
				select pv.created_at, pv.created_by
				from policy_versions pv
				where pv.policy_id = p.id
				order by pv.version desc
				limit 1
			) v on true
			left join users vu on vu.id = v.created_by
			order by p.eval_order, p.id`, since, policyChangeActions)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s PolicySummary
			if err := rows.Scan(&s.ID, &s.Description, &s.TemplateID, &s.Matches,
				&s.LastChangedAt, &s.LastChangedBy, &s.LastChange); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: policy summaries: %w", err)
	}
	return out, nil
}

// SetPolicyDescriptionTx changes the line shown under a policy's name, inside
// a transaction the caller holds. SetPolicyDescription is the one-transaction
// form.
func (db *DB) SetPolicyDescriptionTx(ctx context.Context, tx pgx.Tx, policyID uuid.UUID, description string) error {
	tag, err := tx.Exec(ctx, `update policies set description = $2 where id = $1`, policyID, description)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (db *DB) SetPolicyDescription(ctx context.Context, tenantID, policyID uuid.UUID, description string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.SetPolicyDescriptionTx(ctx, tx, policyID, description)
	})
}

// SetPolicyTemplateTx records the catalogue template a policy was created
// from, inside a transaction the caller holds. SetPolicyTemplate is the
// one-transaction form.
func (db *DB) SetPolicyTemplateTx(ctx context.Context, tx pgx.Tx, policyID uuid.UUID, templateID string) error {
	tag, err := tx.Exec(ctx, `update policies set template_id = nullif($2, '') where id = $1`, policyID, templateID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (db *DB) SetPolicyTemplate(ctx context.Context, tenantID, policyID uuid.UUID, templateID string) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.SetPolicyTemplateTx(ctx, tx, policyID, templateID)
	})
}

// TemplateUse is one policy created from a catalogue template.
type TemplateUse struct {
	TemplateID string    `json:"template_id"`
	PolicyID   uuid.UUID `json:"policy_id"`
	PolicyName string    `json:"policy_name"`
	Enabled    bool      `json:"enabled"`
}

// PolicyTemplateUses lists every policy that records the template it came
// from.
func (db *DB) PolicyTemplateUses(ctx context.Context, tenantID uuid.UUID) ([]TemplateUse, error) {
	out := []TemplateUse{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select template_id, id, name, enabled from policies
			where template_id is not null
			order by template_id, name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var u TemplateUse
			if err := rows.Scan(&u.TemplateID, &u.PolicyID, &u.PolicyName, &u.Enabled); err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, err
}

// ErrNoDraft is a discard of a policy whose current version already is the
// one the live bundle carries.
var ErrNoDraft = errors.New("store: the policy has no draft to discard")

// DraftDiscard says what a discard did.
type DraftDiscard struct {
	// From is the draft version discarded; To is the live version the policy
	// now points at again.
	From      int   `json:"from"`
	To        int   `json:"to"`
	Discarded []int `json:"discarded"`
}

// LiveSettings are the settings the live bundle carries for a policy, which
// a discard puts back beside its document.
type LiveSettings struct {
	Version   int
	Name      string
	Severity  string
	EvalOrder int
}

// DiscardPolicyDraft points a policy back at the version the live bundle
// carries, with the name, severity and order the bundle carries, and records
// every version it steps over as discarded.
//
// It never touches a bundle, a rollout or a device: the live bundle already
// carries live.Version, so the next publish ships exactly what devices run
// now for this policy. No version row is deleted -- policy_versions is
// append-only -- and the next save allocates a number past the discarded
// ones (PublishVersion), so a version number is never reused.
func (db *DB) DiscardPolicyDraft(ctx context.Context, tenantID, policyID uuid.UUID, live LiveSettings, by *uuid.UUID) (DraftDiscard, error) {
	var out DraftDiscard
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var current int
		if err := tx.QueryRow(ctx,
			`select current_version from policies where id = $1 for update`, policyID).Scan(&current); err != nil {
			return err
		}
		if current <= live.Version {
			return ErrNoDraft
		}
		var exists bool
		if err := tx.QueryRow(ctx,
			`select exists (select 1 from policy_versions where policy_id = $1 and version = $2)`,
			policyID, live.Version).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("store: live version %d of the policy is not on record", live.Version)
		}

		rows, err := tx.Query(ctx, `
			select pv.version from policy_versions pv
			where pv.policy_id = $1 and pv.version > $2 and pv.version <= $3
			  and not exists (select 1 from policy_version_discards d
			                  where d.policy_id = pv.policy_id and d.version = pv.version)
			order by pv.version`, policyID, live.Version, current)
		if err != nil {
			return err
		}
		var versions []int
		for rows.Next() {
			var v int
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return err
			}
			versions = append(versions, v)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, v := range versions {
			if _, err := tx.Exec(ctx, `
				insert into policy_version_discards (tenant_id, policy_id, version, reverted_to, discarded_by)
				values ($1, $2, $3, $4, $5)`, tenantID, policyID, v, live.Version, by); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			update policies
			set current_version = $2, name = $3, severity = $4, eval_order = $5, updated_at = now()
			where id = $1`, policyID, live.Version, live.Name, live.Severity, live.EvalOrder); err != nil {
			return err
		}
		out = DraftDiscard{From: current, To: live.Version, Discarded: versions}
		if out.Discarded == nil {
			out.Discarded = []int{}
		}
		return nil
	})
	if policyNameTaken(err) {
		return DraftDiscard{}, ErrPolicyNameTaken
	}
	return out, err
}

// DiscardedVersions returns the versions of a policy that were discarded.
func (db *DB) DiscardedVersions(ctx context.Context, tenantID, policyID uuid.UUID) (map[int]bool, error) {
	out := map[int]bool{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select version from policy_version_discards where policy_id = $1`, policyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v int
			if err := rows.Scan(&v); err != nil {
				return err
			}
			out[v] = true
		}
		return rows.Err()
	})
	return out, err
}

// DirectoryGroup is a directory (SCIM) group as a policy scope picker shows
// it.
type DirectoryGroup struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	Members int       `json:"members"`
	// Unmatched counts the members no device has reported as its signed-in
	// user under a form policy.IdentityMatches ties to their address: the
	// address itself, or DOMAIN\name where the workspace mapped DOMAIN to
	// the address's verified domain (0241). A bare login never counts, nor
	// an unmapped domain. A rule scoped to the group cannot be enforced for
	// them on any device seen so far, and the policy editor says so rather
	// than fail open in silence.
	Unmatched int `json:"unmatched"`
}

// ListDirectoryGroups lists the tenant's live directory groups with how many
// active people each holds and how many of them no device has reported.
//
// Pre-aggregated, so its cost is members + devices rather than groups x
// members x devices (final review 2, L-6): seen is every address a device
// has reported, directly or as a mapped DOMAIN\name (identitySeenSQL, the
// SQL form of policy.IdentityMatches for an address), computed once and
// hash-joined against the members by lower(email).
func (db *DB) ListDirectoryGroups(ctx context.Context, tenantID uuid.UUID) ([]DirectoryGroup, error) {
	out := []DirectoryGroup{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with seen as (`+identitySeenSQL+`),
			counts as (
				select m.group_id,
				       count(*)::integer as members,
				       count(*) filter (where s.k is null)::integer as unmatched
				from scim_group_members m
				join users u on u.id = m.user_id and u.tenant_id = m.tenant_id and u.removed_at is null
				left join seen s on s.k = lower(btrim(u.email))
				group by m.group_id)
			, synced as (
				select m.group_id,
				       count(*)::integer as members,
				       count(*) filter (where s.k is null)::integer as unmatched
				from directory_sync_members m
				left join seen s on s.k = lower(btrim(m.email))
				group by m.group_id)
			select * from (
			select g.id, g.display_name as name, coalesce(c.members, 0), coalesce(c.unmatched, 0)
			from scim_groups g
			left join counts c on c.group_id = g.id
			where g.removed_at is null
			union all
			select d.id, d.name, coalesce(y.members, 0), coalesce(y.unmatched, 0)
			from directory_sync_groups d
			left join synced y on y.group_id = d.id
			) all_groups
			order by lower(all_groups.name)`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g DirectoryGroup
			if err := rows.Scan(&g.ID, &g.Name, &g.Members, &g.Unmatched); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// identitySeenSQL is, as one column k, every lower-cased address an
// address-named subject would match on some device under
// policy.IdentityMatches: each device's reported user as written (an exact
// match), and each DOMAIN\login whose NetBIOS domain (before the last "\")
// the workspace mapped to a verified email domain, as login@domain (the
// part after the last "\"). A bare login contributes only itself, which no
// address equals. Distinct, so the join cannot multiply members.
// TestIdentitySQLAgreesWithPolicy (store) and
// TestADirectoryGroupScopesAPolicyAndExpandsAtPublish (api) check it agrees
// with the Go rule.
const identitySeenSQL = `
	select lower(btrim(f.primary_user)) as k
	from device_facts f where btrim(f.primary_user) <> ''
	union
	select lower(regexp_replace(btrim(f.primary_user), '^.*\\', '')) || '@' || m.dom
	from device_facts f
	join (select ` + identityDomainCols + ` ` + identityDomainFrom + `) m
	  on m.nb = lower(regexp_replace(btrim(f.primary_user), '\\[^\\]*$', ''))
	where position('\' in f.primary_user) > 0
	  and regexp_replace(btrim(f.primary_user), '^.*\\', '') <> ''`

// DirectoryGroupMembers maps each named directory group id to its active
// members' email addresses -- the user an endpoint reports, which a policy's
// subject.users matches. A group that does not exist, was removed, or is
// empty maps to nothing.
func (db *DB) DirectoryGroupMembers(ctx context.Context, tenantID uuid.UUID, ids []string) (map[string][]string, error) {
	out := map[string][]string{}
	var parsed []uuid.UUID
	for _, raw := range ids {
		if id, err := uuid.Parse(raw); err == nil {
			parsed = append(parsed, id)
		}
	}
	if len(parsed) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select g.id, u.email
			from scim_groups g
			join scim_group_members m on m.group_id = g.id and m.tenant_id = g.tenant_id
			join users u on u.id = m.user_id and u.tenant_id = m.tenant_id
			where g.id = any($1) and g.removed_at is null and u.removed_at is null
			union all
			-- Directory sync (0417): a synced group's members are addresses.
			select m.group_id, m.email
			from directory_sync_members m
			where m.group_id = any($1)
			order by 1, 2`, parsed)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var email string
			if err := rows.Scan(&id, &email); err != nil {
				return err
			}
			out[id.String()] = append(out[id.String()], email)
		}
		return rows.Err()
	})
	return out, err
}

// DirectoryGroupsExist reports which of the named ids are live directory
// groups of the tenant.
func (db *DB) DirectoryGroupsExist(ctx context.Context, tenantID uuid.UUID, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	var parsed []uuid.UUID
	for _, raw := range ids {
		if id, err := uuid.Parse(raw); err == nil {
			parsed = append(parsed, id)
		}
	}
	if len(parsed) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from scim_groups where id = any($1) and removed_at is null
			union all
			select id from directory_sync_groups where id = any($1)`, parsed)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out[id.String()] = true
		}
		return rows.Err()
	})
	return out, err
}
