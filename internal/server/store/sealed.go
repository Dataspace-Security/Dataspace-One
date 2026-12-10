package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SealedValue is one row's ciphertext, with enough context to name it in a
// report and nothing more.
//
// There is deliberately no field for the plaintext. The only caller opens these
// to find out whether they open, and a struct with somewhere to put a tenant's
// CA private key is a struct somebody will eventually log.
type SealedValue struct {
	// Kind is the column this came from, e.g. "tenant CA private key".
	Kind string
	// TenantID and Label identify the row for an operator reading a failure.
	TenantID uuid.UUID
	Label    string
	Sealed   []byte
	// Retired marks a key that has been rotated out.
	//
	// It matters because issuance and bundle signing only ever load the *active*
	// key, and verification uses public keys stored in the clear -- so a retired
	// private key is never opened again. Reporting one as a failure would leave
	// the check permanently red on any deployment that has ever rotated a key,
	// and a check that is always red is one people stop reading.
	Retired bool
	// rowID and source locate the row for a rekey. Unexported: a caller outside
	// this package has no business addressing a sealed row directly, and the only
	// writer is Rekey below.
	rowID  uuid.UUID
	source int
}

// AllSealedValues returns every value in the database that is encrypted under
// the deployment key.
//
// System-scoped and cross-tenant, because the question it answers is about the
// deployment: after a restore, can this key still open everything, or has the
// backup come back with rows from one era and a key from another. Per-tenant
// queries would answer it one tenant at a time and miss the tenant nobody
// thought to check.
//
// events.evidence is not here. Despite what the column comment in
// 0005_events.sql says, it is not sealed under this key -- it is masked JSON
// written by the endpoint (see decision.captureEvidence), and the masking is the
// protection. Including it would report a failure that is not one.
func (db *DB) AllSealedValues(ctx context.Context) ([]SealedValue, error) {
	return db.sealedValues(ctx, uuid.Nil)
}

// sealedColumns is every column in the schema encrypted under the deployment
// key.
//
// One query per column rather than a union, so that adding a sealed column and
// forgetting this list is a visible omission rather than a silently shorter
// answer. Each carries a $1 tenant predicate that is a no-op when the caller
// wants the whole deployment.
var sealedColumns = []struct {
	kind string
	// list selects tenant_id, a human label, the ciphertext, whether the row is
	// retired, and the row's own key. $1 is the tenant filter, null for all.
	list string
	// reseal writes a new ciphertext back to one row by that key. Only the
	// sealed column is ever written, so a rekey cannot disturb anything else.
	reseal string
}{
	{
		kind: "tenant CA private key",
		list: `
			select tenant_id, common_name, private_key, retired_at is not null, id
			from tenant_cas
			where private_key is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update tenant_cas set private_key = $2 where id = $1`,
	},
	{
		kind: "bundle signing key",
		list: `
			select tenant_id,
			       'created ' || to_char(created_at, 'YYYY-MM-DD') ||
			       case when retired_at is null then '' else ' (retired)' end,
			       private_key, retired_at is not null, id
			from tenant_signing_keys
			where $1::uuid is null or tenant_id = $1`,
		reseal: `update tenant_signing_keys set private_key = $2 where id = $1`,
	},
	{
		kind: "patch bundle signing key",
		// Deployment-wide, not tenant-scoped: patch_signing_key has no
		// tenant_id (migration 0068), so it reports a nil tenant and is only
		// listed when the caller wants the whole deployment ($1 is null). A
		// per-tenant sweep never touches it, which is correct -- it belongs to
		// the deployment, like deployment_key. The `private` column is the
		// KEK-sealed ed25519 signing key (pki.SigningKey); missing it here
		// would leave it behind on a KEK rotation (the file's warning).
		list: `
			select '00000000-0000-0000-0000-000000000000'::uuid,
			       'patch signer created ' || to_char(created_at, 'YYYY-MM-DD') ||
			       case when retired_at is null then '' else ' (retired)' end,
			       private, retired_at is not null, id
			from patch_signing_key
			where $1::uuid is null`,
		reseal: `update patch_signing_key set private = $2 where id = $1`,
	},
	{
		kind: "exact-match dataset salt",
		list: `
			select tenant_id, name, salt_sealed, false, id from edm_datasets
			where salt_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update edm_datasets set salt_sealed = $2 where id = $1`,
	},
	{
		kind: "SIEM destination secret",
		list: `
			select tenant_id, name, secret_sealed, false, id from siem_destinations
			where secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update siem_destinations set secret_sealed = $2 where id = $1`,
	},
	{
		kind: "identity provider client secret",
		// tenant_oidc is keyed by tenant_id: one identity provider per tenant.
		list: `
			select tenant_id, coalesce(issuer, 'oidc'), client_secret, false, tenant_id
			from tenant_oidc
			where client_secret is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update tenant_oidc set client_secret = $2 where tenant_id = $1`,
	},
	{
		kind: "agent uninstall key",
		// One per tenant (0097). Codes are derived from it, so a KEK rotation
		// that left it behind would make every uninstall code unrevealable.
		list: `
			select tenant_id, 'generation ' || code_generation, uninstall_key_sealed, false, tenant_id
			from agent_security_settings
			where $1::uuid is null or tenant_id = $1`,
		reseal: `update agent_security_settings set uninstall_key_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "agent previous uninstall key",
		// Kept one rotation back so a device that has not checked in since can
		// still be removed with the code it accepts. Retired: nothing but a
		// reveal for such a device opens it, and a failure must not block a
		// rekey.
		list: `
			select tenant_id, 'generation ' || (code_generation - 1), previous_key_sealed, true, tenant_id
			from agent_security_settings
			where previous_key_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update agent_security_settings set previous_key_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "exception code key",
		// One per tenant (0102). Every device's offline-code key is derived
		// from it, so a KEK rotation that left it behind would leave nobody
		// able to issue an offline exception code.
		list: `
			select tenant_id, 'offline exception codes', key_sealed, false, tenant_id
			from exception_code_keys
			where $1::uuid is null or tenant_id = $1`,
		reseal: `update exception_code_keys set key_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "ticketing destination credential",
		// A webhook signing key, or since 0111 a ServiceNow password or
		// OAuth secret, a Jira API token or personal access token.
		list: `
			select tenant_id, name, secret_sealed, false, id from ticketing_destinations
			where secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update ticketing_destinations set secret_sealed = $2 where id = $1`,
	},
	{
		kind: "clean-up link key",
		// One per tenant (0111). Signs the links file owners confirm a
		// clean-up task with; left behind, every link already sent stops
		// working.
		list: `
			select tenant_id, 'clean-up links', key_sealed, false, tenant_id
			from cleanup_link_keys
			where $1::uuid is null or tenant_id = $1`,
		reseal: `update cleanup_link_keys set key_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "webhook signing secret",

		list: `
			select tenant_id, url, secret_sealed, false, id from webhook_endpoints
			where $1::uuid is null or tenant_id = $1`,
		reseal: `update webhook_endpoints set secret_sealed = $2 where id = $1`,
	},
	{
		kind: "webhook previous signing secret",
		// Retired once previous_valid_until passes: nothing signs with it
		// after that, so one that no longer opens must not block a rekey.
		list: `
			select tenant_id, url, previous_secret_sealed,
			       coalesce(previous_valid_until < now(), true), id
			from webhook_endpoints
			where previous_secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update webhook_endpoints set previous_secret_sealed = $2 where id = $1`,
	},
	{
		kind: "retrieved file",
		// A file a device uploaded for an incident (0113), held until its
		// retrieval expires (at most 30 days) and then cleared. Left behind
		// by a rekey, an analyst could no longer open one still in date.
		list: `
			select tenant_id, path, content_sealed, false, id from file_retrievals
			where content_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update file_retrievals set content_sealed = $2 where id = $1`,
	},
	{
		kind: "report pack redaction key",
		// One per tenant (0356). The HMAC key stable pseudonyms in redacted
		// compliance packs are derived under; left behind by a rekey, every
		// new pack would start a fresh pseudonym space and cross-pack joins
		// the regulator depends on would silently break.
		list: `
			select tenant_id, 'created ' || to_char(created_at, 'YYYY-MM-DD'), key_sealed, false, tenant_id
			from report_pack_redaction
			where $1::uuid is null or tenant_id = $1`,
		reseal: `update report_pack_redaction set key_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "MDM read token",
		// The bearer used only for the Intune or Jamf posture read (0375).
		list: `
			select tenant_id, kind, token_sealed, false, tenant_id
			from mdm_connection
			where $1::uuid is null or tenant_id = $1`,
		reseal: `update mdm_connection set token_sealed = $2 where tenant_id = $1`,
	},
	// Added with the 2026-12 PRD work: every KEK-sealed credential or key
	// those features store. A missing entry would leave the column on the
	// old key after a rotation and unreadable once that key is retired.
	{
		kind: "discovery source credential",
		// Keyed (tenant_id, kind): the row key is a stable uuid of the two.
		list: `
			select tenant_id, kind, secret_sealed, false, md5(tenant_id::text || ':' || kind)::uuid
			from discovery_sources
			where secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update discovery_sources set secret_sealed = $2
			where md5(tenant_id::text || ':' || kind)::uuid = $1`,
	},
	{
		kind: "file encryption key",
		list: `
			select tenant_id, 'file key', key_sealed, false, id from tenant_file_keys
			where key_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update tenant_file_keys set key_sealed = $2 where id = $1`,
	},
	{
		kind: "cloud connector credential",
		list: `
			select tenant_id, name, secret_sealed, false, id from cloud_connectors
			where secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update cloud_connectors set secret_sealed = $2 where id = $1`,
	},
	{
		kind: "LDAP sign-in bind password",
		list: `
			select tenant_id, url, bind_password_sealed, false, tenant_id from tenant_ldap_signin
			where bind_password_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update tenant_ldap_signin set bind_password_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "event stream signing secret",
		list: `
			select tenant_id, name, secret_sealed, false, id from stream_consumers
			where secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update stream_consumers set secret_sealed = $2 where id = $1`,
	},
	{
		kind: "patch diagnostics key",
		list: `
			select tenant_id, 'diagnostics ' || id::text, sealed_key, false, id from patch_diagnostics
			where sealed_key is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update patch_diagnostics set sealed_key = $2 where id = $1`,
	},
	{
		kind: "escrowed disk recovery secret",
		list: `
			select tenant_id, kind || ' ' || coalesce(volume, ''), sealed_secret, false, id from encryption_escrow
			where sealed_secret is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update encryption_escrow set sealed_secret = $2 where id = $1`,
	},
	{
		kind: "disk escrow request key",
		list: `
			select tenant_id, 'escrow request ' || id::text, sealed_key, false, id from encryption_requests
			where sealed_key is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update encryption_requests set sealed_key = $2 where id = $1`,
	},
	{
		kind: "connected tool credential",
		list: `
			select tenant_id, name, secret_sealed, false, id from tool_connections
			where secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update tool_connections set secret_sealed = $2 where id = $1`,
	},
	{
		kind: "infrastructure device credential",
		list: `
			select tenant_id, name, secret_sealed, false, id from infra_targets
			where secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update infra_targets set secret_sealed = $2 where id = $1`,
	},
	{
		kind: "infrastructure configuration backup",
		list: `
			select tenant_id, 'backup ' || id::text, content_sealed, false, id from infra_config_backups
			where content_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update infra_config_backups set content_sealed = $2 where id = $1`,
	},
	{
		kind: "container registry credential",
		list: `
			select tenant_id, name, secret_sealed, false, id from container_registries
			where secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update container_registries set secret_sealed = $2 where id = $1`,
	},
	{
		kind: "Kubernetes service-account token",
		list: `
			select tenant_id, name, token_sealed, false, id from k8s_clusters
			where token_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update k8s_clusters set token_sealed = $2 where id = $1`,
	},
	{
		kind: "fingerprint salt",
		list: `
			select tenant_id, name, salt_sealed, false, id from fingerprints
			where salt_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update fingerprints set salt_sealed = $2 where id = $1`,
	},
	{
		kind: "alert route secret",
		list: `
			select tenant_id, 'alert route ' || id::text, secret_sealed, false, id from notification_routes
			where secret_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update notification_routes set secret_sealed = $2 where id = $1`,
	},
	{
		kind: "code index connection token",
		list: `
			select tenant_id, 'code index connection', token_sealed, false, tenant_id from indexed_source
			where token_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update indexed_source set token_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "image registry connection token",
		list: `
			select tenant_id, 'image registry connection', token_sealed, false, tenant_id from image_source
			where token_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update image_source set token_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "cloud inventory connection token",
		list: `
			select tenant_id, 'cloud inventory connection', token_sealed, false, tenant_id from cloud_source
			where token_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update cloud_source set token_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "HR leavers connection token",
		list: `
			select tenant_id, 'HR leavers connection', token_sealed, false, tenant_id from hr_source
			where token_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update hr_source set token_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "secret manager connection token",
		list: `
			select tenant_id, 'secret manager connection', token_sealed, false, tenant_id from secret_source
			where token_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update secret_source set token_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "SaaS locations connection token",
		list: `
			select tenant_id, 'SaaS locations connection', token_sealed, false, tenant_id from saas_source
			where token_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update saas_source set token_sealed = $2 where tenant_id = $1`,
	},
	{
		kind: "vector store connection token",
		list: `
			select tenant_id, 'vector store connection', token_sealed, false, tenant_id from vector_source
			where token_sealed is not null and ($1::uuid is null or tenant_id = $1)`,
		reseal: `update vector_source set token_sealed = $2 where tenant_id = $1`,
	},
}

func (db *DB) sealedValues(ctx context.Context, only uuid.UUID) ([]SealedValue, error) {
	// uuid.Nil means "every tenant". Passed as SQL null rather than as a zero
	// uuid so the predicate is plainly a no-op, instead of quietly matching a
	// tenant whose id happens to be all zeroes.
	var arg any
	if only != uuid.Nil {
		arg = only
	}

	var out []SealedValue
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		for i, src := range sealedColumns {
			rows, err := tx.Query(ctx, src.list, arg)
			if err != nil {
				return fmt.Errorf("%s: %w", src.kind, err)
			}
			for rows.Next() {
				v := SealedValue{Kind: src.kind, source: i}
				if err := rows.Scan(&v.TenantID, &v.Label, &v.Sealed, &v.Retired, &v.rowID); err != nil {
					rows.Close()
					return fmt.Errorf("%s: %w", src.kind, err)
				}
				out = append(out, v)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", src.kind, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("store: list sealed values: %w", err)
	}
	return out, nil
}

// SealedValuesFor returns one tenant's sealed values.
//
// The Compliance Center's counterpart to AllSealedValues: an auditor is asking
// about this tenant, and running the deployment-wide sweep on every page load
// would open every other customer's secrets to answer it.
func (db *DB) SealedValuesFor(ctx context.Context, tenantID uuid.UUID) ([]SealedValue, error) {
	if tenantID == uuid.Nil {
		return nil, ErrNoTenant
	}
	return db.sealedValues(ctx, tenantID)
}

// PendingMigrations returns the embedded migrations this database has not
// applied.
//
// A restore that predates the running binary is the case worth catching: the
// schema is missing columns the code selects, and the first symptom is a query
// failing on a page nobody visited yet.
func (db *DB) PendingMigrations(ctx context.Context) ([]string, error) {
	names, err := migrationNames()
	if err != nil {
		return nil, err
	}

	applied := map[string]bool{}
	err = db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select name from schema_migrations`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			applied[name] = true
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: read schema_migrations: %w", err)
	}

	var pending []string
	for _, name := range names {
		if !applied[name] {
			pending = append(pending, name)
		}
	}
	return pending, nil
}

// Rekey re-seals every value in the database under a new key.
//
// # One transaction, or none of it
//
// The failure this must never produce is the one the deployment key check exists
// to catch: a database half readable by one key and half by another, with no row
// recording which. So every value is re-sealed in a single transaction along
// with the canary that names the key. If anything fails -- one value that will
// not open, a dropped connection, the process killed -- the whole thing rolls
// back and the database is still entirely on the old key.
//
// The row counts make that affordable. A deployment holds one CA and a handful
// of signing keys per tenant, plus datasets and destinations: thousands of small
// rows at the top end, not millions.
//
// # The system role, deliberately
//
// This is offline maintenance across every tenant, and dlp_app cannot even read
// tenant_signing_keys. The tenant boundary is not being enforced here because
// the operation is defined as crossing it.
//
// # What it will not do
//
// Re-seal a value it cannot open. reseal returns an error naming the row instead,
// because a rekey that silently dropped a secret would destroy exactly what it
// was run to protect. Retired keys are the one exception: nothing loads them
// again (see SealedValue.Retired), so one that no longer opens is left as it is
// and counted.
func (db *DB) Rekey(ctx context.Context, reseal func(SealedValue) ([]byte, error), canary, fingerprint []byte) (RekeyResult, error) {
	var res RekeyResult

	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var values []SealedValue
		for i, src := range sealedColumns {
			rows, err := tx.Query(ctx, src.list, nil)
			if err != nil {
				return fmt.Errorf("%s: %w", src.kind, err)
			}
			for rows.Next() {
				v := SealedValue{Kind: src.kind, source: i}
				if err := rows.Scan(&v.TenantID, &v.Label, &v.Sealed, &v.Retired, &v.rowID); err != nil {
					rows.Close()
					return fmt.Errorf("%s: %w", src.kind, err)
				}
				values = append(values, v)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", src.kind, err)
			}
		}

		res.Tenants = map[uuid.UUID]int{}
		for _, v := range values {
			next, err := reseal(v)
			if err != nil {
				if v.Retired {
					res.SkippedRetired++
					continue
				}
				return fmt.Errorf("%s for tenant %s (%s): %w", v.Kind, v.TenantID, v.Label, err)
			}
			if _, err := tx.Exec(ctx, sealedColumns[v.source].reseal, v.rowID, next); err != nil {
				return fmt.Errorf("write %s for tenant %s: %w", v.Kind, v.TenantID, err)
			}
			res.Resealed++
			res.Tenants[v.TenantID]++
		}

		// The canary moves with them. Written here rather than by a second call
		// so that a database can never be left holding values under the new key
		// and a canary naming the old one -- which would make every subsequent
		// start refuse, on a deployment that is actually fine.
		_, err := tx.Exec(ctx, `
			insert into deployment_key (id, canary, fingerprint)
			values (1, $1, $2)
			on conflict (id) do update
			set canary = excluded.canary, fingerprint = excluded.fingerprint`,
			canary, fingerprint)
		return err
	})
	if err != nil {
		return RekeyResult{}, fmt.Errorf("store: rekey: %w", err)
	}
	return res, nil
}

// RekeyResult is what a rotation moved.
type RekeyResult struct {
	Resealed int
	// SkippedRetired counts rotated-out keys that the old key could not open
	// either. Nothing loads them, so they are left alone rather than blocking a
	// rotation the deployment needs.
	SkippedRetired int
	// Tenants maps each tenant to how many of its values moved, so the rotation
	// can be recorded in each one's audit log.
	Tenants map[uuid.UUID]int
}
