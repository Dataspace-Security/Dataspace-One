// Package preflight answers one question: is this database usable by this
// process, right now, before it starts serving.
//
// # What it is for
//
// A restore. Somebody has pg_restored last night's dump onto a new host, set
// DLP_CA_KEK from whatever their runbook says, and needs to know whether it
// worked before the fleet reconnects. Generic PostgreSQL tooling can tell them
// the rows are there. It cannot tell them the rows are *openable*, which is the
// part that fails silently: a key from the wrong environment, a dump taken
// before a KEK rotation, a partial restore that brought events but not
// tenant_cas.
//
// It is also the honest answer to "do you test your backups". Restoration
// testing is an explicit control in ISO 27001 (A.8.13) and in the RBI framework,
// and "we ran the restore and the service started" is not evidence of much when
// the service starts happily against a database it cannot decrypt -- which it
// did, until internal/server/deploykey.
//
// # What it checks, and why each one
//
//	schema        every embedded migration applied. A restore that predates the
//	              running binary is missing columns the code selects, and the
//	              first symptom is a query failing on a page nobody visits.
//	deployment    the recorded canary opens. Cheap, and it is the check that
//	              tells a wrong key from a corrupt restore.
//	sealed        every sealed value in the database actually opens. This is the
//	              one nothing else covers: a canary written last week opens under
//	              a key that cannot open a CA sealed last year, if somebody has
//	              been through -accept-kek-change in between.
//	object store  (when one is configured) a sealed canary object is written,
//	              read back, opened, presigned if the backend can, and deleted.
//	              Reachability and credentials are the usual restore casualties.
//	patch repo    (when patch distribution has a store) a canary is published
//	              through the code path an approved package uses, re-hashed,
//	              and deleted.
//	patch key     the active patch_signing_key row opens under this process's key.
//	email relay   (when one is configured) the SMTP relay answers and accepts
//	              the From address a sign-in code would send from. A relay that
//	              is down or mis-credentialled leaves no trace in the sign-in
//	              attempt itself -- "the code never arrived" is otherwise
//	              indistinguishable from "no such account" -- so the trace lives
//	              in a probe an operator can run.
//	audit         every tenant's hash chain verifies. A chain that survived the
//	              round trip is strong evidence the dump was consistent; one that
//	              did not is evidence it was taken mid-write or edited.
//
// # What it never does
//
// Reports plaintext. Every check counts and names rows; none of them returns
// what it opened, and the struct it works with has nowhere to put it.
package preflight

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/deploykey"
	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Check is one question and its answer.
type Check struct {
	Name string
	// OK is false for a genuine failure. Skipped checks are OK with a Detail
	// saying why, because "we could not check" and "it is broken" are different
	// sentences and a report that conflates them is the sort this product
	// refuses elsewhere.
	OK      bool
	Skipped bool
	Detail  string
}

// Report is the whole run.
type Report struct {
	Checks []Check
}

// OK reports whether every check that ran passed.
func (r Report) OK() bool {
	for _, c := range r.Checks {
		if !c.OK {
			return false
		}
	}
	return true
}

// String renders the report for a terminal, one line per check.
func (r Report) String() string {
	var b strings.Builder
	for _, c := range r.Checks {
		mark := "ok      "
		switch {
		case !c.OK:
			mark = "FAILED  "
		case c.Skipped:
			mark = "skipped "
		}
		fmt.Fprintf(&b, "  %s %-22s %s\n", mark, c.Name, c.Detail)
	}
	if r.OK() {
		b.WriteString("\npreflight: this database is usable by this process\n")
	} else {
		b.WriteString("\npreflight: FAILED — do not put this deployment into service\n")
	}
	return b.String()
}

// Run performs every check. It never returns an error for a failed check --
// a failure is a result, and the caller wants all of them, not the first.
func Run(ctx context.Context, db *store.DB, sealer pki.Sealer) Report {
	return RunWith(ctx, db, sealer, Extras{})
}

// preflightTenant is the reserved platform namespace the canaries live under.
// It is a fixed value that is never a real tenant id, so a canary can neither
// collide with nor be mistaken for tenant data.
var preflightTenant = uuid.MustParse("00000000-0000-0000-0000-00000000f11e")

// Extras are the optional non-database dependencies. A nil store means the
// deployment does not use it, and its check is Skipped. The names are for the
// report only.
type Extras struct {
	Objects        objstore.Store
	ObjectsName    string
	PatchStore     objstore.Store
	PatchStoreName string
	// Relay is the deployment's SMTP relay, when one is configured. nil
	// reports the check Skipped: a deployment without email sign-in is a
	// choice, not a defect.
	Relay mailer.Sender
}

// RunWith is Run plus the object-store, patch-repository, patch-signing-key
// and email-relay checks.
func RunWith(ctx context.Context, db *store.DB, sealer pki.Sealer, ex Extras) Report {
	var r Report
	r.add(schemaCheck(ctx, db))
	// Before the two checks that need the key, because if the key manager is
	// unreachable both of those fail for a reason that has nothing to do with
	// the database being restored -- which is the question an operator is asking
	// when they run this.
	r.add(keyManagerCheck(ctx, sealer))
	r.add(deploymentKeyCheck(ctx, db, sealer))
	r.add(sealedValuesCheck(ctx, db, sealer))
	r.add(objectStoreCheck(ctx, ex.Objects, ex.ObjectsName, sealer))
	r.add(patchRepoCheck(ctx, ex.PatchStore, ex.PatchStoreName))
	r.add(patchSigningKeyCheck(ctx, db, sealer))
	r.add(emailRelayCheck(ctx, ex.Relay, "the SMTP relay"))
	r.add(auditChainCheck(ctx, db))
	return r
}

func (r *Report) add(c Check) { r.Checks = append(r.Checks, c) }

func schemaCheck(ctx context.Context, db *store.DB) Check {
	pending, err := db.PendingMigrations(ctx)
	if err != nil {
		return Check{Name: "schema", Detail: "could not read schema_migrations: " + err.Error()}
	}
	if len(pending) > 0 {
		return Check{
			Name: "schema",
			Detail: fmt.Sprintf("%d migration(s) not applied: %s — run -migrate first",
				len(pending), strings.Join(pending, ", ")),
		}
	}
	return Check{Name: "schema", OK: true, Detail: "up to date"}
}

// keyManagerCheck asks the customer's key manager to wrap and unwrap one value.
//
// Skipped entirely for a locally held key, where there is nothing to reach. For
// a managed key it is the first thing worth knowing after a restore: a database
// that came back perfectly is still not in service if the credentials the new
// host presents to the bank's Vault are not the ones the old host had.
func keyManagerCheck(ctx context.Context, sealer pki.Sealer) Check {
	env, ok := sealer.(*pki.EnvelopeSealer)
	if !ok {
		return Check{Name: "key manager", OK: true, Skipped: true,
			Detail: "the key is held locally; there is nothing to reach"}
	}
	checker, ok := env.Wrapper().(interface{ Check(context.Context) error })
	if !ok {
		return Check{Name: "key manager", OK: true, Skipped: true,
			Detail: env.KeyName() + " cannot be probed"}
	}
	if err := checker.Check(ctx); err != nil {
		return Check{Name: "key manager", Detail: err.Error()}
	}
	return Check{Name: "key manager", OK: true,
		Detail: env.KeyName() + " wrapped and unwrapped a probe value"}
}

func deploymentKeyCheck(ctx context.Context, db *store.DB, sealer pki.Sealer) Check {
	if sealer == nil {
		return Check{Name: "deployment key", OK: true, Skipped: true,
			Detail: "DLP_CA_KEK is not set; nothing is sealed at rest"}
	}
	record, err := db.DeploymentKeyRecord(ctx)
	if errors.Is(err, store.ErrNoDeploymentKey) {
		return Check{Name: "deployment key", OK: true, Skipped: true,
			Detail: "no key recorded yet; the first start will record one"}
	}
	if err != nil {
		return Check{Name: "deployment key", Detail: err.Error()}
	}

	detail := "matches this process"
	if record.ReplacedAt != nil {
		// Not a failure -- the deployment is working -- but it belongs in the
		// report, because anything sealed before that date will fail the next
		// check and the operator should know why before they read it.
		detail = fmt.Sprintf("matches this process; replaced on %s, so anything sealed "+
			"before then cannot be opened", record.ReplacedAt.UTC().Format("2006-01-02"))
	}
	if _, err := deploykey.Verify(ctx, db, sealer, deploykey.Options{}); err != nil {
		return Check{Name: "deployment key", Detail: err.Error()}
	}
	return Check{Name: "deployment key", OK: true, Detail: detail}
}

// sealedValuesCheck opens every sealed value in the database.
//
// The check the canary cannot make. A canary written this morning opens under a
// key that cannot open a CA sealed last year -- which is exactly the state a
// deployment is in after somebody has used -accept-kek-change, and exactly the
// state in which enrollment fails for every existing tenant while the control
// plane reports healthy.
func sealedValuesCheck(ctx context.Context, db *store.DB, sealer pki.Sealer) Check {
	if sealer == nil {
		return Check{Name: "sealed values", OK: true, Skipped: true,
			Detail: "DLP_CA_KEK is not set"}
	}

	values, err := db.AllSealedValues(ctx)
	if err != nil {
		return Check{Name: "sealed values", Detail: err.Error()}
	}
	if len(values) == 0 {
		return Check{Name: "sealed values", OK: true,
			Detail: "nothing is sealed yet"}
	}

	byKind := map[string]int{}
	var failed []string
	retiredFailures := 0
	for _, v := range values {
		byKind[v.Kind]++
		if _, err := sealer.Open(ctx, v.Sealed); err != nil {
			// A retired key is history: issuance and bundle signing load only the
			// active one, and verification uses public keys held in the clear, so
			// nothing will ever try to open this again. Counted and mentioned,
			// because a key that changed without anybody recording it is worth
			// knowing about -- but not a failure, or the check goes permanently
			// red on any deployment that has ever rotated, and a check that is
			// always red is one nobody reads.
			if v.Retired {
				retiredFailures++
				continue
			}
			// The row, never the reason. pki.Open is deliberately opaque so that
			// an attacker with database access cannot tell whether they guessed
			// the key, and repeating a distinguishable error here would undo it.
			failed = append(failed, fmt.Sprintf("%s for tenant %s (%s)",
				v.Kind, v.TenantID, v.Label))
		}
	}

	if len(failed) > 0 {
		sort.Strings(failed)
		shown := failed
		if len(shown) > 5 {
			shown = shown[:5]
		}
		detail := fmt.Sprintf("%d of %d will not open: %s",
			len(failed), len(values), strings.Join(shown, "; "))
		if len(failed) > len(shown) {
			detail += fmt.Sprintf(" and %d more", len(failed)-len(shown))
		}
		return Check{Name: "sealed values", Detail: detail}
	}

	kinds := make([]string, 0, len(byKind))
	for kind, n := range byKind {
		kinds = append(kinds, fmt.Sprintf("%d %s", n, kind))
	}
	sort.Strings(kinds)
	detail := fmt.Sprintf("all %d in use open (%s)", len(values), strings.Join(kinds, ", "))
	if retiredFailures > 0 {
		detail += fmt.Sprintf("; %d retired key(s) predate the current key and will not "+
			"open, which nothing needs", retiredFailures)
	}
	return Check{Name: "sealed values", OK: true, Detail: detail}
}

func auditChainCheck(ctx context.Context, db *store.DB) Check {
	tenants, err := db.AllTenantIDs(ctx)
	if err != nil {
		return Check{Name: "audit chain", Detail: err.Error()}
	}
	if len(tenants) == 0 {
		return Check{Name: "audit chain", OK: true, Detail: "no tenants yet"}
	}

	var rows int64
	var broken []string
	for _, id := range tenants {
		n, err := db.VerifyAuditChain(ctx, id)
		if err != nil {
			broken = append(broken, fmt.Sprintf("%s: %v", id, err))
			continue
		}
		rows += n
	}
	if len(broken) > 0 {
		return Check{Name: "audit chain",
			Detail: fmt.Sprintf("%d of %d tenant(s) do not verify: %s",
				len(broken), len(tenants), strings.Join(broken, "; "))}
	}
	return Check{Name: "audit chain", OK: true,
		Detail: fmt.Sprintf("%d row(s) across %d tenant(s) verify", rows, len(tenants))}
}
