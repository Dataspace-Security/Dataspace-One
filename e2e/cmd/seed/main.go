// Command seed prepares the database the end-to-end smoke test runs against.
//
// It bootstraps roles and applies migrations exactly the way the Go test
// suites do -- through internal/server/storetest, pointed at the database in
// DLP_E2E_DATABASE_URL -- and then writes one tenant's worth of plausible
// data through the store package. Through the store, never raw SQL: a row
// written with row-level security bypassed would be a fixture the product
// itself could never have produced, and the smoke test would then be
// exercising the console against a database no deployment can reach.
//
// Re-runnable. If the tenant already exists every table is emptied first, so
// the fixture is the same on every run and the Playwright script can assume
// the devices, incidents and accounts it names are there in the state it
// expects. The seed is deliberately the only part of e2e/ that knows which
// hostnames and emails exist; the script reads them from the JSON this prints.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/maintenance"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/risk"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// seedSealer builds the same AES sealer the server builds from DLP_CA_KEK,
// so a seeded bundle signing key opens under the key the deployment verifies
// with. DLP_E2E_CA_KEK wins, then DLP_CA_KEK: the first is the run-scoped
// handle, the second is what the server in the same e2e/run.sh already reads,
// and the two must agree or the preflight "sealed values" check refuses the
// deployment. No key, not even the documented KEK-free default, is invented
// here -- without one the seed stays raw, exactly as it has always been.
func seedSealer() (pki.Sealer, bool) {
	for _, v := range []string{"DLP_E2E_CA_KEK", "DLP_CA_KEK"} {
		raw := strings.TrimSpace(os.Getenv(v))
		if raw == "" {
			continue
		}
		key, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			// A key that does not decode is a misconfiguration the operator has
			// to fix, not something the seed papers over with its own key.
			// Store the raw placeholder and let the deployment-key check say
			// plainly which key this database was sealed under.
			fmt.Fprintln(os.Stderr, "seed:", v, "is not base64; storing the placeholder unsealed:", err)
			return nil, false
		}
		sealer, err := pki.NewAESSealer(key)
		if err != nil {
			fmt.Fprintln(os.Stderr, "seed:", v, "is not a 32-byte key; storing the placeholder unsealed:", err)
			return nil, false
		}
		return sealer, true
	}
	return nil, false
}

const (
	tenantSlug = "acme-india"
	tenantName = "Acme India"
	ownerEmail = "samiran@acme.in"
)

// Summary is what the seed prints, and what e2e/smoke.mjs reads: the facts
// the flows need (which device to retire, which incident is open) without the
// script having to guess from a table.
type Summary struct {
	Tenant        string   `json:"tenant"`
	TenantID      string   `json:"tenant_id"`
	Owner         string   `json:"owner"`
	Users         []string `json:"users"`
	Devices       int      `json:"devices"`
	RetireDevice  string   `json:"retire_device"`
	Events        int      `json:"events"`
	Incidents     int      `json:"incidents"`
	OpenIncidents int      `json:"open_incidents"`
	Approvals     int      `json:"approvals"`
	Policies      int      `json:"policies"`
	BundleVersion int64    `json:"bundle_version"`
	// The state the publish's rollout ended in: every real publish starts at
	// the pilot ring and soaks on the product's own window, so the fixture
	// does too, and the gate reads it rather than assuming the ring the
	// server's promoter would have reached by now.
	RolloutRing     int    `json:"rollout_ring"`
	RolloutRingName string `json:"rollout_ring_name"`
	RolloutStatus   string `json:"rollout_status"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()

	adminURL := os.Getenv("DLP_E2E_DATABASE_URL")
	if adminURL == "" {
		return fmt.Errorf("DLP_E2E_DATABASE_URL is not set (e2e/run.sh sets it)")
	}
	// storetest reads DLP_TEST_DATABASE_URL; pointing it at the e2e database
	// reuses its bootstrap-then-migrate sequence rather than a second copy.
	if err := os.Setenv("DLP_TEST_DATABASE_URL", adminURL); err != nil {
		return err
	}
	env, err := storetest.TryStart()
	if err != nil {
		return fmt.Errorf("prepare database: %w", err)
	}
	db := env.DB
	defer db.Close()

	if err := resetIfSeeded(ctx, env.AdminURL); err != nil {
		return err
	}

	tenant, err := db.CreateTenant(ctx, tenantSlug, tenantName, "saas")
	if err != nil {
		return fmt.Errorf("create tenant: %w", err)
	}
	sum := Summary{Tenant: tenantSlug, TenantID: tenant.ID.String(), Owner: ownerEmail}

	// The Patcher product, as the platform entitlement grant gives it. The
	// patch API refuses a tenant without it, so the patch pages the smoke test
	// walks need the fixture tenant to hold it.
	if err := db.SetTenantEntitlement(ctx, tenant.ID, store.Entitlement{
		TenantID: tenant.ID, Product: "patcher",
	}); err != nil {
		return fmt.Errorf("grant patcher: %w", err)
	}

	users, err := seedUsers(ctx, db, tenant.ID)
	if err != nil {
		return err
	}
	for _, u := range users {
		sum.Users = append(sum.Users, u.Email+" ("+u.Role+")")
	}
	owner, analyst := users[0], users[2]

	policies, err := seedPolicies(ctx, db, tenant.ID, owner.ID)
	if err != nil {
		return err
	}
	sum.Policies = len(policies)

	bundle, ro, err := seedBundle(ctx, db, tenant.ID, owner.ID)
	if err != nil {
		return err
	}
	sum.BundleVersion = bundle.Version
	sum.RolloutRing = int(ro.Ring)
	sum.RolloutRingName = rollout.RingName(ro.Ring)
	sum.RolloutStatus = ro.Status

	devices, err := seedDevices(ctx, db, tenant.ID, bundle.Version)
	if err != nil {
		return err
	}
	sum.Devices = len(devices)
	// The last machine is the one the smoke test retires: nothing else in the
	// fixture refers to it, so retiring it changes no other page's numbers.
	sum.RetireDevice = devices[len(devices)-1].Hostname

	events, incidents, err := seedEvents(ctx, db, tenant.ID, devices, policies)
	if err != nil {
		return err
	}
	sum.Events = events
	sum.Incidents = len(incidents)

	open, err := triageIncidents(ctx, db, tenant.ID, incidents, owner, analyst)
	if err != nil {
		return err
	}
	sum.OpenIncidents = open

	approvals, err := seedApprovals(ctx, db, tenant.ID, devices, owner.ID)
	if err != nil {
		return err
	}
	sum.Approvals = approvals

	if err := seedAudit(ctx, db, tenant.ID, owner, policies, bundle); err != nil {
		return err
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(sum)
}

// resetIfSeeded empties every table when the tenant is already there.
//
// Superuser and TRUNCATE, which is the one place this program steps outside
// the store: there is no "delete a tenant" in the product (by design -- see
// the retention sweeper for how data actually leaves), and a fixture that
// accumulates across runs is a fixture whose counts drift. schema_migrations
// is kept so the migrate step above stays a no-op, and the migration-seeded
// deployment-static tables in migrationSeededStatic are kept for the same
// reason: they are properties of the deployment, not of this one tenant's
// fixture, so wiping them would leave the catalogue a later run prices
// against.
func resetIfSeeded(ctx context.Context, adminURL string) error {
	conn, err := pgx.Connect(ctx, adminURL)
	if err != nil {
		return fmt.Errorf("connect as superuser: %w", err)
	}
	defer conn.Close(ctx)

	var exists bool
	if err := conn.QueryRow(ctx,
		`select exists (select 1 from tenants where slug = $1)`, tenantSlug).Scan(&exists); err != nil {
		return fmt.Errorf("check for an earlier seed: %w", err)
	}
	if !exists {
		return nil
	}

	rows, err := conn.Query(ctx, `
		select tablename from pg_tables
		where schemaname = 'public' and tablename <> 'schema_migrations'`)
	if err != nil {
		return err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		// Keep the migration-seeded static tables; truncate the fixture.
		if migrationSeededStatic[name] {
			continue
		}
		tables = append(tables, pgx.Identifier{name}.Sanitize())
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(tables) == 0 {
		return fmt.Errorf("no fixture tables to empty; refusing a TRUNCATE of nothing")
	}
	if _, err := conn.Exec(ctx, `truncate table `+strings.Join(tables, ", ")+` cascade`); err != nil {
		return fmt.Errorf("empty the earlier seed: %w", err)
	}
	fmt.Fprintf(os.Stderr, "seed: emptied %d tables from an earlier run\n", len(tables))
	return nil
}

// migrationSeededStatic names the deployment-static tables that a migration --
// not the seed app -- writes rows into, and that must therefore survive
// resetIfSeeded's TRUNCATE: they describe the deployment, not the tenant
// fixture, so a re-seed against a persistent database must not drop them.
//
// The set is hand-maintained. A new migration that seeds static rows must add
// its table here, or the e2e re-seed silently wipes it. (Every other table in
// the schema is tenant-scoped fixture or app data: the seed writes it through
// the store, and wiping it is exactly the point of the reset. 0072's
// tenant_entitlements is migration-INSERTed but derived from *existing*
// tenants, of which there are none at migrate time, so it is not static and is
// deliberately NOT in this list.)
var migrationSeededStatic = map[string]bool{
	"feature_prices": true, // 0069_feature_catalogue.sql
}

func seedUsers(ctx context.Context, db *store.DB, tenantID uuid.UUID) ([]store.User, error) {
	want := []store.User{
		{Email: ownerEmail, DisplayName: "Samiran Das", Role: "owner", MayViewEvidence: true},
		{Email: "meera.admin@acme.in", DisplayName: "Meera Iyer", Role: "admin", MayViewEvidence: true},
		{Email: "arjun.analyst@acme.in", DisplayName: "Arjun Rao", Role: "analyst"},
		{Email: "priya.auditor@acme.in", DisplayName: "Priya Nair", Role: "auditor"},
	}
	out := make([]store.User, 0, len(want))
	for _, u := range want {
		u.TenantID = tenantID
		created, err := db.CreateUser(ctx, u)
		if err != nil {
			return nil, fmt.Errorf("create user %s: %w", u.Email, err)
		}
		out = append(out, created)
	}
	return out, nil
}

// seedPolicies is a small, readable policy set: the three rules a bank's
// first week on the product tends to produce, plus one disabled draft so the
// Policies page shows both states.
func seedPolicies(ctx context.Context, db *store.DB, tenantID, author uuid.UUID) ([]store.Policy, error) {
	type spec struct {
		name     string
		severity string
		enabled  bool
		order    int
		match    policy.Condition
		action   policy.Action
	}
	specs := []spec{
		{
			name: "Aadhaar to removable media", severity: "high", enabled: true, order: 10,
			match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.USB}},
				{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1}},
			}},
			action: policy.Action{Verdict: policy.Block, NotifyUser: true, CreateIncident: true,
				Message: "Aadhaar numbers cannot be copied to removable media.", CaptureEvidence: policy.EvidenceRedacted},
		},
		{
			name: "PAN in AI prompts", severity: "medium", enabled: true, order: 20,
			match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.AIPrompt}},
				{Data: &policy.DataCondition{Detector: "pan", MinCount: 1}},
			}},
			action: policy.Action{Verdict: policy.Warn, NotifyUser: true, CreateIncident: true,
				Message: "This prompt contains a PAN. Remove it before sending.", CaptureEvidence: policy.EvidenceRedacted},
		},
		{
			name: "Customer records to personal cloud", severity: "high", enabled: true, order: 30,
			match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.BrowserUpload, policy.CloudSync}},
				{Data: &policy.DataCondition{Label: "RESTRICTED"}},
				{Destination: &policy.DestinationSel{Kinds: []string{"personal", "external"}}},
			}},
			action: policy.Action{Verdict: policy.Justify, NotifyUser: true, CreateIncident: true,
				Message: "Restricted data is leaving for a personal account. Give a business reason.", CaptureEvidence: policy.EvidenceRedacted},
		},
		{
			name: "Print of confidential documents (draft)", severity: "low", enabled: false, order: 40,
			match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.Print}},
				{Data: &policy.DataCondition{Label: "CONFIDENTIAL"}},
			}},
			action: policy.Action{Verdict: policy.Log, CreateIncident: false, CaptureEvidence: policy.EvidenceNone},
		},
	}

	out := make([]store.Policy, 0, len(specs))
	for _, s := range specs {
		p, err := db.CreatePolicy(ctx, store.Policy{
			TenantID: tenantID, Name: s.name, Enabled: s.enabled, Severity: s.severity, EvalOrder: s.order,
		})
		if err != nil {
			return nil, fmt.Errorf("create policy %q: %w", s.name, err)
		}
		doc := policy.Policy{
			ID: p.ID.String(), Version: 1, Name: s.name, Enabled: s.enabled,
			Severity: s.severity, Order: s.order, Match: s.match, Action: s.action,
		}
		v, err := db.PublishVersion(ctx, tenantID, p.ID, doc, &author)
		if err != nil {
			return nil, fmt.Errorf("publish policy %q: %w", s.name, err)
		}
		p.CurrentVersion = v
		out = append(out, p)
	}
	return out, nil
}

// rawSealer adapts the seed's sealer-or-absent state to pki.Sealer: seal and
// open are the identity when there is no key, which is exactly the
// KEK-free default the server runs with (it stores nothing it cannot open).
// The raw private key stored through it is only ever loaded by a server
// that likewise has no sealer; a deployment with a key mints its own.
type rawSealer struct {
	inner pki.Sealer
}

func (r rawSealer) Seal(ctx context.Context, plain []byte) ([]byte, error) {
	if r.inner == nil {
		return plain, nil
	}
	return r.inner.Seal(ctx, plain)
}

func (r rawSealer) Open(ctx context.Context, sealed []byte) ([]byte, error) {
	if r.inner == nil {
		return sealed, nil
	}
	return r.inner.Open(ctx, sealed)
}

// seedBundle publishes the tenant's enabled policies through the real publish
// path, so the Bundles and Rollout pages have a genuine version to show and
// every device can report running it.
//
// This is what an owner does in the console, not a placeholder a deployment
// could never have produced: bundle.Service.PublishWith compiles the enabled
// policies at their current versions, records the manifest beside the signed
// payload, signs it under a real throwaway ed25519 key that EnsureSigningKey
// mints (re-minted each run by the TRUNCATE+reseed contract), and starts the
// rollout at the pilot ring. It is the seed's owner, the same way the
// console's is, so the e2e environment exercises review, manifest and rollout
// like a tenant would.
//
// The signing key is sealed with the run's sealer, or stored raw when the
// run is KEK-free (rawSealer is the identity sealer): a deployment with a
// sealer verifies every sealed value opens under its key, so the key is
// sealed under that same key and the preflight "sealed values" check passes
// instead of refusing the deployment; a KEK-free deployment stores and opens
// the raw key.
//
// The rollout options are the console's own standard publish, unmodified:
// rollout.RolloutOptionsFor(SpeedStandard) is exactly what a plain click of
// the publish button stores -- standard speed, auto-promotion, the product's
// default thirty-minute soak per ring (rollout.Soak is a server constant
// with no test or e2e override, and there is deliberately no shortcut: the
// ring ladder, the health and the impact gates are the real ones, which the
// running server's promoter drives on the fleet's own reports, the behaviour
// the gate is checking). The seed therefore leaves the rollout where every
// real publish starts -- rolling at the pilot ring, soaking -- and reads it
// back, so the summary says which ring and status the fixture ends in
// instead of the scripts guessing.
func seedBundle(ctx context.Context, db *store.DB, tenantID, author uuid.UUID) (store.Bundle, store.Rollout, error) {
	sealer, _ := seedSealer()
	svc := bundle.New(db, rawSealer{sealer}, time.Now)

	// What the console's publish button sends for a standard publish: standard
	// speed, auto-promote, the product's own ring and health gates. The
	// single owner is not behind two-person approval for bundle.publish, so
	// the publish goes out directly, the way it would in the console.
	record, err := svc.PublishWith(ctx, tenantID, nil, &author,
		"e2e seed: initial tenant bundle",
		rollout.RolloutOptionsFor(rollout.SpeedStandard))
	if err != nil {
		return store.Bundle{}, store.Rollout{}, fmt.Errorf("publish bundle: %w", err)
	}

	// PublishWith started the rollout at the pilot ring; a publish that left
	// nothing rolling is not the state a tenant would ever have.
	ro, err := db.RollingInScope(ctx, tenantID, nil)
	if err != nil {
		return store.Bundle{}, store.Rollout{}, fmt.Errorf("read back the publish's rollout: %w", err)
	}
	if ro.BundleID != record.ID {
		return store.Bundle{}, store.Rollout{}, fmt.Errorf(
			"the rolling rollout is for bundle %s, not the published %s", ro.BundleID, record.ID)
	}
	return record, ro, nil
}

// seedDevices enrols a dozen Windows machines across three offices. Ten have
// checked in within the hour on the current bundle; two have been silent for
// longer than the product's quarantine window (maintenance.StaleAfter, 60
// days) and are quarantined by the same rule and reason the nightly sweep
// uses, so the Devices page shows that state truthfully ("Not seen in 60 d").
func seedDevices(ctx context.Context, db *store.DB, tenantID uuid.UUID, bundleVersion int64) ([]store.Device, error) {
	offices := []string{"MUM", "BLR", "DEL"}
	now := time.Now()
	out := make([]store.Device, 0, 12)
	for i := 0; i < 12; i++ {
		hostname := fmt.Sprintf("ACME-%s-%03d", offices[i%len(offices)], i+1)
		d, err := db.EnrollDevice(ctx, store.Device{
			TenantID:     tenantID,
			MachineID:    fmt.Sprintf("e2e-machine-%02d", i+1),
			Hostname:     hostname,
			OS:           "windows",
			OSVersion:    "10.0.22631",
			AgentVersion: "1.4.0",
			Mode:         "monitor",
		})
		if err != nil {
			return nil, fmt.Errorf("enroll %s: %w", hostname, err)
		}

		seen := now.Add(-time.Duration(2+i*5) * time.Minute)
		stale := i >= 10
		if stale {
			seen = now.Add(-maintenance.StaleAfter - 24*time.Hour)
		}
		health := store.DeviceHealth{
			RSSBytes: 48 << 20, CPUPercent: 0.4, ExtensionOK: i%4 != 3,
			ShimHealthy: false, UptimeSeconds: int64(3600 * (i + 1)),
		}
		if err := db.Heartbeat(ctx, tenantID, d.ID, seen, bundleVersion, health); err != nil {
			return nil, fmt.Errorf("heartbeat %s: %w", hostname, err)
		}
		d.LastSeenAt = &seen
		d.BundleVersion = bundleVersion
		out = append(out, d)
	}
	if _, err := db.QuarantineStaleDevicesReturning(ctx, now.Add(-maintenance.StaleAfter), maintenance.QuarantineReason); err != nil {
		return nil, fmt.Errorf("quarantine stale devices: %w", err)
	}
	return out, nil
}

type eventSpec struct {
	channel, operation, user, path, label, verdict, destKind, destDetail string
	policy                                                               int // index into policies, -1 for none
	enforced                                                             bool
	matches                                                              string
}

// seedEvents writes about forty events. Those with an incident-worthy
// verdict share a dedupe key per (user, channel) so they fold into exactly
// six incidents, which is what the Incidents page needs to show every state.
//
// "Would-block" is the monitor-mode fact the dashboards lean on: a block
// verdict the agent recorded but did not enforce. Every device here is in
// monitor mode, so block and quarantine verdicts are all unenforced.
func seedEvents(ctx context.Context, db *store.DB, tenantID uuid.UUID, devices []store.Device,
	policies []store.Policy) (int, []uuid.UUID, error) {

	users := []string{"ravi.k@acme.in", "neha.s@acme.in", "vikram.p@acme.in", "anita.m@acme.in", "sanjay.b@acme.in"}

	// Six incident-bearing bursts, each a (user, channel, policy, label).
	bursts := []eventSpec{
		{channel: "usb", operation: "file_copy", user: users[0], path: `C:\Users\ravi\Desktop\kyc-batch-07.xlsx`,
			label: "RESTRICTED", verdict: "block", destKind: "removable", destDetail: "SanDisk Ultra 64GB",
			policy: 0, matches: `{"aadhaar":{"count":412,"confidence":0.98}}`},
		{channel: "ai_prompt", operation: "prompt", user: users[1], path: "chat.openai.com",
			label: "CONFIDENTIAL", verdict: "warn", destKind: "external", destDetail: "chat.openai.com",
			policy: 1, matches: `{"pan":{"count":3,"confidence":0.91}}`},
		{channel: "browser_upload", operation: "upload", user: users[2], path: `C:\Users\vikram\Documents\customer-master.csv`,
			label: "RESTRICTED", verdict: "justify", destKind: "personal", destDetail: "drive.google.com",
			policy: 2, matches: `{"aadhaar":{"count":88,"confidence":0.97},"pan":{"count":88,"confidence":0.95}}`},
		{channel: "email", operation: "send", user: users[3], path: "loan-approvals-q3.pdf",
			label: "CONFIDENTIAL", verdict: "warn", destKind: "external", destDetail: "gmail.com",
			policy: -1, matches: `{"pan":{"count":12,"confidence":0.9}}`},
		{channel: "cloud_sync", operation: "create", user: users[4], path: `C:\Users\sanjay\Dropbox\branch-ledger.xlsx`,
			label: "RESTRICTED", verdict: "block", destKind: "personal", destDetail: "Dropbox",
			policy: 2, matches: `{"aadhaar":{"count":31,"confidence":0.96}}`},
		{channel: "usb", operation: "file_copy", user: users[1], path: `D:\backup\payroll-2024.xlsx`,
			label: "CONFIDENTIAL", verdict: "quarantine", destKind: "removable", destDetail: "Kingston DataTraveler",
			policy: 0, matches: `{"pan":{"count":210,"confidence":0.93},"bank_account":{"count":210,"confidence":0.88}}`},
	}
	burstSizes := []int{6, 4, 5, 3, 4, 3} // 25 incident events

	// Background: allowed or logged, no incident. 15 of them.
	background := []eventSpec{
		{channel: "print", operation: "print_job", user: users[0], path: "weekly-report.docx", label: "INTERNAL", verdict: "allow", destKind: "printer", destDetail: "HP LaserJet 4F", policy: -1},
		{channel: "clipboard", operation: "clipboard_copy", user: users[2], path: "", label: "PUBLIC", verdict: "allow", policy: -1},
		{channel: "browser_upload", operation: "upload", user: users[3], path: "team-photo.jpg", label: "PUBLIC", verdict: "allow", destKind: "external", destDetail: "slack.com", policy: -1},
		{channel: "email", operation: "send", user: users[4], path: "agenda.txt", label: "INTERNAL", verdict: "allow", destKind: "internal", destDetail: "acme.in", policy: -1},
		{channel: "usb", operation: "read", user: users[1], path: `E:\vendor-brochure.pdf`, label: "PUBLIC", verdict: "allow", destKind: "removable", destDetail: "SanDisk Ultra 64GB", policy: -1},
		{channel: "ai_response", operation: "response", user: users[0], path: "claude.ai", label: "INTERNAL", verdict: "log", destKind: "external", destDetail: "claude.ai", policy: -1},
		{channel: "fim", operation: "modify", user: "SYSTEM", path: `C:\Windows\System32\drivers\etc\hosts`, label: "", verdict: "log", policy: -1},
		{channel: "screenshot", operation: "capture", user: users[2], path: "", label: "INTERNAL", verdict: "allow", policy: -1},
	}

	now := time.Now()
	total := 0
	var incidents []uuid.UUID

	for b, spec := range bursts {
		device := devices[b%len(devices)]
		pid := policies[0].ID
		var policyID *uuid.UUID
		var policyVersion *int
		if spec.policy >= 0 {
			pid = policies[spec.policy].ID
			v := policies[spec.policy].CurrentVersion
			policyID, policyVersion = &pid, &v
		}
		dedupe := fmt.Sprintf("e2e:%s:%s:%d", spec.user, spec.channel, b)
		// Spread the bursts over the last two days, newest first, so SLA and
		// "last seen" columns vary. The oldest high-severity one is overdue.
		base := now.Add(-time.Duration(b*7) * time.Hour)

		var last *uuid.UUID
		for i := 0; i < burstSizes[b]; i++ {
			ev := store.IncomingEvent{
				EventID:           uuid.NewString(),
				DeviceID:          device.ID,
				OccurredAt:        base.Add(-time.Duration(i*4) * time.Minute),
				Channel:           spec.channel,
				Operation:         spec.operation,
				ActorUser:         spec.user,
				ActorProcess:      processFor(spec.channel),
				ObjectPath:        spec.path,
				ObjectSize:        int64(120000 + i*3300),
				DetectedType:      "application/octet-stream",
				DestinationKind:   spec.destKind,
				DestinationDetail: spec.destDetail,
				Label:             spec.label,
				Confidence:        0.95,
				Matches:           json.RawMessage(spec.matches),
				Verdict:           spec.verdict,
				PolicyID:          policyID,
				PolicyVersion:     policyVersion,
				Enforced:          false,
				AgentVersion:      "1.4.0",
				DedupeKey:         dedupe,
				Severity:          severityFor(spec.verdict, spec.label),
				CreateIncident:    true,
			}
			res, err := db.IngestEvent(ctx, tenantID, ev, scorer(ev))
			if err != nil {
				return 0, nil, fmt.Errorf("ingest burst %d event %d: %w", b, i, err)
			}
			total++
			last = res.IncidentID
		}
		if last == nil {
			return 0, nil, fmt.Errorf("burst %d produced no incident", b)
		}
		incidents = append(incidents, *last)
	}

	for i := 0; i < 15; i++ {
		spec := background[i%len(background)]
		device := devices[(i*5)%len(devices)]
		ev := store.IncomingEvent{
			EventID:           uuid.NewString(),
			DeviceID:          device.ID,
			OccurredAt:        now.Add(-time.Duration(20+i*37) * time.Minute),
			Channel:           spec.channel,
			Operation:         spec.operation,
			ActorUser:         spec.user,
			ActorProcess:      processFor(spec.channel),
			ObjectPath:        spec.path,
			ObjectSize:        int64(4000 + i*900),
			DestinationKind:   spec.destKind,
			DestinationDetail: spec.destDetail,
			Label:             spec.label,
			Confidence:        0.6,
			Verdict:           spec.verdict,
			AgentVersion:      "1.4.0",
			DedupeKey:         "e2e:background:" + uuid.NewString(),
			Severity:          "low",
			CreateIncident:    false,
		}
		if _, err := db.IngestEvent(ctx, tenantID, ev, nil); err != nil {
			return 0, nil, fmt.Errorf("ingest background event %d: %w", i, err)
		}
		total++
	}
	return total, incidents, nil
}

// triageIncidents leaves the six incidents in every state the console
// distinguishes: two untouched, two assigned (which moves them to
// investigating), two resolved -- one true positive, one false positive --
// with a note on each worked incident so the panel has a record to show.
func triageIncidents(ctx context.Context, db *store.DB, tenantID uuid.UUID, incidents []uuid.UUID,
	owner, analyst store.User) (int, error) {

	if len(incidents) < 6 {
		return 0, fmt.Errorf("expected 6 incidents, seeded %d", len(incidents))
	}
	note := func(id uuid.UUID, by store.User, body string) error {
		_, err := db.AddIncidentNote(ctx, tenantID, id, by.ID, by.Email, body)
		return err
	}

	// Investigating.
	for _, id := range incidents[2:4] {
		if err := db.AssignIncident(ctx, tenantID, id, &analyst.ID); err != nil {
			return 0, fmt.Errorf("assign incident: %w", err)
		}
		if err := note(id, analyst, "Picked this up. Confirming with the branch whether the transfer was approved."); err != nil {
			return 0, fmt.Errorf("add note: %w", err)
		}
	}
	// Resolved.
	if err := db.ResolveIncident(ctx, tenantID, incidents[4], "true_positive", owner.ID); err != nil {
		return 0, fmt.Errorf("resolve incident: %w", err)
	}
	if err := note(incidents[4], owner, "Confirmed: personal Dropbox, no approval. HR informed."); err != nil {
		return 0, err
	}
	if err := db.ResolveIncident(ctx, tenantID, incidents[5], "false_positive", analyst.ID); err != nil {
		return 0, fmt.Errorf("resolve incident: %w", err)
	}
	if err := note(incidents[5], analyst, "Test data from the payroll vendor's sandbox; checksums are synthetic."); err != nil {
		return 0, err
	}
	return 4, nil
}

// seedApprovals files two remote-approval requests: one still waiting for
// an approver, one already denied, so the Approvals page shows both lists.
func seedApprovals(ctx context.Context, db *store.DB, tenantID uuid.UUID, devices []store.Device, decidedBy uuid.UUID) (int, error) {
	_, err := db.CreateApprovalRequest(ctx, tenantID, devices[2].ID, "e2e:approval:pending", "browser_upload",
		"vikram.p@acme.in", "Uploading customer-master.csv to drive.google.com -- auditor asked for the export.")
	if err != nil {
		return 0, fmt.Errorf("create pending approval: %w", err)
	}
	decided, err := db.CreateApprovalRequest(ctx, tenantID, devices[4].ID, "e2e:approval:decided", "cloud_sync",
		"sanjay.b@acme.in", "Syncing branch-ledger.xlsx to Dropbox for the regional review.")
	if err != nil {
		return 0, fmt.Errorf("create decided approval: %w", err)
	}
	if err := db.DecideApprovalRequest(ctx, tenantID, decided.ID, false, decidedBy,
		"Use the shared drive; personal Dropbox is not an approved destination."); err != nil {
		return 0, fmt.Errorf("decide approval: %w", err)
	}
	return 2, nil
}

// seedAudit records the administrative actions the rest of this seed
// implies, so the Audit log page opens on a chain with entries in it rather
// than on "nothing has been recorded yet".
func seedAudit(ctx context.Context, db *store.DB, tenantID uuid.UUID, owner store.User,
	policies []store.Policy, bundle store.Bundle) error {

	entries := []store.AuditEntry{}
	for _, p := range policies {
		detail, _ := json.Marshal(map[string]any{"name": p.Name, "version": p.CurrentVersion, "enabled": p.Enabled})
		entries = append(entries, store.AuditEntry{
			TenantID: tenantID, ActorID: &owner.ID, ActorEmail: owner.Email,
			Action: "policy.publish", TargetType: "policy", TargetID: p.ID.String(), Detail: detail,
		})
	}
	detail, _ := json.Marshal(map[string]any{"version": bundle.Version, "policies": bundle.PolicyCount})
	entries = append(entries, store.AuditEntry{
		TenantID: tenantID, ActorID: &owner.ID, ActorEmail: owner.Email,
		Action: "bundle.publish", TargetType: "bundle", TargetID: bundle.ID.String(), Detail: detail,
	})
	for _, e := range entries {
		if _, err := db.AppendAudit(ctx, e); err != nil {
			return fmt.Errorf("append audit %s: %w", e.Action, err)
		}
	}
	return nil
}

// severityFor mirrors internal/server/ingest.severityFor, which is
// unexported. Kept in step by hand; the seed only needs the shape to be
// right, not the exact table.
func severityFor(verdict, label string) string {
	switch verdict {
	case "block", "quarantine":
		return "high"
	case "warn", "justify", "approve", "encrypt":
		if strings.EqualFold(label, "RESTRICTED") {
			return "high"
		}
		return "medium"
	default:
		return "low"
	}
}

// scorer uses the real risk model, so the scores and their explanations on
// the Incidents page are the ones the product computes rather than numbers
// typed into a fixture.
func scorer(ev store.IncomingEvent) store.ScoreFunc {
	return func(count int) (int, json.RawMessage) {
		r := risk.Score(risk.Input{
			Label: ev.Label, Channel: ev.Channel, Destination: ev.DestinationKind,
			Verdict: ev.Verdict, EventCount: count,
		})
		factors, _ := json.Marshal(r.Factors)
		return r.Score, factors
	}
}

func processFor(channel string) string {
	switch channel {
	case "usb", "cloud_sync", "fim":
		return "explorer.exe"
	case "browser_upload", "ai_prompt", "ai_response":
		return "chrome.exe"
	case "email":
		return "outlook.exe"
	case "print":
		return "winword.exe"
	default:
		return "explorer.exe"
	}
}
