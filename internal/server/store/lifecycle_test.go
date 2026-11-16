package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Retiring a device. The property that matters is not that a column gets set --
// it is that the machine cannot get back in, by either of the two routes it has:
// the certificate it already holds, and a fresh enrollment.

func certRow(t *testing.T, tenant store.Tenant, deviceID uuid.UUID) (revoked bool, reason string) {
	t.Helper()
	conn := adminConn(t)
	var r *time.Time
	var why *string
	if err := conn.QueryRow(context.Background(), `
		select revoked_at, revocation_reason from device_certificates
		where tenant_id = $1 and device_id = $2`, tenant.ID, deviceID).Scan(&r, &why); err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	if why != nil {
		reason = *why
	}
	return r != nil, reason
}

// issueTestCert records a certificate for a device, as enrollment would.
//
// The fingerprints are made unique per call rather than from the caller's label.
// tenant_cas.fingerprint and device_certificates.fingerprint are globally
// unique, so fixed strings collide with rows left by an earlier run against the
// same database -- which fails as a duplicate key in whichever test happens to
// run second, and reads like the code under test.
func issueTestCert(t *testing.T, tenant store.Tenant, deviceID uuid.UUID, serial string) {
	t.Helper()
	conn := adminConn(t)
	caID := store.NewID()
	unique := caID.String()
	if _, err := conn.Exec(context.Background(), `
		insert into tenant_cas (id, tenant_id, common_name, certificate, private_key,
		                        fingerprint, not_before, not_after)
		values ($1, $2, $3, 'cert', 'sealed-key', $4,
		        now() - interval '1 day', now() + interval '365 days')`,
		caID, tenant.ID, "Dataspace DLP Issuing CA "+unique, []byte("ca-fp-"+unique)); err != nil {
		t.Fatalf("create CA: %v", err)
	}
	if _, err := conn.Exec(context.Background(), `
		insert into device_certificates (id, tenant_id, device_id, ca_id, serial_number,
		                                 fingerprint, not_before, not_after)
		values ($1, $2, $3, $4, $5, $6, now() - interval '1 hour', now() + interval '30 days')`,
		store.NewID(), tenant.ID, deviceID, caID, serial+"-"+unique[:8], []byte("fp-"+unique)); err != nil {
		t.Fatalf("record certificate: %v", err)
	}
}

func TestRetiringRevokesInTheSameBreath(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "STOLEN-1")
	issueTestCert(t, tenant, device.ID, "serial-1")

	admin := newUser(t, tenant, "admin@bank.example")
	revoked, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, "laptop stolen at Andheri branch", &admin)
	if err != nil {
		t.Fatalf("retire: %v", err)
	}
	if revoked != 1 {
		t.Fatalf("revoked %d certificates, want 1", revoked)
	}

	// Retiring without revoking would leave the stolen machine's certificate
	// working for up to thirty days -- exactly the access the operator was trying
	// to stop. The two happen together or the feature is decorative.
	isRevoked, reason := certRow(t, tenant, device.ID)
	if !isRevoked {
		t.Fatal("the device was retired and its certificate still works")
	}
	if reason == "" {
		t.Error("the revocation records no reason")
	}

	got, err := testDB.DeviceByID(ctx, tenant.ID, device.ID)
	if err != nil {
		t.Fatalf("read device: %v", err)
	}
	if !got.Retired() {
		t.Fatal("the device does not report itself retired")
	}
	if got.RetirementReason != "laptop stolen at Andheri branch" {
		t.Errorf("reason is %q", got.RetirementReason)
	}
	if got.RetiredBy == nil || *got.RetiredBy != admin {
		t.Error("the record does not say who retired it")
	}
}

func TestARetiredMachineCannotEnrollAgain(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "STOLEN-2")

	if _, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, "stolen", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	// The upsert on (tenant, machine_id) is what makes a reinstalled agent land
	// on its existing row. It is also what would let a thief holding a live
	// enrollment token walk the machine straight back in with a fresh
	// certificate, which is the whole reason retirement exists separately from
	// revocation.
	_, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "STOLEN-2",
		Hostname: "stolen.bank.example", OS: "windows",
	})
	if !errors.Is(err, store.ErrDeviceRetired) {
		t.Fatalf("a retired machine enrolled again: err = %v", err)
	}
}

func TestReinstatingLetsItEnrollButKeepsTheRevocation(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RECOVERED-1")
	issueTestCert(t, tenant, device.ID, "serial-2")

	if _, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, "believed stolen", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if err := testDB.ReinstateDevice(ctx, tenant.ID, device.ID); err != nil {
		t.Fatalf("reinstate: %v", err)
	}

	back, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "RECOVERED-1",
		Hostname: "recovered.bank.example", OS: "windows",
	})
	if err != nil {
		t.Fatalf("a reinstated machine could not enroll: %v", err)
	}
	if back.ID != device.ID {
		t.Error("re-enrollment created a second device row rather than rebinding")
	}

	// The old certificate stays revoked. A credential revoked because a laptop
	// was believed stolen does not become trustworthy because the laptop came
	// back; the machine gets a new one.
	if isRevoked, _ := certRow(t, tenant, device.ID); !isRevoked {
		t.Fatal("reinstating un-revoked a certificate")
	}
}

func TestRevokingWithoutRetiringLeavesTheMachineEnrollable(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "SUSPECT-1")
	issueTestCert(t, tenant, device.ID, "serial-3")

	n, err := testDB.RevokeDeviceCertificatesFor(ctx, tenant.ID, device.ID, "key material may have leaked")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if n != 1 {
		t.Fatalf("revoked %d, want 1", n)
	}
	if isRevoked, _ := certRow(t, tenant, device.ID); !isRevoked {
		t.Fatal("the certificate was not revoked")
	}

	// The machine is still ours. Forcing a reissue must not require blocking a
	// device somebody is about to hand back to its user.
	if _, err := testDB.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "SUSPECT-1",
		Hostname: "suspect.bank.example", OS: "windows",
	}); err != nil {
		t.Fatalf("a revoked but not retired machine could not re-enroll: %v", err)
	}

	if got, _ := testDB.DeviceByID(ctx, tenant.ID, device.ID); got.Retired() {
		t.Error("revoking certificates retired the device")
	}
}

func TestRetirementIsTenantScoped(t *testing.T) {
	ctx := context.Background()
	alpha := newTenant(t, "alpha")
	beta := newTenant(t, "beta")
	betaDevice := enrollTestDevice(t, beta, "BETA-1")
	issueTestCert(t, beta, betaDevice.ID, "serial-beta")

	// Alpha naming beta's device id. RLS hides the row, so the update matches
	// nothing -- and the caller is told "not found" rather than "not yours",
	// which would confirm the id exists somewhere.
	if _, err := testDB.RetireDevice(ctx, alpha.ID, betaDevice.ID, "wrong tenant", nil); !errors.Is(err, store.ErrDeviceNotFound) {
		t.Fatalf("alpha retired beta's device: err = %v", err)
	}
	if _, err := testDB.RevokeDeviceCertificatesFor(ctx, alpha.ID, betaDevice.ID, "wrong tenant"); !errors.Is(err, store.ErrDeviceNotFound) {
		t.Fatalf("alpha revoked beta's certificates: err = %v", err)
	}

	if isRevoked, _ := certRow(t, beta, betaDevice.ID); isRevoked {
		t.Fatal("beta's certificate was revoked by alpha")
	}
	if got, _ := testDB.DeviceByID(ctx, beta.ID, betaDevice.ID); got.Retired() {
		t.Fatal("beta's device was retired by alpha")
	}
}

func TestRetiringTwiceIsRefused(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "TWICE-1")

	if _, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, "first", nil); err != nil {
		t.Fatalf("first retire: %v", err)
	}
	// Not an error to be swallowed: a second retire would overwrite the reason
	// and the timestamp of the first, and the first is the one that matters.
	if _, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, "second", nil); !errors.Is(err, store.ErrDeviceNotFound) {
		t.Fatalf("retiring twice: err = %v", err)
	}
	got, _ := testDB.DeviceByID(ctx, tenant.ID, device.ID)
	if got.RetirementReason != "first" {
		t.Errorf("the original reason was overwritten: %q", got.RetirementReason)
	}
}

func TestARetirementReasonIsRequired(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "NOREASON-1")

	for _, reason := range []string{"", "   "} {
		if _, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, reason, nil); err == nil {
			t.Errorf("retired with reason %q", reason)
		}
	}
	if got, _ := testDB.DeviceByID(ctx, tenant.ID, device.ID); got.Retired() {
		t.Fatal("a rejected retirement still set the flag")
	}
}

// TestRetiredDevicesLeaveTheFleetNumbers is the integration that is easy to
// forget. A retired laptop will never check in again, so leaving it in the
// denominator makes "devices reporting" fall further behind every time somebody
// leaves the company -- and rollout promotion is gated on exactly that ratio, so
// a fleet with enough retired machines stops promoting anything, permanently.
func TestRetiredDevicesLeaveTheFleetNumbers(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")

	active := enrollTestDevice(t, tenant, "FLEET-ACTIVE")
	leaving := enrollTestDevice(t, tenant, "FLEET-LEAVING")

	before, err := testDB.GetSummary(ctx, tenant.ID, time.Now())
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if before.Devices != 2 {
		t.Fatalf("summary counts %d devices, want 2", before.Devices)
	}
	beforeRings := ringTotal(t, tenant)

	if _, err := testDB.RetireDevice(ctx, tenant.ID, leaving.ID, "employee left", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	after, err := testDB.GetSummary(ctx, tenant.ID, time.Now())
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if after.Devices != 1 {
		t.Errorf("summary still counts %d devices after one was retired", after.Devices)
	}
	if got := ringTotal(t, tenant); got != beforeRings-1 {
		t.Errorf("rollout rings count %d devices, want %d", got, beforeRings-1)
	}

	// And the active one is still there, which is the half of this that a
	// too-eager filter would break.
	if got, err := testDB.DeviceByID(ctx, tenant.ID, active.ID); err != nil || got.Retired() {
		t.Errorf("the active device was affected: %v %v", got.Retired(), err)
	}
}

func ringTotal(t *testing.T, tenant store.Tenant) int {
	t.Helper()
	counts, err := testDB.RingCounts(context.Background(), tenant.ID)
	if err != nil {
		t.Fatalf("ring counts: %v", err)
	}
	total := 0
	for _, c := range counts {
		total += c.Devices
	}
	return total
}

func TestRetiredDevicesAreListedRatherThanHidden(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "LISTED-1")

	if _, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, "decommissioned", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	devices, err := testDB.ListDevices(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var found *store.Device
	for i := range devices {
		if devices[i].ID == device.ID {
			found = &devices[i]
		}
	}
	// Hiding it would make a machine that was cut off indistinguishable from one
	// that was never enrolled, and "did we retire that laptop?" is a question
	// somebody asks under pressure.
	if found == nil {
		t.Fatal("a retired device vanished from the console list")
	}
	if !found.Retired() || found.RetirementReason != "decommissioned" {
		t.Errorf("the list does not say why: %+v", found)
	}
}

// TestRetiredByEmailIsResolvedForTheConsole.
//
// RetiredBy is a raw user id, which answers nothing on its own -- "did we
// retire that laptop, and who did it" is asked under pressure, not looked up
// in the users table by hand. Both ListDevices and DeviceByID resolve it to
// an email the same way Incident's own AssignedEmail/ResolvedEmail already
// are, and this proves both call sites actually do it, not just one.
func TestRetiredByEmailIsResolvedForTheConsole(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RETIREDBY-1")
	admin := newUser(t, tenant, "admin@bank.example")

	if _, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, "role change", &admin); err != nil {
		t.Fatalf("retire: %v", err)
	}

	byID, err := testDB.DeviceByID(ctx, tenant.ID, device.ID)
	if err != nil {
		t.Fatalf("DeviceByID: %v", err)
	}
	if byID.RetiredByEmail != "admin@bank.example" {
		t.Errorf("DeviceByID RetiredByEmail = %q, want admin@bank.example", byID.RetiredByEmail)
	}

	devices, err := testDB.ListDevices(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	var found *store.Device
	for i := range devices {
		if devices[i].ID == device.ID {
			found = &devices[i]
		}
	}
	if found == nil {
		t.Fatal("the retired device is missing from ListDevices")
	}
	if found.RetiredByEmail != "admin@bank.example" {
		t.Errorf("ListDevices RetiredByEmail = %q, want admin@bank.example", found.RetiredByEmail)
	}
}

// A device retired with no actor recorded (an automated sweep, or a caller
// that passed nil) must read as unattributed, not as an empty string that
// happens to equal some real user's unset name -- and must not panic the
// join for lack of a row to match.
func TestRetiredByEmailIsEmptyWithNoActor(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "RETIREDBY-2")

	if _, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, "automated sweep", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	byID, err := testDB.DeviceByID(ctx, tenant.ID, device.ID)
	if err != nil {
		t.Fatalf("DeviceByID: %v", err)
	}
	if byID.RetiredByEmail != "" {
		t.Errorf("RetiredByEmail = %q for a retirement with no recorded actor, want empty", byID.RetiredByEmail)
	}
}

// A retired device must leave patch scope with it: the patch endpoint is what
// ring targeting, dispatch and the billable-endpoint count read, and its
// unfinished targets would otherwise hold a rollout ring open forever.
func TestRetiringADeviceRetiresItsPatchEndpoint(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "PATCH-1")
	other := enrollTestDevice(t, tenant, "PATCH-2")
	conn := adminConn(t)

	suffix := store.NewID().String()[:8]
	bundle, pkg, dep := "b-"+suffix, "pkg-"+suffix, "d-"+suffix
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, q, args...); err != nil {
			t.Fatalf("seed: %v\n%s", err, q)
		}
	}
	exec(`insert into patch_bundles (id, tenant_id, bundle_id, state, filename, file_sha256, file_size, received_at)
		values ($1,$2,$3,'validated','b.pmb','00',1, now())`, store.NewID(), tenant.ID, bundle)
	exec(`insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
			product_code, severity, release_date, applicability, file_name, size, sha256, source_url,
			vendor_signature, quarantine_path, state, state_at, created_at, supersedes, prerequisites)
		values ($1,$2,$3,$4,'T','V','msu','1','KB1','','important','2024-01-01',
			'{"os":"windows","arch":"any"}','f.msu',1,'abc','','{}','/q/f','approved','now','now','[]','[]')`,
		store.NewID(), tenant.ID, pkg, bundle)
	exec(`insert into patch_deployments (id, tenant_id, deployment_id, package_id, name, state, justification,
			current_ring, max_failure_pct, max_retries, window_start, window_end, created_by, created_at, updated_at, rings)
		values ($1,$2,$3,$4,'roll','active','',0,10,3,'','','user:c','now','now','[{"name":"all","groups":["all"]}]')`,
		store.NewID(), tenant.ID, dep, pkg)
	for _, d := range []uuid.UUID{device.ID, other.ID} {
		exec(`insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
				groups, site, last_seen, agent_version, enrolled_at, secret_hash)
			values ($1,$2,$3,'host','windows','11',1,'x64','["all"]','','now','1','now',$4)`,
			store.NewID(), tenant.ID, d.String(), "secret-"+d.String())
		exec(`insert into patch_targets (tenant_id, deployment_id, endpoint_id, package_id, ring, state, updated_at)
			values ($1,$2,$3,$4,0,'pending','now')`, tenant.ID, dep, d.String(), pkg)
	}

	if _, err := testDB.RetireDevice(ctx, tenant.ID, device.ID, "laptop returned", nil); err != nil {
		t.Fatalf("retire: %v", err)
	}

	var retiredAt, why, state, detail string
	if err := conn.QueryRow(ctx, `select retired_at, retired_reason from patch_endpoints
		where tenant_id = $1 and endpoint_id = $2`, tenant.ID, device.ID.String()).Scan(&retiredAt, &why); err != nil {
		t.Fatal(err)
	}
	if retiredAt == "" || why != "laptop returned" {
		t.Errorf("patch endpoint after retire: retired_at %q reason %q; it is still in patch scope", retiredAt, why)
	}
	if err := conn.QueryRow(ctx, `select state, detail from patch_targets
		where tenant_id = $1 and endpoint_id = $2`, tenant.ID, device.ID.String()).Scan(&state, &detail); err != nil {
		t.Fatal(err)
	}
	if state != "exception" || detail == "" {
		t.Errorf("the retired device's target is %q (%q), want exception with a reason", state, detail)
	}

	// Another device in the same tenant is untouched.
	if err := conn.QueryRow(ctx, `select retired_at, '' from patch_endpoints
		where tenant_id = $1 and endpoint_id = $2`, tenant.ID, other.ID.String()).Scan(&retiredAt, &why); err != nil {
		t.Fatal(err)
	}
	if retiredAt != "" {
		t.Errorf("retiring one device retired its neighbour's patch endpoint (%q)", retiredAt)
	}
	if err := conn.QueryRow(ctx, `select state, '' from patch_targets
		where tenant_id = $1 and endpoint_id = $2`, tenant.ID, other.ID.String()).Scan(&state, &detail); err != nil {
		t.Fatal(err)
	}
	if state != "pending" {
		t.Errorf("the neighbour's target moved to %q", state)
	}
}
