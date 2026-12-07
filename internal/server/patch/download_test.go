package patch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// These tests need Postgres (storetest) like patch_test.go; they have NOT been
// run on the authoring host, which has no Go toolchain.

// presignStore is an fs store that can "presign", standing in for S3.
type presignStore struct{ objstore.Store }

func (p presignStore) Presign(_ context.Context, key string, op objstore.PresignOp, ttl time.Duration) (string, error) {
	return "https://objects.example/" + key + "?op=" + string(op) + "&ttl=" + ttl.String(), nil
}

type dlFixture struct {
	s        *Service
	tenant   uuid.UUID
	device   uuid.UUID
	sha      string
	size     int64
	depID    string
	packageI string
}

// newDLFixture seeds: approved package whose content is published, an endpoint
// for the device, an active deployment and a pending target.
func newDLFixture(t *testing.T, objects objstore.Store, mode string) *dlFixture {
	t.Helper()
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "dl-"+uuid.NewString()[:8])
	ctx := context.Background()

	s, err := New(env.DB, objects, nil, Options{DownloadMode: mode, PresignTTL: 5 * time.Minute})
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	content := "package-bytes-" + uuid.NewString()
	sum := sha256.Sum256([]byte(content))
	f := &dlFixture{
		s: s, tenant: tenant.ID, device: uuid.New(),
		sha: hex.EncodeToString(sum[:]), size: int64(len(content)),
		depID: "d-" + uuid.NewString()[:12], packageI: "pkg-" + uuid.NewString()[:8],
	}

	src := filepath.Join(t.TempDir(), "q.bin")
	if err := os.WriteFile(src, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.PublishFunc(tenant.ID)(Package{QuarantinePath: src, SHA256: f.sha, Size: f.size}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	err = s.db.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		bundle := "bundle-" + f.packageI
		if _, err := tx.Exec(ctx, `
			insert into patch_bundles (id, tenant_id, bundle_id, state, filename, file_sha256, file_size, received_at)
			values ($1,$2,$3,'validated','b.pmb','00000000',1, now())`, store.NewID(), tenant.ID, bundle); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
				product_code, severity, release_date, applicability, file_name, size, sha256, source_url,
				vendor_signature, quarantine_path, state, state_at, created_at, supersedes, prerequisites)
			values ($1,$2,$3,$4,'Title','Vendor','msu','1.0','KB1','', 'important', '2024-01-01',
				'{"os":"windows","arch":"any"}','f.msu',$5,$6,'', '{}', '/q/f.msu', 'approved','now','now','[]','[]')`,
			store.NewID(), tenant.ID, f.packageI, bundle, f.size, f.sha); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
				groups, site, last_seen, agent_version, enrolled_at, secret_hash)
			values ($1,$2,$3,'host','windows','Windows 11 (26100.1)',26100,'x64','["all"]','site','now','1.0','now','s')`,
			store.NewID(), tenant.ID, f.device.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_deployments (id, tenant_id, deployment_id, package_id, name, state, justification,
				rings, current_ring, max_failure_pct, max_retries, window_start, window_end, created_by, created_at, updated_at)
			-- An active deployment always has >=1 ring (NewDeployment.validate requires
			-- 1-10), and evaluate's auto-pause path indexes d.Rings[failRing].
			values ($1,$2,$3,$4,'roll','active','','[{"name":"all","groups":["all"]}]',0,10,3,'','','user:c','now','now')`,
			store.NewID(), tenant.ID, f.depID, f.packageI); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			insert into patch_targets (tenant_id, deployment_id, endpoint_id, package_id, ring, state, updated_at)
			values ($1,$2,$3,$4,0,'pending','now')`, tenant.ID, f.depID, f.device.String(), f.packageI)
		return err
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return f
}

func (f *dlFixture) setPackageSource(t *testing.T, source string) {
	t.Helper()
	f.exec(t, `update patch_packages set source_url = $1 where package_id = $2`, source, f.packageI)
}

func (f *dlFixture) setRingMode(t *testing.T, mode string) {
	t.Helper()
	f.exec(t, `update patch_deployments set ring_mode = $1 where deployment_id = $2`, mode, f.depID)
}

func (f *dlFixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	err := f.s.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, q, args...)
		return err
	})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
}

func newFS(t *testing.T) objstore.Store {
	t.Helper()
	st, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestGrantIsPresignedWhenBackendCanPresign(t *testing.T) {
	f := newDLFixture(t, presignStore{newFS(t)}, "")
	g, err := f.s.AuthorizeDownload(context.Background(), f.tenant, f.device, f.depID, f.packageI)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if g.Mode != GrantPresigned {
		t.Fatalf("mode = %s, want presigned", g.Mode)
	}
	wantKey := "tenants/" + f.tenant.String() + "/patch/" + f.sha[:2] + "/" + f.sha
	if !strings.Contains(g.URL, wantKey+"?") {
		t.Fatalf("url %q does not name exactly %s", g.URL, wantKey)
	}
	if !strings.Contains(g.URL, "ttl=5m0s") || g.ExpiresAt.After(time.Now().Add(5*time.Minute+time.Second)) {
		t.Fatalf("ttl not bounded by PresignTTL: %q %v", g.URL, g.ExpiresAt)
	}
	if g.SHA256 != f.sha || g.Size != f.size {
		t.Fatalf("sha/size = %s/%d, want catalog values", g.SHA256, g.Size)
	}
	// Streaming is not available when the grant is presigned.
	if _, _, _, err := f.s.OpenContent(context.Background(), f.tenant, f.device, f.depID, f.packageI); !errors.Is(err, ErrForbidden) {
		t.Fatalf("stream while presigned = %v, want ErrForbidden", err)
	}
}

func TestGrantStreamsOnFilesystem(t *testing.T) {
	f := newDLFixture(t, newFS(t), "auto")
	ctx := context.Background()
	g, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if g.Mode != GrantStream || g.URL != ContentPath(f.depID, f.packageI) {
		t.Fatalf("grant = %+v, want stream via content path", g)
	}
	rc, info, sha, err := f.s.OpenContent(ctx, f.tenant, f.device, f.depID, f.packageI)
	if err != nil {
		t.Fatalf("open content: %v", err)
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	if sha != f.sha || info.Size != f.size || int64(len(b)) != f.size {
		t.Fatalf("content mismatch: sha=%s size=%d len=%d", sha, info.Size, len(b))
	}
}

func TestPresignedModeOnFilesystemErrors(t *testing.T) {
	f := newDLFixture(t, newFS(t), "presigned")
	_, err := f.s.AuthorizeDownload(context.Background(), f.tenant, f.device, f.depID, f.packageI)
	if !errors.Is(err, objstore.ErrPresignUnsupported) {
		t.Fatalf("presigned mode on fs = %v, want ErrPresignUnsupported (no silent streaming)", err)
	}
}

func TestDownloadRefusals(t *testing.T) {
	ctx := context.Background()
	f := newDLFixture(t, newFS(t), "")

	// Another device has no target: not found, indistinguishable from absent.
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, uuid.New(), f.depID, f.packageI); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong device = %v, want ErrNotFound", err)
	}
	// A paused deployment serves nothing.
	f.exec(t, `update patch_deployments set state = 'paused' where deployment_id = $1`, f.depID)
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI); !errors.Is(err, ErrForbidden) {
		t.Fatalf("paused deployment = %v, want ErrForbidden", err)
	}
	f.exec(t, `update patch_deployments set state = 'active' where deployment_id = $1`, f.depID)
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI); err != nil {
		t.Fatalf("reactivated: %v", err)
	}
	// A revoked package is never served, on either path.
	f.exec(t, `update patch_packages set state = 'revoked' where package_id = $1`, f.packageI)
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked package grant = %v, want ErrForbidden", err)
	}
	if _, _, _, err := f.s.OpenContent(ctx, f.tenant, f.device, f.depID, f.packageI); !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked package stream = %v, want ErrForbidden", err)
	}
}

func TestPresignDefaultsAreTight(t *testing.T) {
	if DefaultPresignTTL != 5*time.Minute || MaxPresignTTL != 15*time.Minute {
		t.Fatalf("default/max presign TTL = %s/%s, want 5m/15m", DefaultPresignTTL, MaxPresignTTL)
	}
	s, err := New(storetest.Start(t).DB, nil, nil, Options{PresignTTL: 3 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if s.presignTTL != MaxPresignTTL {
		t.Fatalf("an oversized TTL was kept as %s, want the %s cap", s.presignTTL, MaxPresignTTL)
	}
}

func TestSeventhPresignedGrantIsRefused(t *testing.T) {
	ctx := context.Background()
	f := newDLFixture(t, presignStore{newFS(t)}, "")
	for i := 1; i <= maxGrantsPerTarget; i++ {
		if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI); err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
	}
	_, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI)
	if !errors.Is(err, ErrForbidden) || !strings.Contains(err.Error(), "grant limit") {
		t.Fatalf("grant %d = %v, want ErrForbidden (grant limit)", maxGrantsPerTarget+1, err)
	}

	// A re-dispatch (the target goes back to pending and is assigned again)
	// resets the counter.
	f.exec(t, `update patch_targets set grants_issued = 0 where deployment_id = $1`, f.depID)
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI); err != nil {
		t.Fatalf("after reset: %v", err)
	}
}

func TestGrantAuditCarriesClientIPAndTTL(t *testing.T) {
	ctx := WithClientIP(context.Background(), "203.0.113.9")
	f := newDLFixture(t, presignStore{newFS(t)}, "")
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'patch.download_granted'
		and detail::jsonb ->> 'client_ip' = '203.0.113.9' and detail::jsonb ->> 'ttl' = '5m0s'`); n != 1 {
		t.Fatalf("audit rows with client_ip and ttl = %d, want 1", n)
	}
	if n := f.count(t, `select count(*) from patch_targets where deployment_id = $1 and grants_issued = 1
		and last_grant_ip = '203.0.113.9' and last_grant_at <> ''`, f.depID); n != 1 {
		t.Fatalf("target grant accounting not recorded")
	}
}

func TestStreamPathIsNotCountedAgainstTheGrantCeiling(t *testing.T) {
	ctx := context.Background()
	f := newDLFixture(t, newFS(t), "auto")
	for i := 0; i < maxGrantsPerTarget+2; i++ {
		if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI); err != nil {
			t.Fatalf("stream grant %d: %v", i+1, err)
		}
		rc, _, _, err := f.s.OpenContent(ctx, f.tenant, f.device, f.depID, f.packageI)
		if err != nil {
			t.Fatalf("stream open %d: %v", i+1, err)
		}
		rc.Close()
	}
}

func TestNoObjectStoreIsAClearError(t *testing.T) {
	f := newDLFixture(t, newFS(t), DownloadAuto)
	f.s.objects = nil // the tenant's deployment has no object store
	ctx := context.Background()
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI); !errors.Is(err, ErrObjectsNotConfigured) {
		t.Fatalf("got %v, want ErrObjectsNotConfigured", err)
	}
	// An agent-fetched package never touches the object store, so it is
	// still granted.
	f.setPackageSource(t, "https://vendor.example/f.msu")
	g, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI)
	if err != nil || g.Mode != GrantAgent {
		t.Fatalf("agent grant without an object store: %+v, %v", g, err)
	}
	s := &Service{}
	if err := s.PublishFunc(uuid.New())(Package{}); !errors.Is(err, ErrObjectsNotConfigured) {
		t.Fatalf("publish got %v, want ErrObjectsNotConfigured", err)
	}
}

// Low 13: a long name is cut without splitting a character.
func TestDeviceDeploymentNameCutsOnACharacter(t *testing.T) {
	name := DeviceDeploymentName(strings.Repeat("é", 150), "host")
	if len(name) > 200 || !utf8.ValidString(name) {
		t.Errorf("name is %d bytes, valid UTF-8 %v", len(name), utf8.ValidString(name))
	}
}

// brokenPresignStore can presign in principle but fails right now.
type brokenPresignStore struct{ objstore.Store }

func (brokenPresignStore) Presign(context.Context, string, objstore.PresignOp, time.Duration) (string, error) {
	return "", errors.New("signer unavailable")
}

// In auto mode a presign outage is an error on both paths: the content
// endpoint does not fall back to streaming what the grant refused.
func TestAutoModeDoesNotStreamOnAPresignOutage(t *testing.T) {
	f := newDLFixture(t, brokenPresignStore{newFS(t)}, DownloadAuto)
	ctx := context.Background()
	if _, err := f.s.AuthorizeDownload(ctx, f.tenant, f.device, f.depID, f.packageI); err == nil {
		t.Fatal("grant issued during a presign outage")
	}
	if rc, _, _, err := f.s.OpenContent(ctx, f.tenant, f.device, f.depID, f.packageI); err == nil {
		rc.Close()
		t.Fatal("content streamed during a presign outage")
	}
}
