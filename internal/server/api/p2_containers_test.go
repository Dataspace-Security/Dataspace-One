package api_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"


	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/discovery/cloud"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// p2Fixture is the default fixture with two owners in tenant A (a request
// and its approval must come from different people) and an outbound HTTP
// client that trusts the test's TLS fakes.
type p2Fixture struct {
	*fixture
	auth stubVerifier
}

func newP2Fixture(t *testing.T, client *http.Client) *p2Fixture {
	t.Helper()
	var auth stubVerifier
	f := newFixtureWithEnvOptions(t, func(_ *storetest.Env, o *api.Options) {
		auth = o.Auth.(stubVerifier)
		o.OutboundHTTP = client
	})
	pf := &p2Fixture{fixture: f, auth: auth}
	for _, name := range []string{"owner1", "owner2"} {
		u, err := f.env.DB.CreateUser(context.Background(), store.User{TenantID: f.tenantA.ID, Email: name + "@alpha.example", Role: "owner"})
		if err != nil {
			t.Fatal(err)
		}
		auth["token-"+name] = tenancy.Principal{UserID: u.ID, TenantID: f.tenantA.ID, Email: u.Email, Role: "owner"}
	}
	return pf
}

func (f *fixture) p2send(t *testing.T, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

const p2Dpkg = "Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2.15-2+b2\n"

// tinyRegistry serves one anonymous image: team/app:1.0, one layer.
func tinyRegistry(t *testing.T) (*httptest.Server, string) {
	var layer bytes.Buffer
	gz := gzip.NewWriter(&layer)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "var/lib/dpkg/status", Mode: 0o644, Size: int64(len(p2Dpkg)), Typeflag: tar.TypeReg})
	tw.Write([]byte(p2Dpkg))
	tw.Close()
	gz.Close()
	dig := func(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }
	cfg := []byte(`{"created":"2026-11-01T00:00:00Z","os":"linux","architecture":"amd64"}`)
	blobs := map[string][]byte{dig(layer.Bytes()): layer.Bytes(), dig(cfg): cfg}
	man, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": dig(cfg), "size": len(cfg)},
		"layers": []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": dig(layer.Bytes()), "size": layer.Len()}}})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/team/app/manifests/1.0" || r.URL.Path == "/v2/team/app/manifests/"+dig(man):
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			w.Write(man)
		case strings.HasPrefix(r.URL.Path, "/v2/team/app/blobs/"):
			b, ok := blobs[strings.TrimPrefix(r.URL.Path, "/v2/team/app/blobs/")]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Write(b)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, dig(man)
}

func importCatalogue(t *testing.T, f *fixture) {
	t.Helper()
	rec := f.p2send(t, http.MethodPost, "/api/v1/vulnerabilities", "token-a", map[string]any{"source": "test",
		"records": []protocol.VulnRecord{{Product: "openssl", Version: "3.0.11-1~deb12u2", CVE: "CVE-2024-0001", Title: "openssl flaw"}}})
	if rec.Code != http.StatusOK {
		t.Fatalf("catalogue import = %d %s", rec.Code, rec.Body)
	}
}

func TestContainerScanFindingsSBOMPolicyAndAdmission(t *testing.T) {
	reg, digest := tinyRegistry(t)
	f := newP2Fixture(t, reg.Client())
	importCatalogue(t, f.fixture)

	if rec := f.p2send(t, http.MethodPost, "/api/v1/containers/registries", "token-a-analyst",
		map[string]any{"name": "r", "provider": "generic", "base_url": reg.URL}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst connect = %d", rec.Code)
	}
	rec := f.p2send(t, http.MethodPost, "/api/v1/containers/registries", "token-a",
		map[string]any{"name": "lab", "provider": "generic", "base_url": reg.URL})
	if rec.Code != http.StatusOK {
		t.Fatalf("connect = %d %s", rec.Code, rec.Body)
	}
	var created struct{ ID string }
	json.Unmarshal(rec.Body.Bytes(), &created)
	rec = f.p2send(t, http.MethodPost, "/api/v1/containers/registries/"+created.ID+"/scan", "token-a",
		map[string]string{"repository": "team/app", "tag": "1.0"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), digest) || strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("scan = %d %s", rec.Code, rec.Body)
	}
	ref := strings.TrimPrefix(reg.URL, "https://") + "/team/app"

	rec = f.do(t, http.MethodGet, "/api/v1/containers/images/detail?ref="+ref+"&digest="+digest, "token-a-analyst")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CVE-2024-0001") || !strings.Contains(rec.Body.String(), `"signature":"unsigned"`) {
		t.Fatalf("detail = %d %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/containers/images/sbom?ref="+ref+"&digest="+digest, "token-a-analyst")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"bomFormat": "CycloneDX"`) || !strings.Contains(rec.Body.String(), "pkg:deb/debian/openssl@") {
		t.Fatalf("sbom = %d %.400s", rec.Code, rec.Body)
	}

	// Policy: enforce, no signature required, block high and above. The
	// finding has no CVSS score (unknown severity), so the image passes.
	pol := map[string]any{"policy": map[string]any{"mode": "enforce", "require_signature": false, "block_severity": "high",
		"block_kev": true, "exempt_namespaces": []string{"kube-system"}}, "public_keys": []string{}}
	if rec := f.p2send(t, http.MethodPut, "/api/v1/containers/policy", "token-a-analyst", pol); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst policy = %d", rec.Code)
	}
	if rec := f.p2send(t, http.MethodPut, "/api/v1/containers/policy", "token-a", pol); rec.Code != http.StatusOK {
		t.Fatalf("policy = %d %s", rec.Code, rec.Body)
	}
	rec = f.p2send(t, http.MethodPost, "/api/v1/containers/policy/webhook-token", "token-a", nil)
	var tok struct{ Path string }
	json.Unmarshal(rec.Body.Bytes(), &tok)
	if rec.Code != http.StatusOK || !strings.HasPrefix(tok.Path, api.AdmissionPath) {
		t.Fatalf("webhook token = %d %s", rec.Code, rec.Body)
	}
	review := func(image string) map[string]any {
		body := fmt.Sprintf(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u1","kind":{"kind":"Pod"},
			"namespace":"prod","operation":"CREATE","object":{"spec":{"containers":[{"image":%q}]}}}}`, image)
		rec := f.p2send(t, http.MethodPost, tok.Path, "", []byte(body))
		if rec.Code != http.StatusOK {
			t.Fatalf("admission = %d %s", rec.Code, rec.Body)
		}
		return decode(t, rec.Body)["response"].(map[string]any)
	}
	if r := review(ref + ":1.0"); r["allowed"] != true {
		t.Fatalf("scanned image refused: %v", r)
	}
	if r := review(ref + "@" + digest); r["allowed"] != true {
		t.Fatalf("scanned digest refused: %v", r)
	}
	if r := review("docker.io/library/nginx:1.27"); r["allowed"] != false {
		t.Fatalf("unscanned image admitted: %v", r)
	}
	if rec := f.p2send(t, http.MethodPost, api.AdmissionPath+strings.Repeat("0", 64), "", []byte(`{}`)); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown webhook secret = %d", rec.Code)
	}

	// An SPDX SBOM for an image this product cannot pull.
	spdx := `{"spdxVersion":"SPDX-2.3","name":"web","packages":[{"SPDXID":"p1","name":"openssl","versionInfo":"3.0.11-1~deb12u2",
		"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/openssl@3.0.11-1~deb12u2"}]}]}`
	rec = f.p2send(t, http.MethodPost, "/api/v1/containers/sboms?ref=ghcr.io/team/web", "token-a", []byte(spdx))
	if rec.Code != http.StatusOK || decode(t, rec.Body)["findings"].(float64) != 1 {
		t.Fatalf("sbom upload = %d %s", rec.Code, rec.Body)
	}
	// Another workspace sees none of it.
	if rec := f.do(t, http.MethodGet, "/api/v1/containers/images", "token-b"); !strings.Contains(rec.Body.String(), `"images":[]`) {
		t.Fatalf("tenant B sees images: %s", rec.Body)
	}
}

// fakeCluster serves a cluster whose one node is tenant A's enrolled
// device and whose pod runs ghcr.io/team/web at digest *running.
func fakeCluster(t *testing.T, running *string, mu *sync.Mutex) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sa-token" {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		d := *running
		mu.Unlock()
		switch r.URL.Path {
		case "/version":
			fmt.Fprint(w, `{"gitVersion":"v1.30.2"}`)
		case "/api/v1/nodes":
			fmt.Fprint(w, `{"items":[{"metadata":{"name":"alpha-laptop","labels":{}},"status":{"nodeInfo":{"kubeletVersion":"v1.30.2","machineID":"x"},
				"conditions":[{"type":"Ready","status":"True"}]}}]}`)
		case "/apis":
			fmt.Fprint(w, `{"groups":[]}`)
		case "/apis/apps/v1/deployments", "/apis/apps/v1/daemonsets", "/apis/storage.k8s.io/v1/csidrivers":
			fmt.Fprint(w, `{"items":[]}`)
		case "/api/v1/pods":
			fmt.Fprintf(w, `{"metadata":{},"items":[{"metadata":{"name":"web-1","namespace":"prod"},"status":{"phase":"Running",
				"containerStatuses":[{"image":"ghcr.io/team/web:2.0","imageID":"ghcr.io/team/web@%s"}]}}]}`, d)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestClusterReadRemediationAndMaintenanceApproval(t *testing.T) {
	var mu sync.Mutex
	d1, d2 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	running := d1
	cl := fakeCluster(t, &running, &mu)
	f := newP2Fixture(t, cl.Client())
	importCatalogue(t, f.fixture)
	sbom := func(digest, version string) {
		doc := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"openssl","version":"` + version +
			`","purl":"pkg:deb/debian/openssl@` + version + `"}]}`
		if rec := f.p2send(t, http.MethodPost, "/api/v1/containers/sboms?ref=ghcr.io/team/web&digest="+digest, "token-a", []byte(doc)); rec.Code != http.StatusOK {
			t.Fatalf("sbom = %d %s", rec.Code, rec.Body)
		}
	}
	sbom(d1, "3.0.11-1~deb12u2") // vulnerable
	sbom(d2, "3.0.15-1~deb12u1") // fixed

	// Writes need cluster.maintain: an admin may not allow them.
	in := map[string]any{"name": "prod", "api_url": cl.URL, "token": "sa-token", "write_enabled": true}
	if rec := f.p2send(t, http.MethodPost, "/api/v1/k8s/clusters", "token-a", in); rec.Code != http.StatusForbidden {
		t.Fatalf("admin write-enabled cluster = %d", rec.Code)
	}
	rec := f.p2send(t, http.MethodPost, "/api/v1/k8s/clusters", "token-owner1", in)
	if rec.Code != http.StatusOK {
		t.Fatalf("cluster = %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["id"].(string)
	rec = f.p2send(t, http.MethodPost, "/api/v1/k8s/clusters/"+id+"/read", "token-a", nil)
	if rec.Code != http.StatusOK || decode(t, bytes.NewReader(rec.Body.Bytes()))["remediations_opened"].(float64) != 1 {
		t.Fatalf("read = %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"device_id"`) {
		t.Fatalf("node not linked to the enrolled device: %s", rec.Body)
	}
	// The fixed digest rolls out: the remediation closes.
	mu.Lock()
	running = d2
	mu.Unlock()
	rec = f.p2send(t, http.MethodPost, "/api/v1/k8s/clusters/"+id+"/read", "token-a", nil)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["remediations_resolved"].(float64) != 1 {
		t.Fatalf("second read = %d %s", rec.Code, rec.Body)
	}
	rec = f.do(t, http.MethodGet, "/api/v1/containers/remediations", "token-a-analyst")
	if !strings.Contains(rec.Body.String(), `"resolved_digest":"`+d2+`"`) {
		t.Fatalf("remediations = %s", rec.Body)
	}

	// Maintenance: requested by one owner, approved by another.
	if rec := f.p2send(t, http.MethodPost, "/api/v1/k8s/clusters/"+id+"/maintenance", "token-a",
		map[string]any{"nodes": []string{"alpha-laptop"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("admin maintenance = %d", rec.Code)
	}
	rec = f.p2send(t, http.MethodPost, "/api/v1/k8s/clusters/"+id+"/maintenance", "token-owner1",
		map[string]any{"nodes": []string{"alpha-laptop"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("maintenance = %d %s", rec.Code, rec.Body)
	}
	runID := decode(t, rec.Body)["id"].(string)
	if rec := f.p2send(t, http.MethodPost, "/api/v1/k8s/clusters/"+id+"/maintenance", "token-owner1",
		map[string]any{"nodes": []string{"alpha-laptop"}}); rec.Code != http.StatusConflict {
		t.Fatalf("second active run = %d", rec.Code)
	}
	if rec := f.p2send(t, http.MethodPost, "/api/v1/k8s/maintenance/"+runID+"/approve", "token-owner1", nil); rec.Code != http.StatusConflict {
		t.Fatalf("self-approval = %d %s", rec.Code, rec.Body)
	}
	if rec := f.p2send(t, http.MethodPost, "/api/v1/k8s/maintenance/"+runID+"/approve", "token-owner2", nil); rec.Code != http.StatusOK ||
		decode(t, rec.Body)["state"] != "running" {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	if rec := f.p2send(t, http.MethodPost, "/api/v1/k8s/maintenance/"+runID+"/pause", "token-owner1", nil); rec.Code != http.StatusOK ||
		decode(t, rec.Body)["state"] != "paused" {
		t.Fatalf("pause = %d %s", rec.Code, rec.Body)
	}

	// A read-only cluster cannot be maintained.
	rec = f.p2send(t, http.MethodPost, "/api/v1/k8s/clusters", "token-a", map[string]any{"name": "ro", "api_url": cl.URL, "token": "sa-token"})
	ro := decode(t, rec.Body)["id"].(string)
	if rec := f.p2send(t, http.MethodPost, "/api/v1/k8s/clusters/"+ro+"/maintenance", "token-owner1",
		map[string]any{"nodes": []string{"alpha-laptop"}}); rec.Code != http.StatusConflict {
		t.Fatalf("maintenance on a read-only cluster = %d %s", rec.Code, rec.Body)
	}
}

func TestManagedServicesApplyOnlyAfterASecondPerson(t *testing.T) {
	const arn = "arn:aws:rds:ap-south-1:111122223333:db:orders"
	var mu sync.Mutex
	applied := 0
	aws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("Action") {
		case "DescribeDBInstances":
			fmt.Fprintf(w, `<R><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>orders</DBInstanceIdentifier>
				<DBInstanceArn>%s</DBInstanceArn><Engine>postgres</Engine><EngineVersion>15.4</EngineVersion></DBInstance></DBInstances></DescribeDBInstancesResult></R>`, arn)
		case "DescribePendingMaintenanceActions":
			fmt.Fprintf(w, `<R><DescribePendingMaintenanceActionsResult><PendingMaintenanceActions><ResourcePendingMaintenanceActions>
				<ResourceIdentifier>%s</ResourceIdentifier><PendingMaintenanceActionDetails><PendingMaintenanceAction><Action>system-update</Action>
				</PendingMaintenanceAction></PendingMaintenanceActionDetails></ResourcePendingMaintenanceActions></PendingMaintenanceActions>
				</DescribePendingMaintenanceActionsResult></R>`, arn)
		case "ApplyPendingMaintenanceAction":
			mu.Lock()
			applied++
			mu.Unlock()
			fmt.Fprint(w, `<R/>`)
		default:
			if r.URL.Path == "/clusters" {
				fmt.Fprint(w, `{"clusters":[]}`)
				return
			}
			w.WriteHeader(404)
		}
	}))
	defer aws.Close()
	f := newP2Fixture(t, nil)
	f.server.SetCloudReader(cloud.NewReaderWithHosts(aws.Client(), map[string]string{"rds": aws.URL, "eks": aws.URL}))
	if rec := f.p2send(t, http.MethodPut, "/api/v1/discovery/sources/aws", "token-a", map[string]any{
		"config": map[string]any{"access_key_id": "AKIAEXAMPLEKEY0001", "regions": []string{"ap-south-1"}}, "secret": "s3cret"}); rec.Code/100 != 2 {
		t.Fatalf("discovery source = %d %s", rec.Code, rec.Body)
	}
	if rec := f.p2send(t, http.MethodPost, "/api/v1/cloud/managed/read", "token-a", map[string]string{"provider": "aws"}); rec.Code != http.StatusOK {
		t.Fatalf("read = %d %s", rec.Code, rec.Body)
	}
	rec := f.do(t, http.MethodGet, "/api/v1/cloud/managed", "token-a-analyst")
	if !strings.Contains(rec.Body.String(), `"system-update"`) || !strings.Contains(rec.Body.String(), `"kind":"rds"`) {
		t.Fatalf("managed = %s", rec.Body)
	}
	req := map[string]string{"provider": "aws", "resource_id": arn, "action": "system-update", "reason": "patch window agreed with the DB team"}
	if rec := f.p2send(t, http.MethodPost, "/api/v1/cloud/managed/maintenance", "token-a", req); rec.Code != http.StatusForbidden {
		t.Fatalf("admin request = %d", rec.Code)
	}
	rec = f.p2send(t, http.MethodPost, "/api/v1/cloud/managed/maintenance", "token-owner1", req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("request = %d %s", rec.Code, rec.Body)
	}
	id := decode(t, rec.Body)["id"].(string)
	if rec := f.p2send(t, http.MethodPost, "/api/v1/cloud/managed/maintenance/"+id+"/approve", "token-owner1", nil); rec.Code != http.StatusForbidden || applied != 0 {
		t.Fatalf("self-approval = %d, applied %d", rec.Code, applied)
	}
	rec = f.p2send(t, http.MethodPost, "/api/v1/cloud/managed/maintenance/"+id+"/approve", "token-owner2", nil)
	if rec.Code != http.StatusOK || decode(t, rec.Body)["state"] != "applied" || applied != 1 {
		t.Fatalf("approve = %d %s applied %d", rec.Code, rec.Body, applied)
	}
	if rec := f.p2send(t, http.MethodPost, "/api/v1/cloud/managed/maintenance/"+id+"/approve", "token-owner2", nil); rec.Code != http.StatusConflict {
		t.Fatalf("second approval = %d", rec.Code)
	}
}
