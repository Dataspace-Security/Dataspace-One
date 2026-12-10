package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeCluster is an API server with two nodes, a few workloads and pods.
type fakeCluster struct {
	t          *testing.T
	srv        *httptest.Server
	mu         sync.Mutex
	writes     []string
	unsched    map[string]bool
	pdbBlocked map[string]bool // pod -> eviction refused
	evicted    map[string]bool
	heartbeat  time.Time
}

func newFakeCluster(t *testing.T) *fakeCluster {
	f := &fakeCluster{t: t, unsched: map[string]bool{}, pdbBlocked: map[string]bool{}, evicted: map[string]bool{},
		heartbeat: time.Now()}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCluster) client(write bool) *Client {
	return &Client{APIURL: f.srv.URL, Token: "sa-token", Write: write, HTTP: f.srv.Client()}
}

func (f *fakeCluster) node(name, kubelet string) map[string]any {
	return map[string]any{
		"metadata": map[string]any{"name": name, "labels": map[string]string{}},
		"spec":     map[string]any{"unschedulable": f.unsched[name]},
		"status": map[string]any{
			"nodeInfo": map[string]string{"kubeletVersion": kubelet, "osImage": "Ubuntu 22.04.4 LTS",
				"kernelVersion": "5.15.0", "containerRuntimeVersion": "containerd://1.7.2", "machineID": "mid-" + name},
			"conditions": []map[string]any{{"type": "Ready", "status": "True", "lastHeartbeatTime": f.heartbeat.UTC().Format(time.RFC3339)}},
			"addresses":  []map[string]string{{"type": "InternalIP", "address": "10.0.0.1"}},
		},
	}
}

func (f *fakeCluster) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer sa-token" {
		w.WriteHeader(401)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != http.MethodGet {
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
	}
	enc := json.NewEncoder(w)
	switch {
	case r.URL.Path == "/version":
		enc.Encode(map[string]string{"gitVersion": "v1.29.4", "platform": "linux/amd64"})
	case r.URL.Path == "/api/v1/nodes":
		enc.Encode(map[string]any{"items": []any{f.node("node-a", "v1.29.4"), f.node("node-b", "v1.26.9")}})
	case strings.HasPrefix(r.URL.Path, "/api/v1/nodes/") && r.Method == http.MethodPatch:
		body, _ := io.ReadAll(r.Body)
		name := strings.TrimPrefix(r.URL.Path, "/api/v1/nodes/")
		f.unsched[name] = strings.Contains(string(body), "true")
		if r.Header.Get("Content-Type") != "application/strategic-merge-patch+json" {
			f.t.Errorf("patch content type %q", r.Header.Get("Content-Type"))
		}
		w.Write([]byte(`{}`))
	case strings.HasPrefix(r.URL.Path, "/api/v1/nodes/"):
		name := strings.TrimPrefix(r.URL.Path, "/api/v1/nodes/")
		enc.Encode(f.node(name, "v1.29.4"))
	case r.URL.Path == "/apis":
		enc.Encode(map[string]any{"groups": []any{
			map[string]any{"versions": []map[string]string{{"groupVersion": "apps/v1"}}},
			map[string]any{"versions": []map[string]string{{"groupVersion": "flowcontrol.apiserver.k8s.io/v1beta3"}, {"groupVersion": "flowcontrol.apiserver.k8s.io/v1"}}},
		}})
	case r.URL.Path == "/apis/apps/v1/deployments":
		enc.Encode(map[string]any{"items": []any{
			workload("kube-system", "coredns", "registry.k8s.io/coredns/coredns:v1.11.1"),
			workload("ingress-nginx", "ingress-nginx-controller", "registry.k8s.io/ingress-nginx/controller:v1.10.0@sha256:abc"),
			workload("prod", "web", "ghcr.io/team/web:2.0"),
		}})
	case r.URL.Path == "/apis/apps/v1/daemonsets":
		enc.Encode(map[string]any{"items": []any{
			workload("kube-system", "kube-proxy", "registry.k8s.io/kube-proxy:v1.29.4"),
			workload("kube-system", "calico-node", "docker.io/calico/node:v3.27.0"),
			workload("kube-system", "ebs-csi-node", "public.ecr.aws/ebs-csi-driver/aws-ebs-csi-driver:v1.28.0"),
		}})
	case r.URL.Path == "/apis/storage.k8s.io/v1/csidrivers":
		enc.Encode(map[string]any{"items": []any{map[string]any{"metadata": map[string]string{"name": "ebs.csi.aws.com"}}}})
	case r.URL.Path == "/api/v1/pods":
		sel := r.URL.Query().Get("fieldSelector")
		var items []any
		if sel == "status.phase=Running" {
			items = append(items, pod("prod", "web-1", "", "Running", "ghcr.io/team/web:2.0", "ghcr.io/team/web@sha256:"+strings.Repeat("1", 64)),
				pod("prod", "web-2", "", "Running", "ghcr.io/team/web:2.0", "ghcr.io/team/web@sha256:"+strings.Repeat("1", 64)))
		} else if sel == "spec.nodeName=node-a" {
			for _, name := range []string{"web-1", "db-0"} {
				if !f.evicted[name] {
					items = append(items, pod("prod", name, "", "Running", "x", ""))
				}
			}
			items = append(items, pod("kube-system", "calico-node-x", "DaemonSet", "Running", "x", ""))
		}
		enc.Encode(map[string]any{"metadata": map[string]string{}, "items": items})
	case strings.HasSuffix(r.URL.Path, "/eviction") && r.Method == http.MethodPost:
		parts := strings.Split(r.URL.Path, "/")
		name := parts[len(parts)-2]
		if f.pdbBlocked[name] {
			w.WriteHeader(429)
			w.Write([]byte(`{"message":"Cannot evict pod as it would violate the pod's disruption budget."}`))
			return
		}
		f.evicted[name] = true
		w.WriteHeader(201)
		w.Write([]byte(`{}`))
	default:
		f.t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		w.WriteHeader(404)
	}
}

func workload(ns, name, image string) map[string]any {
	return map[string]any{"metadata": map[string]any{"name": name, "namespace": ns},
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []map[string]string{{"name": "c", "image": image}}}}}}
}

func pod(ns, name, owner, phase, image, imageID string) map[string]any {
	md := map[string]any{"name": name, "namespace": ns}
	if owner != "" {
		md["ownerReferences"] = []map[string]string{{"kind": owner}}
	}
	return map[string]any{"metadata": md, "spec": map[string]string{"nodeName": "node-a"},
		"status": map[string]any{"phase": phase, "containerStatuses": []map[string]string{{"image": image, "imageID": imageID}}}}
}

func TestReadBuildsInventoryAndReadiness(t *testing.T) {
	f := newFakeCluster(t)
	inv, err := f.client(false).Read(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if inv.Version != "v1.29.4" || len(inv.Nodes) != 2 || inv.Nodes[0].MachineID != "mid-node-a" || !inv.Nodes[0].Ready {
		t.Fatalf("inventory = %+v", inv)
	}
	kinds := map[string]string{}
	for _, a := range inv.Addons {
		kinds[a.Kind+":"+a.Name] = a.Version
	}
	for _, want := range []string{"dns:coredns", "proxy:kube-proxy", "cni:calico-node", "csi:ebs-csi-node", "csi:ebs.csi.aws.com", "ingress:ingress-nginx-controller"} {
		if _, ok := kinds[want]; !ok {
			t.Errorf("add-on %s missing from %v", want, kinds)
		}
	}
	if kinds["dns:coredns"] != "v1.11.1" || kinds["ingress:ingress-nginx-controller"] != "v1.10.0" {
		t.Errorf("add-on versions %v", kinds)
	}
	if len(inv.Running) != 1 || inv.Running[0].Pods != 2 || inv.Running[0].Digest != "sha256:"+strings.Repeat("1", 64) {
		t.Fatalf("running = %+v", inv.Running)
	}
	r := inv.Readiness
	if r.Ready || r.Target != "1.30" {
		t.Fatalf("readiness = %+v", r)
	}
	var skew, api bool
	for _, is := range r.Issues {
		if is.Kind == "skew" && is.Subject == "node-b" && is.Severity == "blocker" {
			skew = true
		}
		if is.Kind == "deprecated_api" && is.Subject == "flowcontrol.apiserver.k8s.io/v1beta3" && is.Severity == "warning" {
			api = true
		}
	}
	if !skew || !api {
		t.Fatalf("issues = %+v", r.Issues)
	}
	if len(f.writes) != 0 {
		t.Fatalf("a read wrote: %v", f.writes)
	}
}

func TestReadinessBlocksOnARemovedAPIAndANewerKubelet(t *testing.T) {
	r := AssessReadiness("v1.24.17", []Node{{Name: "n", KubeletVersion: "v1.25.0"}}, []string{"policy/v1beta1"})
	if r.Ready || len(r.Issues) != 2 {
		t.Fatalf("readiness = %+v", r)
	}
	r = AssessReadiness("v1.30.1", []Node{{Name: "n", KubeletVersion: "v1.29.0"}}, []string{"apps/v1"})
	if !r.Ready {
		t.Fatalf("readiness = %+v", r)
	}
}

func TestReadOnlyConnectionRefusesWrites(t *testing.T) {
	f := newFakeCluster(t)
	c := f.client(false)
	if err := c.SetUnschedulable(context.Background(), "node-a", true); !errors.Is(err, ErrWriteNotAllowed) {
		t.Fatalf("cordon on read-only: %v", err)
	}
	if err := c.Evict(context.Background(), "prod", "web-1"); !errors.Is(err, ErrWriteNotAllowed) {
		t.Fatalf("evict on read-only: %v", err)
	}
	if err := c.get(context.Background(), "/api/v1/namespaces/prod/pods/web-1/exec", nil, nil); err == nil {
		t.Fatal("exec path accepted")
	}
	if len(f.writes) != 0 {
		t.Fatalf("writes reached the server: %v", f.writes)
	}
}

type gate struct{ done bool }

func (g *gate) Patched(context.Context, string, time.Time) (bool, string, error) {
	if g.done {
		return true, "", nil
	}
	return false, "2 patches outstanding", nil
}

func TestMaintenanceRunCordonsDrainsRespectingBudgetsPatchesAndUncordons(t *testing.T) {
	f := newFakeCluster(t)
	c := f.client(true)
	f.pdbBlocked["db-0"] = true
	run := NewRun([]NodeStep{{Name: "node-a", DeviceID: "dev-1"}, {Name: "node-b"}})
	ctx := context.Background()
	now := time.Now()
	g := &gate{}
	if Step(ctx, &run, c, g, now) {
		t.Fatal("a run awaiting approval moved")
	}
	run.State = RunRunning
	step := func() {
		t.Helper()
		now = now.Add(time.Second)
		f.mu.Lock()
		f.heartbeat = now.Add(time.Second)
		f.mu.Unlock()
		Step(ctx, &run, c, g, now)
	}
	step() // pending -> cordon
	step() // cordon
	if !f.unsched["node-a"] || run.Nodes[0].Step != StepDrain {
		t.Fatalf("after cordon: %+v", run.Nodes[0])
	}
	step() // drain: web-1 evicted, db-0 blocked by its budget
	if run.Nodes[0].Step != StepDrain || !strings.Contains(run.Nodes[0].Detail, "disruption budget") || !f.evicted["web-1"] || f.evicted["db-0"] {
		t.Fatalf("drain with a budget: %+v %v", run.Nodes[0], f.evicted)
	}
	f.pdbBlocked["db-0"] = false
	step() // db-0 evicted now
	step() // nothing left -> patch
	if run.Nodes[0].Step != StepPatch {
		t.Fatalf("after drain: %+v", run.Nodes[0])
	}
	step()
	if run.Nodes[0].Step != StepPatch || run.Nodes[0].Detail != "2 patches outstanding" {
		t.Fatalf("waiting for the agent: %+v", run.Nodes[0])
	}
	g.done = true
	step() // -> uncordon
	step() // uncordon
	if f.unsched["node-a"] {
		t.Fatal("node-a still cordoned")
	}
	step() // health
	if run.Current != 1 || run.Nodes[0].Step != StepDone {
		t.Fatalf("after health: %+v", run)
	}
	// node-b is not linked to a device: the run pauses at the patch step,
	// leaving the node cordoned and drained for a person.
	for i := 0; i < 6 && run.State == RunRunning; i++ {
		step()
	}
	if run.State != RunPaused || !strings.Contains(run.Detail, "not linked") || run.Nodes[1].Step != StepPatch {
		t.Fatalf("unlinked node: %+v", run)
	}
}
