package infrapatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

// fakeVendor is an httptest TLS server whose handler the test supplies;
// it records every request line and checks the credential.
type fakeVendor struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls []string
}

func newFakeVendor(t *testing.T, auth func(*http.Request) bool, h func(w http.ResponseWriter, r *http.Request, body string)) *fakeVendor {
	t.Helper()
	f := &fakeVendor{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI()+" "+string(b))
		f.mu.Unlock()
		if !auth(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h(w, r, string(b))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeVendor) target(kind string) Target {
	sum := sha256.Sum256(f.srv.Certificate().Raw)
	return Target{Kind: kind, Name: kind + "-1", Address: strings.TrimPrefix(f.srv.URL, "https://"),
		Config: TargetConfig{TLSPinSHA256: hex.EncodeToString(sum[:]), Username: "svc"}}
}

func (f *fakeVendor) called(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

var testDrivers = realDrivers{reach: siem.ReachPrivate}

func TestVendorClientRefusesAnUnpinnedSelfSignedDeviceAndAWrongPin(t *testing.T) {
	f := newFakeVendor(t, func(*http.Request) bool { return true }, func(w http.ResponseWriter, _ *http.Request, _ string) {
		w.Write([]byte(`{"version":"v7.2.5"}`))
	})
	tg := f.target(KindFortiGate)
	tg.Config.TLSPinSHA256 = ""
	nd, _ := testDrivers.Network(tg, []byte("tok"))
	if _, err := nd.Facts(context.Background()); err == nil {
		t.Fatal("a self-signed certificate was accepted without a pin")
	}
	tg.Config.TLSPinSHA256 = strings.Repeat("ab", 32)
	nd, _ = testDrivers.Network(tg, []byte("tok"))
	if _, err := nd.Facts(context.Background()); err == nil {
		t.Fatal("a certificate that does not match the pin was accepted")
	}
	// The public-only address policy refuses loopback outright.
	pub := realDrivers{reach: siem.ReachPublic}
	nd, _ = pub.Network(f.target(KindFortiGate), []byte("tok"))
	if _, err := nd.Facts(context.Background()); err == nil {
		t.Fatal("loopback reached under the public address policy")
	}
}

func TestFortiGateReadsBacksUpAndUpgradesFromFortiGuard(t *testing.T) {
	version := "7.2.5"
	f := newFakeVendor(t, func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer tok" },
		func(w http.ResponseWriter, r *http.Request, body string) {
			switch r.URL.Path {
			case "/api/v2/monitor/system/status":
				w.Write([]byte(`{"version":"v` + version + `","serial":"FGT60FTK1","results":{"hostname":"edge-fw","model_name":"FortiGate","model_number":"60F"}}`))
			case "/api/v2/monitor/system/firmware":
				w.Write([]byte(`{"results":{"current":{"version":"v7.2.5"},"available":[{"id":"06000000FIMG0012302006","version":"v7.2.6"}]}}`))
			case "/api/v2/monitor/system/config/backup":
				w.Write([]byte("#config-version=FGT60F-7.2.5\nconfig system global\n    set hostname \"edge-fw\"\nend\n"))
			case "/api/v2/monitor/system/firmware/upgrade":
				if r.Method != http.MethodPost || !strings.Contains(body, `"source":"fortiguard"`) || !strings.Contains(body, "06000000FIMG0012302006") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				version = "7.2.6"
				w.Write([]byte(`{"status":"success","results":{"status":"success"}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
	ctx := context.Background()
	nd, err := testDrivers.Network(f.target(KindFortiGate), []byte("tok"))
	if err != nil {
		t.Fatal(err)
	}
	facts, err := nd.Facts(ctx)
	if err != nil || facts.Version != "7.2.5" || facts.Model != "FortiGate 60F" || facts.Serial != "FGT60FTK1" {
		t.Fatalf("facts = %+v %v", facts, err)
	}
	if cfg, err := nd.Backup(ctx); err != nil || !strings.Contains(string(cfg), "config system global") {
		t.Fatalf("backup = %q %v", cfg, err)
	}
	if !f.called("scope=global") {
		t.Fatal("backup did not ask for the global scope")
	}
	if _, err := nd.StartUpgrade(ctx, "7.4.0"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("upgrade to a version FortiGuard does not offer = %v", err)
	}
	job, err := nd.StartUpgrade(ctx, "7.2.6")
	if err != nil {
		t.Fatal(err)
	}
	if _, done, err := nd.PollUpgrade(ctx, job, "7.2.6"); err != nil || !done {
		t.Fatalf("poll = %v %v", done, err)
	}
	bad, _ := testDrivers.Network(f.target(KindFortiGate), []byte("wrong"))
	if _, err := bad.Facts(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong token = %v", err)
	}
}

func TestPANOSKeyStaysOutOfTheURLAndUpgradeWalksDownloadInstallRestart(t *testing.T) {
	version := "10.2.7"
	restarted := false
	f := newFakeVendor(t, func(r *http.Request) bool { return r.Header.Get("X-PAN-KEY") == "key1" },
		func(w http.ResponseWriter, r *http.Request, body string) {
			if r.URL.RawQuery != "" {
				t.Errorf("PAN-OS call carried a query string: %s", r.URL.RawQuery)
			}
			form, _ := url.ParseQuery(body)
			cmd := form.Get("cmd")
			w.Header().Set("Content-Type", "application/xml")
			switch {
			case form.Get("type") == "export":
				w.Write([]byte(`<config version="10.2.0"><devices/></config>`))
			case strings.Contains(cmd, "<show><system><info>"):
				w.Write([]byte(`<response status="success"><result><system><hostname>pa1</hostname><model>PA-440</model><serial>0123</serial><sw-version>` + version + `</sw-version></system></result></response>`))
			case strings.Contains(cmd, "<software><check>"):
				w.Write([]byte(`<response status="success"><result><sw-updates><versions><entry><version>10.2.8</version><downloaded>no</downloaded></entry></versions></sw-updates></result></response>`))
			case strings.Contains(cmd, "<download>"):
				w.Write([]byte(`<response status="success"><result><msg>Download job enqueued</msg><job>11</job></result></response>`))
			case strings.Contains(cmd, "<install>"):
				w.Write([]byte(`<response status="success"><result><msg>Install job enqueued</msg><job>12</job></result></response>`))
			case strings.Contains(cmd, "<show><jobs><id>"):
				w.Write([]byte(`<response status="success"><result><job><id>1</id><status>FIN</status><result>OK</result></job></result></response>`))
			case strings.Contains(cmd, "<restart>"):
				restarted, version = true, "10.2.8"
				w.Write([]byte(`<response status="success"><result>restarting</result></response>`))
			default:
				w.Write([]byte(`<response status="error"><msg>unknown</msg></response>`))
			}
		})
	ctx := context.Background()
	nd, _ := testDrivers.Network(f.target(KindPANOS), []byte("key1"))
	facts, err := nd.Facts(ctx)
	if err != nil || facts.Version != "10.2.7" || facts.Model != "PA-440" {
		t.Fatalf("facts = %+v %v", facts, err)
	}
	if imgs, err := nd.Images(ctx); err != nil || len(imgs) != 1 || imgs[0].Version != "10.2.8" {
		t.Fatalf("images = %+v %v", imgs, err)
	}
	if cfg, err := nd.Backup(ctx); err != nil || !strings.Contains(string(cfg), "<config") {
		t.Fatalf("backup = %s %v", cfg, err)
	}
	if _, err := nd.StartUpgrade(ctx, "10.2.8</version><x>"); !errors.Is(err, ErrInvalid) {
		t.Fatal("an injected version was accepted")
	}
	job, err := nd.StartUpgrade(ctx, "10.2.8")
	if err != nil || job != "download:11" {
		t.Fatalf("start = %q %v", job, err)
	}
	job, done, err := nd.PollUpgrade(ctx, job, "10.2.8")
	if err != nil || done || job != "install:12" {
		t.Fatalf("after download = %q %v %v", job, done, err)
	}
	job, done, err = nd.PollUpgrade(ctx, job, "10.2.8")
	if err != nil || done || job != "restart" || !restarted {
		t.Fatalf("after install = %q %v %v", job, done, err)
	}
	if _, done, err = nd.PollUpgrade(ctx, job, "10.2.8"); err != nil || !done {
		t.Fatalf("after restart = %v %v", done, err)
	}
}

func TestIOSXEReadsRESTCONFAndUpgradeIsManual(t *testing.T) {
	f := newFakeVendor(t, func(r *http.Request) bool {
		u, p, ok := r.BasicAuth()
		return ok && u == "svc" && p == "pw"
	}, func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Content-Type", "application/yang-data+json")
		switch r.URL.Path {
		case "/restconf/data/Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware/device-system-data":
			w.Write([]byte(`{"Cisco-IOS-XE-device-hardware-oper:device-system-data":{"software-version":"Cisco IOS XE Software, Version 17.09.04a\nCisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3)"}}`))
		case "/restconf/data/Cisco-IOS-XE-native:native/hostname":
			w.Write([]byte(`{"Cisco-IOS-XE-native:hostname":"core-sw1"}`))
		case "/restconf/data/Cisco-IOS-XE-native:native":
			w.Write([]byte("{\n \"Cisco-IOS-XE-native:native\": {\n  \"hostname\": \"core-sw1\"\n }\n}\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ctx := context.Background()
	tg := f.target(KindIOSXE)
	nd, _ := testDrivers.Network(tg, []byte("pw"))
	facts, err := nd.Facts(ctx)
	if err != nil || facts.Version != "17.09.04a" || facts.Hostname != "core-sw1" {
		t.Fatalf("facts = %+v %v", facts, err)
	}
	if cfg, err := nd.Backup(ctx); err != nil || !strings.Contains(string(cfg), "core-sw1") {
		t.Fatalf("backup = %s %v", cfg, err)
	}
	if _, err := nd.StartUpgrade(ctx, "17.12.1"); !errors.Is(err, ErrManualUpgrade) {
		t.Fatalf("IOS-XE upgrade = %v, want the guided manual step", err)
	}
	if steps := manualUpgradeSteps(KindIOSXE, "17.12.1"); len(steps) < 3 || !strings.Contains(strings.Join(steps, " "), "install add file") {
		t.Fatalf("manual steps = %v", steps)
	}
}

func TestVCenterSessionClustersHostsAndVLCMTasks(t *testing.T) {
	f := newFakeVendor(t, func(r *http.Request) bool {
		if r.URL.Path == "/api/session" {
			u, p, ok := r.BasicAuth()
			return ok && u == "svc" && p == "pw"
		}
		return r.Header.Get("vmware-api-session-id") == "sess-1"
	}, func(w http.ResponseWriter, r *http.Request, _ string) {
		switch {
		case r.URL.Path == "/api/session":
			w.Write([]byte(`"sess-1"`))
		case r.URL.Path == "/api/vcenter/cluster":
			w.Write([]byte(`[{"cluster":"domain-c8","name":"Prod","drs_enabled":true,"ha_enabled":true}]`))
		case r.URL.Path == "/api/vcenter/host":
			w.Write([]byte(`[{"host":"host-10","name":"esx1.lab","connection_state":"CONNECTED"}]`))
		case r.URL.Path == "/api/esx/settings/hosts/host-10/software":
			w.Write([]byte(`{"base_image":{"version":"8.0.2-0.20.22380479"}}`))
		case r.URL.Path == "/api/esx/settings/clusters/domain-c8/software/compliance":
			w.Write([]byte(`{"status":"COMPLIANT"}`))
		case r.URL.Path == "/api/esx/settings/clusters/domain-c8/software" && r.URL.Query().Get("action") == "apply":
			w.Write([]byte(`"task-77"`))
		case r.URL.Path == "/api/cis/tasks/task-77":
			w.Write([]byte(`{"status":"SUCCEEDED"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ctx := context.Background()
	vc, _ := testDrivers.VCenter(f.target(KindVCenter), []byte("pw"))
	hosts, err := vc.Hosts(ctx)
	if err != nil || len(hosts) != 1 || hosts[0].Version != "8.0.2-0.20.22380479" || hosts[0].Cluster != "Prod" {
		t.Fatalf("hosts = %+v %v", hosts, err)
	}
	task, err := vc.Apply(ctx, "domain-c8")
	if err != nil || task != "task-77" {
		t.Fatalf("apply = %q %v", task, err)
	}
	if done, err := vc.Task(ctx, task); !done || err != nil {
		t.Fatalf("task = %v %v", done, err)
	}
	if st, err := vc.Compliance(ctx, "domain-c8"); err != nil || st != "COMPLIANT" {
		t.Fatalf("compliance = %q %v", st, err)
	}
	if _, err := vc.Apply(ctx, "../x"); !errors.Is(err, ErrInvalid) {
		t.Fatal("a path in the cluster id was accepted")
	}
	if f.called("accept_eula") {
		t.Fatal("DSS One accepted an EULA")
	}
}

func TestProxmoxNodesGuestsMigrateAndTasks(t *testing.T) {
	f := newFakeVendor(t, func(r *http.Request) bool {
		return r.Header.Get("Authorization") == "PVEAPIToken=dss@pve!patch=secret-uuid"
	}, func(w http.ResponseWriter, r *http.Request, body string) {
		switch r.URL.Path {
		case "/api2/json/nodes":
			w.Write([]byte(`{"data":[{"node":"pve1","status":"online"},{"node":"pve2","status":"online"}]}`))
		case "/api2/json/nodes/pve1/version", "/api2/json/nodes/pve2/version":
			w.Write([]byte(`{"data":{"version":"8.1.4","release":"8.1"}}`))
		case "/api2/json/nodes/pve1/apt/update", "/api2/json/nodes/pve2/apt/update":
			w.Write([]byte(`{"data":[{"Package":"pve-manager","Version":"8.1.10"}]}`))
		case "/api2/json/nodes/pve1/qemu":
			w.Write([]byte(`{"data":[{"vmid":100,"status":"running"},{"vmid":101,"status":"stopped"}]}`))
		case "/api2/json/nodes/pve1/lxc":
			w.Write([]byte(`{"data":[]}`))
		case "/api2/json/nodes/pve1/qemu/100/migrate":
			if r.Method != http.MethodPost || !strings.Contains(body, "target=pve2") || !strings.Contains(body, "online=1") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Write([]byte(`{"data":"UPID:pve1:0001:0002:0003:qmigrate:100:dss@pve!patch:"}`))
		default:
			if strings.HasPrefix(r.URL.Path, "/api2/json/nodes/pve1/tasks/") {
				w.Write([]byte(`{"data":{"status":"stopped","exitstatus":"OK"}}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ctx := context.Background()
	tg := f.target(KindProxmox)
	tg.Config.Username = "dss@pve!patch"
	px, _ := testDrivers.Proxmox(tg, []byte("secret-uuid"))
	nodes, err := px.Nodes(ctx)
	if err != nil || len(nodes) != 2 || nodes[0].Version != "8.1.4" || nodes[0].Updates != 1 {
		t.Fatalf("nodes = %+v %v", nodes, err)
	}
	vms, cts, err := px.Guests(ctx, "pve1")
	if err != nil || len(vms) != 1 || vms[0] != 100 || len(cts) != 0 {
		t.Fatalf("guests = %v %v %v", vms, cts, err)
	}
	upid, err := px.Migrate(ctx, "pve1", 100, "pve2")
	if err != nil {
		t.Fatal(err)
	}
	if done, err := px.Task(ctx, "pve1", upid); !done || err != nil {
		t.Fatalf("task = %v %v", done, err)
	}
}
