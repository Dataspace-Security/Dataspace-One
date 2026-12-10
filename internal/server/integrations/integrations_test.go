package integrations

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

// Fakes of each vendor's documented API, recording what they were sent.

type fake struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen []string // "METHOD /path?query"
	body map[string]string
}

func newFake(t *testing.T, h func(f *fake, w http.ResponseWriter, r *http.Request)) *fake {
	f := &fake{body: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		f.mu.Lock()
		f.seen = append(f.seen, r.Method+" "+r.URL.RequestURI())
		f.body[r.Method+" "+r.URL.Path] = string(b)
		f.mu.Unlock()
		h(f, w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func writeStatus(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func conn(kind, u string, cfg Config, secret string) Conn {
	return Conn{Kind: kind, URL: u, Config: cfg, Secret: []byte(secret), Reach: siem.ReachPrivate}
}

// --- Defender for Endpoint ------------------------------------------------

func TestMDEReadsMachinesAndAlertsAndIsolates(t *testing.T) {
	f := newFake(t, func(f *fake, w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			_ = r.ParseForm()
			if r.Form.Get("client_secret") != "s3cret" {
				writeStatus(w, http.StatusUnauthorized)
				writeJSON(w, map[string]string{"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
				return
			}
			writeJSON(w, map[string]any{"access_token": "mde-token", "token_type": "Bearer", "expires_in": 3599})
		case r.Header.Get("Authorization") != "Bearer mde-token":
			writeStatus(w, http.StatusUnauthorized)
		case r.URL.Path == "/api/machines":
			writeJSON(w, map[string]any{"value": []any{
				map[string]any{"id": "m1", "computerDnsName": "fin-lt-042.corp.example", "osPlatform": "Windows11",
					"lastIpAddress": "10.0.0.5", "healthStatus": "Active", "riskScore": "Low",
					"ipAddresses": []any{map[string]any{"ipAddress": "10.0.0.5", "macAddress": "001122AABBCC"}}},
				map[string]any{"id": "m2", "computerDnsName": "srv-01", "riskScore": "None"},
			}})
		case r.URL.Path == "/api/alerts":
			if !strings.Contains(r.URL.RawQuery, "Resolved") {
				t.Errorf("alerts not filtered to unresolved: %s", r.URL.RawQuery)
			}
			writeJSON(w, map[string]any{"value": []any{
				map[string]any{"id": "a1", "title": "Suspicious PowerShell", "severity": "High", "status": "New", "machineId": "m1"},
				map[string]any{"id": "a2", "title": "Old", "severity": "Medium", "status": "Resolved", "machineId": "m1"},
			}})
		case r.URL.Path == "/api/machines/m1/isolate":
			writeStatus(w, http.StatusCreated)
			writeJSON(w, map[string]any{"id": "action-9", "type": "Isolate", "status": "Pending"})
		default:
			http.NotFound(w, r)
		}
	})
	c := conn(KindMDE, f.srv.URL, Config{DirectoryID: "11111111-1111-1111-1111-111111111111", ClientID: "22222222-2222-2222-2222-222222222222"}, "s3cret")
	c.loginBase = f.srv.URL
	ctx := context.Background()

	assets, err := Read(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 2 {
		t.Fatalf("assets: %+v", assets)
	}
	a := assets[0]
	if a.ExternalID != "m1" || a.Risk != "high" || a.OpenAlerts != 1 || a.MAC != "00:11:22:aa:bb:cc" || a.Kind != AssetEDRHost {
		t.Errorf("m1 = %+v", a)
	}
	if al := a.Details["alerts"].([]Alert); al[0].Title != "Suspicious PowerShell" {
		t.Errorf("alerts = %+v", al)
	}
	if assets[1].Risk != "none" {
		t.Errorf("m2 risk = %q", assets[1].Risk)
	}

	ref, err := Respond(ctx, c, "m1", ActionIsolate, "DSS One incident 42, approved by b@x")
	if err != nil || ref != "action-9" {
		t.Fatalf("isolate: %q %v", ref, err)
	}
	if body := f.body["POST /api/machines/m1/isolate"]; !strings.Contains(body, `"IsolationType":"Full"`) || !strings.Contains(body, "incident 42") {
		t.Errorf("isolate body: %s", body)
	}

	if msg, err := Test(ctx, c); err != nil || !strings.Contains(msg, "Defender") {
		t.Errorf("test: %q %v", msg, err)
	}

	c.Secret = []byte("wrong")
	_, err = Test(ctx, c)
	if err == nil || !strings.Contains(err.Error(), "Invalid client secret") || strings.Contains(err.Error(), "wrong") ||
		strings.Contains(err.Error(), "11111111") {
		t.Errorf("refused token error: %v", err)
	}
}

// --- CrowdStrike ----------------------------------------------------------

func TestCrowdStrikeReadsHostsAndAlertsAndContains(t *testing.T) {
	f := newFake(t, func(f *fake, w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/oauth2/token":
			_ = r.ParseForm()
			if r.Form.Get("client_id") != "falcon-client-id" || r.Form.Get("client_secret") != "fs" {
				writeStatus(w, http.StatusUnauthorized)
				writeJSON(w, map[string]any{"errors": []any{map[string]any{"code": 401, "message": "access denied, invalid client"}}})
				return
			}
			writeStatus(w, http.StatusCreated)
			writeJSON(w, map[string]any{"access_token": "cs-token", "token_type": "bearer", "expires_in": 1799})
		case r.Header.Get("Authorization") != "Bearer cs-token":
			writeStatus(w, http.StatusUnauthorized)
		case r.URL.Path == "/devices/queries/devices/v1":
			writeJSON(w, map[string]any{"resources": []string{"aid1", "aid2"}, "meta": map[string]any{"pagination": map[string]any{"offset": 0, "limit": 5000, "total": 2}}})
		case r.URL.Path == "/devices/entities/devices/v2":
			writeJSON(w, map[string]any{"resources": []any{
				map[string]any{"device_id": "aid1", "hostname": "FIN-LT-042", "serial_number": "PF3ABC12", "mac_address": "00-11-22-33-44-55", "local_ip": "10.0.0.5", "platform_name": "Windows", "os_version": "Windows 11", "status": "normal"},
				map[string]any{"device_id": "aid2", "hostname": "mac-07", "status": "contained"},
			}})
		case r.URL.Path == "/alerts/queries/alerts/v2":
			writeJSON(w, map[string]any{"resources": []string{"c:1"}, "meta": map[string]any{"pagination": map[string]any{"offset": 0, "total": 1}}})
		case r.URL.Path == "/alerts/entities/alerts/v2":
			writeJSON(w, map[string]any{"resources": []any{map[string]any{"composite_id": "c:1", "display_name": "Credential theft", "severity_name": "Critical", "status": "new", "device": map[string]any{"device_id": "aid1"}}}})
		case r.URL.Path == "/devices/entities/devices-actions/v2":
			if r.URL.Query().Get("action_name") != "contain" {
				t.Errorf("action %q", r.URL.Query().Get("action_name"))
			}
			writeStatus(w, http.StatusAccepted)
			writeJSON(w, map[string]any{"resources": []any{map[string]any{"id": "aid1"}}, "errors": []any{}})
		default:
			http.NotFound(w, r)
		}
	})
	c := conn(KindCrowdStrike, f.srv.URL, Config{ClientID: "falcon-client-id"}, "fs")
	assets, err := Read(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 2 || assets[0].Serial != "PF3ABC12" || assets[0].MAC != "00:11:22:33:44:55" || assets[0].Risk != "critical" || assets[0].OpenAlerts != 1 {
		t.Fatalf("assets: %+v", assets)
	}
	if assets[1].State != "contained" || assets[1].Risk != "none" {
		t.Errorf("aid2 = %+v", assets[1])
	}
	if ref, err := Respond(context.Background(), c, "aid1", ActionIsolate, ""); err != nil || ref != "aid1" {
		t.Fatalf("contain: %q %v", ref, err)
	}
	if msg, err := Test(context.Background(), c); err != nil || !strings.Contains(msg, "2 hosts") {
		t.Errorf("test: %q %v", msg, err)
	}
}

// --- SentinelOne ----------------------------------------------------------

func TestSentinelOneReadsAgentsAndThreatsAndDisconnects(t *testing.T) {
	f := newFake(t, func(f *fake, w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "ApiToken s1-token" {
			writeStatus(w, http.StatusUnauthorized)
			writeJSON(w, map[string]any{"errors": []any{map[string]any{"code": 4010010, "detail": "Authentication Failed", "title": "Authentication Failed"}}})
			return
		}
		switch r.URL.Path {
		case "/web/api/v2.1/agents":
			if r.URL.Query().Get("cursor") == "" && r.URL.Query().Get("limit") == "1000" {
				writeJSON(w, map[string]any{"data": []any{map[string]any{"id": "s1a", "computerName": "fin-lt-042", "serialNumber": "PF3ABC12",
					"osName": "Windows 11", "networkStatus": "connected", "infected": false, "activeThreats": 1,
					"networkInterfaces": []any{map[string]any{"physical": "aa:bb:cc:dd:ee:ff", "inet": []string{"10.0.0.5"}}}}},
					"pagination": map[string]any{"nextCursor": "page2", "totalItems": 2}})
				return
			}
			if r.URL.Query().Get("cursor") == "page2" {
				writeJSON(w, map[string]any{"data": []any{map[string]any{"id": "s1b", "computerName": "lab-9", "infected": true}},
					"pagination": map[string]any{"nextCursor": nil}})
				return
			}
			writeJSON(w, map[string]any{"data": []any{}, "pagination": map[string]any{"totalItems": 2}})
		case "/web/api/v2.1/threats":
			writeJSON(w, map[string]any{"data": []any{map[string]any{"id": "t1", "agentRealtimeInfo": map[string]any{"agentId": "s1a"},
				"threatInfo": map[string]any{"threatName": "mimikatz.exe", "confidenceLevel": "suspicious", "incidentStatus": "unresolved"}}},
				"pagination": map[string]any{"nextCursor": nil}})
		case "/web/api/v2.1/agents/actions/disconnect":
			writeJSON(w, map[string]any{"data": map[string]any{"affected": 1}})
		default:
			http.NotFound(w, r)
		}
	})
	c := conn(KindSentinelOne, f.srv.URL, Config{}, "s1-token")
	assets, err := Read(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 2 {
		t.Fatalf("assets: %+v", assets)
	}
	if a := assets[0]; a.Risk != "medium" || a.MAC != "aa:bb:cc:dd:ee:ff" || a.OpenAlerts != 1 || a.Serial != "PF3ABC12" {
		t.Errorf("s1a = %+v", a)
	}
	if assets[1].Risk != "high" {
		t.Errorf("an infected agent is not high risk: %+v", assets[1])
	}
	if _, err := Respond(context.Background(), c, "s1a", ActionIsolate, ""); err != nil {
		t.Fatal(err)
	}
	if body := f.body["POST /web/api/v2.1/agents/actions/disconnect"]; !strings.Contains(body, `"ids":["s1a"]`) {
		t.Errorf("disconnect body: %s", body)
	}
	c.Secret = []byte("bad")
	if _, err := Test(context.Background(), c); err == nil || !strings.Contains(err.Error(), "Authentication Failed") || strings.Contains(err.Error(), "bad") {
		t.Errorf("refused test: %v", err)
	}
}

// --- vCenter --------------------------------------------------------------

func TestVCenterListsHostsAndVMsWithToolsAndSerial(t *testing.T) {
	f := newFake(t, func(f *fake, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/session" {
			if r.Method == http.MethodDelete {
				writeStatus(w, http.StatusNoContent)
				return
			}
			if u, p, ok := r.BasicAuth(); !ok || u != "svc@vsphere.local" || p != "vpw" {
				writeStatus(w, http.StatusUnauthorized)
				return
			}
			writeStatus(w, http.StatusCreated)
			writeJSON(w, "sess-1")
			return
		}
		if r.Header.Get("vmware-api-session-id") != "sess-1" {
			writeStatus(w, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/vcenter/host":
			writeJSON(w, []any{map[string]any{"host": "host-10", "name": "esx01.corp", "connection_state": "CONNECTED", "power_state": "POWERED_ON"}})
		case "/api/vcenter/vm":
			if r.URL.Query().Get("hosts") != "host-10" {
				t.Errorf("vm list not per host: %s", r.URL.RawQuery)
			}
			writeJSON(w, []any{
				map[string]any{"vm": "vm-42", "name": "web01-vm", "power_state": "POWERED_ON", "cpu_count": 2, "memory_size_MiB": 4096},
				map[string]any{"vm": "vm-43", "name": "old", "power_state": "POWERED_OFF"},
			})
		case "/api/vcenter/vm/vm-42":
			writeJSON(w, map[string]any{"guest_OS": "WINDOWS_2019_SERVER", "identity": map[string]any{"bios_uuid": "421a2b3c-4d5e-6f70-8192-a3b4c5d6e7f8"},
				"nics": map[string]any{"4000": map[string]any{"mac_address": "00:50:56:aa:bb:cc"}}})
		case "/api/vcenter/vm/vm-42/guest/identity":
			writeJSON(w, map[string]any{"host_name": "web01.corp.example", "ip_address": "10.1.1.10", "full_name": map[string]any{"default_message": "Microsoft Windows Server 2019"}})
		case "/api/vcenter/vm/vm-42/tools":
			writeJSON(w, map[string]any{"version": "12352", "version_status": "CURRENT", "run_state": "RUNNING"})
		case "/api/vcenter/vm/vm-43", "/api/vcenter/vm/vm-43/tools":
			writeJSON(w, map[string]any{"version_status": "NOT_INSTALLED"})
		default:
			http.NotFound(w, r)
		}
	})
	c := conn(KindVCenter, f.srv.URL, Config{Username: "svc@vsphere.local"}, "vpw")
	assets, err := Read(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 3 || assets[0].Kind != AssetHypervisorHost {
		t.Fatalf("assets: %+v", assets)
	}
	vm := assets[1]
	if vm.Hostname != "web01.corp.example" || vm.Serial != "VMware-42 1a 2b 3c 4d 5e 6f 70-81 92 a3 b4 c5 d6 e7 f8" ||
		vm.MAC != "00:50:56:aa:bb:cc" || vm.Details["tools_version"] != "12352" || vm.Details["host"] != "esx01.corp" {
		t.Errorf("vm-42 = %+v", vm)
	}
	for _, s := range f.seen {
		if strings.Contains(s, "vm-43/guest") {
			t.Error("a powered-off VM's guest identity was asked for")
		}
	}
	if f.seen[len(f.seen)-1] != "DELETE /api/session" {
		t.Errorf("the session was not ended: %v", f.seen)
	}
	c.Secret = []byte("nope")
	if _, err := Test(context.Background(), c); err == nil || strings.Contains(err.Error(), "nope") {
		t.Errorf("refused test: %v", err)
	}
}

// --- Proxmox --------------------------------------------------------------

func TestProxmoxListsNodesVMsAndContainers(t *testing.T) {
	f := newFake(t, func(f *fake, w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken=audit@pve!dssone=0b0f-uuid" {
			writeStatus(w, http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api2/json/version":
			writeJSON(w, map[string]any{"data": map[string]any{"version": "8.1.4"}})
		case "/api2/json/nodes":
			writeJSON(w, map[string]any{"data": []any{map[string]any{"node": "pve1", "status": "online"}}})
		case "/api2/json/cluster/resources":
			writeJSON(w, map[string]any{"data": []any{
				map[string]any{"type": "qemu", "node": "pve1", "vmid": 100, "name": "db01", "status": "running"},
				map[string]any{"type": "lxc", "node": "pve1", "vmid": 200, "name": "ct-web", "status": "stopped"},
				map[string]any{"type": "storage", "node": "pve1"},
			}})
		case "/api2/json/nodes/pve1/qemu/100/config":
			writeJSON(w, map[string]any{"data": map[string]any{"net0": "virtio=BC:24:11:AA:BB:CC,bridge=vmbr0", "smbios1": "uuid=abc,serial=SER100", "ostype": "l26"}})
		case "/api2/json/nodes/pve1/lxc/200/config":
			writeJSON(w, map[string]any{"data": map[string]any{"net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:01,ip=dhcp", "hostname": "web-ct"}})
		default:
			http.NotFound(w, r)
		}
	})
	c := conn(KindProxmox, f.srv.URL, Config{TokenID: "audit@pve!dssone"}, "0b0f-uuid")
	assets, err := Read(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 3 {
		t.Fatalf("assets: %+v", assets)
	}
	if vm := assets[1]; vm.ExternalID != "pve1/qemu/100" || vm.MAC != "bc:24:11:aa:bb:cc" || vm.Serial != "SER100" || vm.Kind != AssetVM {
		t.Errorf("qemu = %+v", vm)
	}
	if ct := assets[2]; ct.Kind != AssetContainer || ct.Hostname != "web-ct" || ct.MAC != "bc:24:11:00:00:01" {
		t.Errorf("lxc = %+v", ct)
	}
	if msg, err := Test(context.Background(), c); err != nil || !strings.Contains(msg, "8.1.4") {
		t.Errorf("test: %q %v", msg, err)
	}
}

// --- Zabbix ---------------------------------------------------------------

// fakeZabbix answers one sender packet the way a Zabbix 6 server does.
func fakeZabbix(t *testing.T, failed int) (string, chan map[string]any) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan map[string]any, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		head := make([]byte, 13)
		if _, err := io.ReadFull(conn, head); err != nil || string(head[:5]) != "ZBXD\x01" {
			return
		}
		body := make([]byte, binary.LittleEndian.Uint64(head[5:]))
		_, _ = io.ReadFull(conn, body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		got <- req
		n := len(req["data"].([]any))
		reply, _ := json.Marshal(map[string]string{"response": "success",
			"info": "processed: " + itoa(n-failed) + "; failed: " + itoa(failed) + "; total: " + itoa(n) + "; seconds spent: 0.000055"})
		_, _ = conn.Write(zabbixFrame(reply))
	}()
	return ln.Addr().String(), got
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestZabbixSenderProtocol(t *testing.T) {
	addr, got := fakeZabbix(t, 0)
	c := Conn{Kind: KindZabbix, URL: addr, Config: Config{ZabbixHost: "DSS One"}, Reach: siem.ReachPrivate,
		now: func() time.Time { return time.Unix(1765000000, 0) }}
	info, err := Push(context.Background(), c, []HealthItem{{Key: "dssone.devices.total", Value: "12"}, {Key: "dssone.incidents.open", Value: "3"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(info, "processed: 2") {
		t.Errorf("info %q", info)
	}
	req := <-got
	if req["request"] != "sender data" {
		t.Errorf("request: %v", req)
	}
	d := req["data"].([]any)[0].(map[string]any)
	if d["host"] != "DSS One" || d["key"] != "dssone.devices.total" || d["value"] != "12" || d["clock"].(float64) != 1765000000 {
		t.Errorf("data: %v", d)
	}
}

func TestZabbixReportsUnprocessedValues(t *testing.T) {
	addr, _ := fakeZabbix(t, 1)
	c := Conn{Kind: KindZabbix, URL: addr, Config: Config{ZabbixHost: "DSS One"}, Reach: siem.ReachPrivate}
	if _, err := Test(context.Background(), c); err == nil || !strings.Contains(err.Error(), "processed 0 of 1") {
		t.Fatalf("err = %v", err)
	}
	if _, err := Push(context.Background(), c, []HealthItem{{Key: "system.run[rm -rf /]", Value: "1"}}); err == nil {
		t.Fatal("a foreign item key was sent")
	}
}

func TestZabbixRefusesANonZabbixAnswer(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.CopyN(io.Discard, c, 13)
		_, _ = c.Write(bytes.Repeat([]byte("HTTP/1.1 400"), 2))
	}()
	c := Conn{Kind: KindZabbix, URL: ln.Addr().String(), Config: Config{ZabbixHost: "h"}, Reach: siem.ReachPrivate}
	if _, err := Test(context.Background(), c); err == nil || !strings.Contains(err.Error(), "not as a Zabbix") {
		t.Fatalf("err = %v", err)
	}
}

// --- Settings and addresses ----------------------------------------------

func TestParseAndCheckAddress(t *testing.T) {
	if _, err := Parse(KindMDE, json.RawMessage(`{"directory_id":"x","client_id":"y"}`)); err == nil {
		t.Error("MDE without GUIDs accepted")
	}
	if _, err := Parse(KindProxmox, json.RawMessage(`{"token_id":"root"}`)); err == nil {
		t.Error("bad Proxmox token id accepted")
	}
	if _, err := Parse(KindVCenter, json.RawMessage(`{"username":"u","ca_pem":"not pem"}`)); err == nil {
		t.Error("bad CA accepted")
	}
	if c, err := Parse(KindCrowdStrike, json.RawMessage(`{"client_id":"abcdef0123456789","username":"leftover"}`)); err != nil || c.Username != "" {
		t.Errorf("CrowdStrike settings not narrowed: %+v %v", c, err)
	}
	for _, tc := range []struct {
		kind, url string
		ok        bool
	}{
		{KindMDE, "https://api.security.microsoft.com", true},
		{KindMDE, "https://evil.example.com", false},
		{KindCrowdStrike, "https://api.eu-1.crowdstrike.com", true},
		{KindCrowdStrike, "https://crowdstrike.com.evil.example", false},
		{KindSentinelOne, "https://acme.sentinelone.net", true},
		{KindSentinelOne, "http://acme.sentinelone.net", false},
		{KindVCenter, "https://user:pw@vc.corp", false},
		{KindZabbix, "zabbix.corp:10051", true},
		{KindZabbix, "https://zabbix.corp", false},
		{KindHyperV, "", true},
		{KindHyperV, "https://x", false},
	} {
		_, err := CheckAddress(tc.kind, tc.url, siem.ReachPublic)
		if (err == nil) != tc.ok {
			t.Errorf("%s %q: err = %v, want ok=%v", tc.kind, tc.url, err, tc.ok)
		}
	}
}

func TestTheGuardAppliesToEveryConnection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("a request reached a loopback server under the multi-tenant policy")
	}))
	defer srv.Close()
	for _, kind := range []string{KindSentinelOne, KindVCenter, KindProxmox} {
		c := Conn{Kind: kind, URL: srv.URL, Secret: []byte("x"), Reach: siem.ReachPublic,
			Config: Config{Username: "u", TokenID: "a@b!c"}}
		if _, err := Test(context.Background(), c); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Errorf("%s: err = %v", kind, err)
		}
	}
	c := Conn{Kind: KindZabbix, URL: strings.TrimPrefix(srv.URL, "http://"), Config: Config{ZabbixHost: "h"}, Reach: siem.ReachPublic}
	if _, err := Test(context.Background(), c); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("zabbix: err = %v", err)
	}
}

func TestVMwareSerial(t *testing.T) {
	if got := VMwareSerial("564d1234-5678-9abc-def0-123456789abc"); got != "VMware-56 4d 12 34 56 78 9a bc-de f0 12 34 56 78 9a bc" {
		t.Errorf("got %q", got)
	}
	if VMwareSerial("short") != "" {
		t.Error("a bad uuid made a serial")
	}
}
