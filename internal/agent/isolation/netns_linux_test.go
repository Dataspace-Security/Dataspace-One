//go:build linux

package isolation

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// The real firewall, in namespaces this test creates and throws away: an
// isolated "device" network namespace behind a veth to a "network" namespace
// that holds a forward proxy, a control plane and a stand-in for the rest of
// the internet. Both live in a user namespace of their own (unshare -rn), so
// nothing on the machine running the test is touched and no root is needed.
//
// Two processes on the device, in two cgroups the test makes under its own:
// the agent's, and another program's. While isolated the agent reaches the
// control plane, directly and through the proxy; the other program reaches
// neither, and neither reaches the internet directly.
//
// Opt in with DSSONE_ISOLATION_NETNS=1. It needs unshare, ip and nft, user
// namespaces, the unified cgroup hierarchy and a cgroup of its own it may
// write, so run it in a transient scope:
//
//	systemd-run --user --scope --quiet env DSSONE_ISOLATION_NETNS=1 \
//	    go test -count=1 -run TestNamespaceIsolationKeepsTheProxyForTheAgent ./internal/agent/isolation/

const (
	nsRoleEnv  = "DSSONE_ISO_NS_ROLE"
	nsCgAEnv   = "DSSONE_ISO_NS_CG_AGENT"
	nsCgBEnv   = "DSSONE_ISO_NS_CG_OTHER"
	nsCgEnv    = "DSSONE_ISO_NS_CG"
	nsNet      = "10.99.0.1"
	nsDevice   = "10.99.0.2"
	nsInternet = nsNet + ":8443"
	nsControl  = nsNet + ":9443"
	nsProxy    = nsNet + ":3128"
)

func TestNamespaceIsolationKeepsTheProxyForTheAgent(t *testing.T) {
	if os.Getenv("DSSONE_ISOLATION_NETNS") != "1" {
		t.Skip("set DSSONE_ISOLATION_NETNS=1 to run against nftables in a throwaway namespace")
	}
	for _, tool := range []string{"unshare", "ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skipf("no /proc/self/cgroup: %v", err)
	}
	own := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			own = strings.Trim(p, "/")
		}
	}
	if own == "" {
		t.Skip("not on the unified cgroup hierarchy")
	}
	suffix := strconv.Itoa(os.Getpid())
	agentCg := own + "/dssone-iso-agent-" + suffix
	otherCg := own + "/dssone-iso-other-" + suffix
	for _, cg := range []string{agentCg, otherCg} {
		dir := filepath.Join(cgroupRoot, cg)
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Skipf("cannot make a cgroup under this test's own (%v); run it in a transient scope", err)
		}
		t.Cleanup(func() { _ = os.Remove(dir) })
	}

	cmd := exec.Command("unshare", "-rn", "--", os.Args[0], "-test.run=^TestNamespaceHelper$", "-test.v")
	cmd.Env = append(os.Environ(), nsRoleEnv+"=net", nsCgAEnv+"="+agentCg, nsCgBEnv+"="+otherCg)
	out, err := cmd.CombinedOutput()
	t.Logf("namespace run:\n%s", out)
	if err != nil {
		t.Fatalf("namespace run failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: TestNamespaceHelper") {
		t.Fatal("the namespace helper did not run")
	}
}

// TestNamespaceHelper is the namespaced half of the test above; it does
// nothing unless that test started it.
func TestNamespaceHelper(t *testing.T) {
	switch os.Getenv(nsRoleEnv) {
	case "net":
		nsNetRole(t)
	case "device":
		nsDeviceRole(t)
	case "client":
		nsClientRole(t)
	default:
		t.Skip("run by TestNamespaceIsolationKeepsTheProxyForTheAgent")
	}
}

func nsRun(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
}

// nsNetRole is the network side: the servers, and the device's namespace
// hung off a veth.
func nsNetRole(t *testing.T) {
	nsRun(t, "ip", "link", "set", "lo", "up")
	nsRun(t, "ip", "link", "add", "vnet", "type", "veth", "peer", "name", "vdev")
	nsRun(t, "ip", "addr", "add", nsNet+"/24", "dev", "vnet")
	nsRun(t, "ip", "link", "set", "vnet", "up")

	serve := func(addr string, h http.Handler) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
	}
	text := func(s string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, s) })
	}
	serve(nsInternet, text("internet"))
	serve(nsControl, text("control plane"))
	serve(nsProxy, forwardProxy())

	dev := exec.Command("unshare", "-n", "--", os.Args[0], "-test.run=^TestNamespaceHelper$", "-test.v")
	dev.Env = append(os.Environ(), nsRoleEnv+"=device")
	stdin, _ := dev.StdinPipe()
	stdout, _ := dev.StdoutPipe()
	dev.Stderr = os.Stderr
	if err := dev.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(stdout)
	ready := false
	for lines.Scan() {
		fmt.Println(lines.Text())
		if lines.Text() == "ready" {
			ready = true
			break
		}
	}
	if !ready {
		t.Fatal("the device namespace did not start")
	}
	nsRun(t, "ip", "link", "set", "vdev", "netns", strconv.Itoa(dev.Process.Pid))
	_, _ = io.WriteString(stdin, "go\n")
	for lines.Scan() {
		fmt.Println(lines.Text())
	}
	if err := dev.Wait(); err != nil {
		t.Fatalf("device: %v", err)
	}
}

// forwardProxy is a plain forward proxy: CONNECT tunnels, and absolute-URI
// requests passed on.
func forwardProxy() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			up, err := net.DialTimeout("tcp", r.Host, 3*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, _ := w.(http.Hijacker)
			conn, _, err := hj.Hijack()
			if err != nil {
				up.Close()
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
			go func() { _, _ = io.Copy(up, conn); up.Close() }()
			_, _ = io.Copy(conn, up)
			conn.Close()
			return
		}
		r.RequestURI = ""
		resp, err := (&http.Transport{Proxy: nil}).RoundTrip(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
}

// probes is what one process on the device could reach.
type probes struct {
	ViaProxy bool `json:"via_proxy"` // the internet, through the proxy
	Control  bool `json:"control"`   // the control plane, directly
	Direct   bool `json:"direct"`    // the internet, directly
}

func nsDeviceRole(t *testing.T) {
	fmt.Println("ready")
	if line, _ := bufio.NewReader(os.Stdin).ReadString('\n'); strings.TrimSpace(line) != "go" {
		t.Fatalf("no go-ahead: %q", line)
	}
	nsRun(t, "ip", "link", "set", "lo", "up")
	nsRun(t, "ip", "addr", "add", nsDevice+"/24", "dev", "vdev")
	nsRun(t, "ip", "link", "set", "vdev", "up")
	// The link takes a moment to come up.
	deadline := time.Now().Add(10 * time.Second)
	for !probe("", "http://"+nsInternet+"/", "internet") {
		if time.Now().After(deadline) {
			t.Fatal("the device cannot reach the network before isolation")
		}
		time.Sleep(200 * time.Millisecond)
	}

	agentCg, otherCg := os.Getenv(nsCgAEnv), os.Getenv(nsCgBEnv)
	plan := func(self Self) Plan {
		return Plan{Self: self, Allow: []Endpoint{
			{Prefix: netip.MustParsePrefix(nsNet + "/32"), Port: 3128, Why: "proxy", AgentOnly: true},
			{Prefix: netip.MustParsePrefix(nsNet + "/32"), Port: 9443, Why: "control plane", AgentOnly: true},
		}}
	}
	ctx := context.Background()

	// nftables, scoped to the agent's cgroup.
	nb := &nftBackend{run: ExecRunner}
	if err := nb.Apply(ctx, plan(Self{UID: 0, Cgroup: agentCg})); err != nil {
		t.Fatal(err)
	}
	if nb.Scope() != protocol.IsolationScopeAgent {
		t.Fatalf("nft scope %q with a cgroup to match", nb.Scope())
	}
	agent, other := clientProbes(t, agentCg), clientProbes(t, otherCg)
	t.Logf("nftables, cgroup-scoped: agent %+v, other program %+v", agent, other)
	if !agent.ViaProxy || !agent.Control || agent.Direct {
		t.Errorf("agent: %+v, want the proxy and the control plane and nothing else", agent)
	}
	if other.ViaProxy || other.Control || other.Direct {
		t.Errorf("another program got out of the isolation: %+v", other)
	}

	// The same rules scoped by user id, as on a device where the agent is
	// not in a service cgroup: every root process -- here both -- passes,
	// which is why the scope reported is "root", not "agent".
	if err := nb.Apply(ctx, plan(Self{UID: 0})); err != nil {
		t.Fatal(err)
	}
	other = clientProbes(t, otherCg)
	t.Logf("nftables, uid-scoped (scope %q): other root program %+v", nb.Scope(), other)
	if nb.Scope() != protocol.IsolationScopeRoot || !other.ViaProxy || other.Direct {
		t.Errorf("uid scope: reported %q, other root program %+v", nb.Scope(), other)
	}
	if err := nb.Remove(ctx); err != nil {
		t.Fatal(err)
	}

	// iptables, when it is installed: whatever scope it reports must be
	// what a second program actually sees -- never tighter.
	if _, err := exec.LookPath("iptables"); err == nil {
		ib := &iptablesBackend{run: ExecRunner}
		if err := ib.Apply(ctx, plan(Self{UID: 0, Cgroup: agentCg})); err != nil {
			t.Fatal(err)
		}
		agent, other := clientProbes(t, agentCg), clientProbes(t, otherCg)
		t.Logf("iptables (scope %q): agent %+v, other program %+v", ib.Scope(), agent, other)
		if !agent.ViaProxy || !agent.Control || agent.Direct || other.Direct {
			t.Errorf("iptables agent %+v other %+v", agent, other)
		}
		if ib.Scope() == protocol.IsolationScopeAgent && (other.ViaProxy || other.Control) {
			t.Errorf("iptables says agent-only but another program got through: %+v", other)
		}
		if err := ib.Remove(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// clientProbes runs a process in cgroup cg and reports what it reached.
func clientProbes(t *testing.T, cg string) probes {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestNamespaceHelper$")
	cmd.Env = append(os.Environ(), nsRoleEnv+"=client", nsCgEnv+"="+cg)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("client in %s: %v: %s", cg, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		var p probes
		if strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), &p) == nil {
			return p
		}
	}
	t.Fatalf("client in %s said: %s", cg, out)
	return probes{}
}

func nsClientRole(t *testing.T) {
	// Into the cgroup before any socket exists: a socket carries the cgroup
	// it was made in.
	procs := filepath.Join(cgroupRoot, os.Getenv(nsCgEnv), "cgroup.procs")
	if err := os.WriteFile(procs, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		t.Fatalf("joining %s: %v", procs, err)
	}
	p := probes{
		ViaProxy: probe("http://"+nsProxy, "http://"+nsInternet+"/", "internet"),
		Control:  probe("", "http://"+nsControl+"/", "control plane"),
		Direct:   probe("", "http://"+nsInternet+"/", "internet"),
	}
	b, _ := json.Marshal(p)
	fmt.Println(string(b))
}

// probe fetches target, through proxy when it is set, and says whether the
// answer was want.
func probe(proxy, target, want string) bool {
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	if proxy != "" {
		u, _ := url.Parse(proxy)
		tr.Proxy = http.ProxyURL(u)
	}
	c := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	resp, err := c.Get(target)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode == http.StatusOK && string(body) == want
}
