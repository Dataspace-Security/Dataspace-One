package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// A PAC of the usual corporate shape: intranet direct, two proxies in order,
// DIRECT as the last resort.
const samplePAC = `
function FindProxyForURL(url, host) {
    if (isPlainHostName(host) || dnsDomainIs(host, ".corp.example"))
        return "DIRECT";
    if (shExpMatch(host, "*.socks.example"))
        return "SOCKS5 socks.corp.example:1080";
    return "PROXY p1.corp.example:3128; PROXY p2.corp.example:3128; DIRECT";
}
`

// servePAC replaces the fetcher with one that serves body (or fails) and
// counts the fetches.
func servePAC(t *testing.T, body string, fail bool) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	pacFetch = func(_ context.Context, raw string) (string, error) {
		n.Add(1)
		if fail {
			return "", errors.New("pac server down")
		}
		return body, nil
	}
	return &n
}

// upHosts replaces the reachability probe: only addresses in the set answer.
func upHosts(t *testing.T, addrs ...string) *[]string {
	t.Helper()
	var probed []string
	set := map[string]bool{}
	for _, a := range addrs {
		set[a] = true
	}
	probe = func(addr string) bool {
		probed = append(probed, addr)
		return set[addr]
	}
	return &probed
}

func proxyFor(t *testing.T, target string) string {
	t.Helper()
	u, err := ProxyFunc(req(t, target))
	if err != nil {
		t.Fatalf("%s: %v", target, err)
	}
	if u == nil {
		return "DIRECT"
	}
	return u.String()
}

func TestPACSettingValidation(t *testing.T) {
	for _, ok := range []string{"pac:https://wpad.corp.example/proxy.pac", "pac:http://10.0.0.1/p.pac",
		"pac:file:///etc/dssone/proxy.pac", "wpad", "WPAD", "pac:https://u:p@wpad.corp.example/p.pac"} {
		if err := ValidateProxy(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"pac:", "pac:ftp://x/p.pac", "pac:https:///p.pac",
		"pac:http://u:p@wpad.corp.example/p.pac"} {
		if err := ValidateProxy(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := redactProxy("pac:https://alice:s3cret@wpad.corp/p.pac"); strings.Contains(got, "s3cret") {
		t.Errorf("password not redacted: %s", got)
	}
}

func TestPACFallbackOrder(t *testing.T) {
	withProxyState(t, noEnv, nil)
	servePAC(t, samplePAC, false)
	if err := SetProxy("pac:https://wpad.corp.example/proxy.pac"); err != nil {
		t.Fatal(err)
	}

	t.Run("first proxy answers", func(t *testing.T) {
		resetPACState()
		upHosts(t, "p1.corp.example:3128", "p2.corp.example:3128")
		if got := proxyFor(t, "https://one.example.com:8443/api"); got != "http://p1.corp.example:3128" {
			t.Errorf("got %s", got)
		}
	})
	t.Run("first proxy down, second used", func(t *testing.T) {
		resetPACState()
		upHosts(t, "p2.corp.example:3128")
		if got := proxyFor(t, "https://one.example.com:8443/api"); got != "http://p2.corp.example:3128" {
			t.Errorf("got %s", got)
		}
	})
	t.Run("both down, DIRECT", func(t *testing.T) {
		resetPACState()
		upHosts(t, "one.example.com:8443")
		if got := proxyFor(t, "https://one.example.com:8443/api"); got != "DIRECT" {
			t.Errorf("got %s", got)
		}
	})
	t.Run("nothing answers, the first entry", func(t *testing.T) {
		resetPACState()
		upHosts(t)
		if got := proxyFor(t, "https://one.example.com:8443/api"); got != "http://p1.corp.example:3128" {
			t.Errorf("got %s", got)
		}
	})
	t.Run("single answer, no probe", func(t *testing.T) {
		resetPACState()
		probed := upHosts(t)
		if got := proxyFor(t, "https://dlp.corp.example/"); got != "DIRECT" {
			t.Errorf("got %s", got)
		}
		if got := proxyFor(t, "https://x.socks.example/"); got != "socks5://socks.corp.example:1080" {
			t.Errorf("got %s", got)
		}
		if len(*probed) != 0 {
			t.Errorf("probed %v for a single-entry answer", *probed)
		}
	})
}

func TestPACIsFetchedOnceAndCached(t *testing.T) {
	withProxyState(t, noEnv, nil)
	n := servePAC(t, samplePAC, false)
	upHosts(t, "p1.corp.example:3128")
	_ = SetProxy("pac:https://wpad.corp.example/proxy.pac")
	for i := 0; i < 5; i++ {
		proxyFor(t, "https://one.example.com/")
		proxyFor(t, "https://two.example.com/")
	}
	if n.Load() != 1 {
		t.Errorf("fetched %d times, want 1", n.Load())
	}
}

// When the PAC cannot be fetched the agent goes DIRECT if it can, else
// through the static proxy, never nowhere.
func TestPACUnavailableFallsBackDirectThenStatic(t *testing.T) {
	static, _ := url.Parse("http://static-proxy.corp:8080")
	env := func(*http.Request) (*url.URL, error) { return static, nil }

	withProxyState(t, env, nil)
	servePAC(t, "", true)
	_ = SetProxy("pac:https://wpad.corp.example/proxy.pac")

	upHosts(t, "one.example.com:443", "static-proxy.corp:8080")
	if got := proxyFor(t, "https://one.example.com/"); got != "DIRECT" {
		t.Errorf("direct reachable: got %s", got)
	}
	resetPACState()
	upHosts(t, "static-proxy.corp:8080")
	if got := proxyFor(t, "https://one.example.com/"); got != "http://static-proxy.corp:8080" {
		t.Errorf("direct blocked: got %s", got)
	}

	// A PAC that does not compile is the same as one that cannot be fetched.
	resetPACState()
	servePAC(t, "function FindProxyForURL(u, h) { return /x/.test(h); }", false)
	upHosts(t, "static-proxy.corp:8080")
	if got := proxyFor(t, "https://one.example.com/"); got != "http://static-proxy.corp:8080" {
		t.Errorf("broken PAC: got %s", got)
	}
}

// A PAC that was fetched once keeps working when its server goes away.
func TestPACKeepsLastGoodCopy(t *testing.T) {
	withProxyState(t, noEnv, nil)
	servePAC(t, samplePAC, false)
	upHosts(t, "p1.corp.example:3128")
	_ = SetProxy("pac:https://wpad.corp.example/proxy.pac")
	proxyFor(t, "https://one.example.com/")

	src := pacSourceFor("explicit:pac:https://wpad.corp.example/proxy.pac", nil, nil)
	src.mu.Lock()
	src.fetchedAt = src.fetchedAt.Add(-2 * pacRefresh) // due for a refresh
	src.answers = map[string]pacAnswer{}
	src.mu.Unlock()
	servePAC(t, "", true)
	if got := proxyFor(t, "https://one.example.com/"); got != "http://p1.corp.example:3128" {
		t.Errorf("got %s, want the last good PAC's answer", got)
	}
}

func TestPACCredentialsGoToTheProxies(t *testing.T) {
	withProxyState(t, noEnv, nil)
	servePAC(t, samplePAC, false)
	upHosts(t, "p1.corp.example:3128")
	if err := SetProxy("pac:https://alice:s3cret@wpad.corp.example/proxy.pac"); err != nil {
		t.Fatal(err)
	}
	var fetched string
	pacFetch = func(_ context.Context, raw string) (string, error) { fetched = raw; return samplePAC, nil }
	u, err := ProxyFunc(req(t, "https://one.example.com/"))
	if err != nil || u == nil {
		t.Fatal(u, err)
	}
	if pw, _ := u.User.Password(); u.User.Username() != "alice" || pw != "s3cret" {
		t.Errorf("proxy credentials = %v", u.User)
	}
	if strings.Contains(fetched, "alice") {
		t.Errorf("credentials sent to the PAC server: %s", fetched)
	}
}

func TestPACNoProxyAndLoopbackStayDirect(t *testing.T) {
	withProxyState(t, noEnv, nil)
	n := servePAC(t, samplePAC, false)
	_ = SetProxy("pac:https://wpad.corp.example/proxy.pac")
	if got := proxyFor(t, "http://127.0.0.1:9000/"); got != "DIRECT" {
		t.Errorf("loopback: %s", got)
	}
	if n.Load() != 0 {
		t.Error("the PAC was fetched for a loopback address")
	}
}

func TestSystemPACIsPreferredOverSystemStatic(t *testing.T) {
	sysURL, _ := url.Parse("http://sys-proxy:8080")
	withProxyState(t, noEnv, func(*url.URL) (*url.URL, error) { return sysURL, nil })
	systemPAC = func() (string, bool) { return "http://wpad.corp.example/proxy.pac", false }
	var fetched string
	pacFetch = func(_ context.Context, raw string) (string, error) { fetched = raw; return samplePAC, nil }
	upHosts(t, "p1.corp.example:3128")
	if got := proxyFor(t, "https://one.example.com/"); got != "http://p1.corp.example:3128" {
		t.Errorf("got %s", got)
	}
	if fetched != "http://wpad.corp.example/proxy.pac" {
		t.Errorf("fetched %q", fetched)
	}

	// The system PAC down: DIRECT, then the system's fixed proxy.
	resetPACState()
	servePAC(t, "", true)
	upHosts(t, "sys-proxy:8080")
	if got := proxyFor(t, "https://one.example.com/"); got != "http://sys-proxy:8080" {
		t.Errorf("got %s", got)
	}
}

func TestPACURLHidesHTTPSPaths(t *testing.T) {
	u, _ := url.Parse("https://user:pw@one.example.com:8443/api/v1/agent/enrol?token=abc#x")
	if got := pacURLFor(u); got != "https://one.example.com:8443/" {
		t.Errorf("got %s", got)
	}
	h, _ := url.Parse("http://user:pw@repo.example/pkg.deb?x=1#frag")
	if got := pacURLFor(h); got != "http://repo.example/pkg.deb?x=1" {
		t.Errorf("got %s", got)
	}
}

func TestFetchPAC(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxy.pac":
			io.WriteString(w, samplePAC)
		case "/huge.pac":
			w.Write(make([]byte, pacMaxSize+10))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	if got, err := fetchPAC(ctx, srv.URL+"/proxy.pac"); err != nil || got != samplePAC {
		t.Errorf("fetch: %v", err)
	}
	if _, err := fetchPAC(ctx, srv.URL+"/missing.pac"); err == nil {
		t.Error("a 404 must be an error")
	}
	if _, err := fetchPAC(ctx, srv.URL+"/huge.pac"); err == nil {
		t.Error("an oversized PAC must be an error")
	}
	path := filepath.Join(t.TempDir(), "p.pac")
	if err := os.WriteFile(path, []byte(samplePAC), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := fetchPAC(ctx, (&url.URL{Scheme: "file", Path: filepath.ToSlash(path)}).String()); err != nil || got != samplePAC {
		t.Errorf("file: %v", err)
	}
}

// End to end: a real PAC server, a real forward proxy, and a transport built
// the way the agent builds them.
func TestTransportFollowsPAC(t *testing.T) {
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "control-plane.invalid" {
			http.Error(w, "unexpected target", http.StatusBadGateway)
			return
		}
		hits.Add(1)
		io.WriteString(w, "via pac proxy")
	}))
	defer proxy.Close()
	proxyAddr := strings.TrimPrefix(proxy.URL, "http://")
	pacSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `function FindProxyForURL(url, host) {
			if (host == "control-plane.invalid") return "PROXY 127.0.0.1:1; PROXY `+proxyAddr+`; DIRECT";
			return "DIRECT";
		}`)
	}))
	defer pacSrv.Close()

	withProxyState(t, noEnv, nil)
	if err := SetProxy("pac:" + pacSrv.URL + "/proxy.pac"); err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{Proxy: ProxyFunc}}
	resp, err := c.Get("http://control-plane.invalid/api/v1/agent/heartbeat")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "via pac proxy" || hits.Load() != 1 {
		t.Fatalf("request did not go through the PAC's second proxy: %q, %d hits", body, hits.Load())
	}
}

func TestWinHTTPAutoConfig(t *testing.T) {
	blob := winHTTPBlob(0x1|0x4|0x8, "", "")
	pac := "http://wpad.corp.example/proxy.pac"
	blob = binary.LittleEndian.AppendUint32(blob, uint32(len(pac)))
	blob = append(blob, pac...)
	w, err := parseWinHTTPSettings(blob)
	if err != nil {
		t.Fatal(err)
	}
	if w.pacURL != pac || !w.autoDetect || !w.direct {
		t.Errorf("got %+v", w)
	}
	// Auto-config flags without the URL field: no URL, no error.
	w, err = parseWinHTTPSettings(winHTTPBlob(0x4, "", ""))
	if err != nil || w.pacURL != "" {
		t.Errorf("got %+v, %v", w, err)
	}
}

func TestParseScutilProxy(t *testing.T) {
	out := `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : .corp.example
  }
  FTPPassive : 1
  HTTPEnable : 1
  HTTPPort : 3128
  HTTPProxy : proxy.corp.example
  HTTPSEnable : 1
  HTTPSPort : 3129
  HTTPSProxy : proxy.corp.example
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://wpad.corp.example/proxy.pac
  ProxyAutoDiscoveryEnable : 0
}`
	m := parseScutilProxy(out)
	if m.pacURL != "http://wpad.corp.example/proxy.pac" || m.autoDetect {
		t.Errorf("auto-config: %+v", m)
	}
	target, _ := url.Parse("https://one.example.com/")
	if u, _ := m.proxyFor(target); u == nil || u.Host != "proxy.corp.example:3129" {
		t.Errorf("https proxy: %v", u)
	}
	internal, _ := url.Parse("https://dlp.corp.example/")
	if u, _ := m.proxyFor(internal); u != nil {
		t.Errorf("exception ignored: %v", u)
	}
	if empty := parseScutilProxy("<dictionary> {\n  HTTPEnable : 0\n}"); empty.pacURL != "" || empty.http != "" {
		t.Errorf("empty: %+v", empty)
	}
}
