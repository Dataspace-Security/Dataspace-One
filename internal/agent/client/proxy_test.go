package client

import (
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func req(t *testing.T, raw string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// withProxyState runs fn with a clean explicit setting, a fake environment
// and no system proxy, and puts everything back afterwards.
func withProxyState(t *testing.T, env func(*http.Request) (*url.URL, error), system func(*url.URL) (*url.URL, error)) {
	t.Helper()
	oldEnv, oldSys, oldPAC, oldExplicit := envProxy, systemProxyFor, systemPAC, ProxySetting()
	oldFetch, oldProbe := pacFetch, probe
	envProxy = env
	systemProxyFor = system
	systemPAC = nil
	resetPACState()
	_ = SetProxy("")
	t.Cleanup(func() {
		envProxy, systemProxyFor, systemPAC = oldEnv, oldSys, oldPAC
		pacFetch, probe = oldFetch, oldProbe
		resetPACState()
		_ = SetProxy(oldExplicit)
	})
}

func noEnv(*http.Request) (*url.URL, error) { return nil, nil }

func TestProxyFuncOrder(t *testing.T) {
	envURL, _ := url.Parse("http://env-proxy:3128")
	sysURL, _ := url.Parse("http://sys-proxy:8080")
	env := func(*http.Request) (*url.URL, error) { return envURL, nil }
	sys := func(*url.URL) (*url.URL, error) { return sysURL, nil }
	target := "https://one.example.com:8443/api/v1/agent/heartbeat"

	t.Run("explicit wins over environment and system", func(t *testing.T) {
		withProxyState(t, env, sys)
		if err := SetProxy("corp-proxy:3128"); err != nil {
			t.Fatal(err)
		}
		u, err := ProxyFunc(req(t, target))
		if err != nil || u == nil || u.String() != "http://corp-proxy:3128" {
			t.Fatalf("got %v, %v; want the explicit proxy", u, err)
		}
	})

	t.Run("none connects directly whatever else is set", func(t *testing.T) {
		withProxyState(t, env, sys)
		_ = SetProxy("none")
		if u, _ := ProxyFunc(req(t, target)); u != nil {
			t.Fatalf("got %v, want direct", u)
		}
	})

	t.Run("environment before the system", func(t *testing.T) {
		withProxyState(t, env, sys)
		if u, _ := ProxyFunc(req(t, target)); u != envURL {
			t.Fatalf("got %v, want the environment proxy", u)
		}
	})

	t.Run("system when nothing else is set", func(t *testing.T) {
		withProxyState(t, noEnv, sys)
		if u, _ := ProxyFunc(req(t, target)); u != sysURL {
			t.Fatalf("got %v, want the system proxy", u)
		}
	})

	t.Run("direct when nothing is set anywhere", func(t *testing.T) {
		withProxyState(t, noEnv, nil)
		if u, _ := ProxyFunc(req(t, target)); u != nil {
			t.Fatalf("got %v, want direct", u)
		}
	})

	t.Run("explicit proxy still honours NO_PROXY", func(t *testing.T) {
		withProxyState(t, noEnv, nil)
		t.Setenv("NO_PROXY", ".internal.example")
		_ = SetProxy("corp-proxy:3128")
		if u, _ := ProxyFunc(req(t, "https://dlp.internal.example/x")); u != nil {
			t.Fatalf("got %v, want direct for a NO_PROXY host", u)
		}
	})
}

func TestSetProxyRejectsNonsense(t *testing.T) {
	withProxyState(t, noEnv, nil)
	for _, bad := range []string{"ftp://proxy:21", "http://"} {
		if err := SetProxy(bad); err == nil {
			t.Errorf("SetProxy(%q) accepted", bad)
		}
	}
	for _, good := range []string{"", "none", "DIRECT", "proxy:3128", "https://proxy:443", "http://user:pw@proxy:3128", "socks5://proxy:1080"} {
		if err := SetProxy(good); err != nil {
			t.Errorf("SetProxy(%q): %v", good, err)
		}
	}
}

func TestRedactProxyHidesPassword(t *testing.T) {
	got := redactProxy("http://svc:s3cret@proxy:3128")
	if strings.Contains(got, "s3cret") {
		t.Fatalf("password leaked: %s", got)
	}
	if err := ValidateProxy("ftp://svc:s3cret@proxy:21"); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("error must not carry the password: %v", err)
	}
}

func TestBypassed(t *testing.T) {
	cases := []struct {
		host, list string
		want       bool
	}{
		{"localhost", "", true},
		{"127.0.0.1", "", true},
		{"one.example.com", "", false},
		{"one.example.com", "*", true},
		{"one.example.com", ".example.com", true},
		{"example.com", ".example.com", true},
		{"notexample.com", ".example.com", false},
		{"one.example.com", "*.example.com", true},
		{"one.example.com", "example.com", true},
		{"dlpserver", "<local>", true},
		{"dlp.corp", "<local>", false},
		{"10.0.0.5", "10.0.0.5;192.168.1.1", true},
		{"one.example.com", "one.example.com:8443", true},
	}
	for _, c := range cases {
		if got := bypassed(c.host, c.list); got != c.want {
			t.Errorf("bypassed(%q, %q) = %v, want %v", c.host, c.list, got, c.want)
		}
	}
}

// winHTTPBlob builds the WinHttpSettings value the way `netsh winhttp set
// proxy` writes it.
func winHTTPBlob(flags uint32, server, bypass string) []byte {
	b := make([]byte, 0, 64)
	put := func(v uint32) { b = binary.LittleEndian.AppendUint32(b, v) }
	put(0x18)
	put(1)
	put(flags)
	put(uint32(len(server)))
	b = append(b, server...)
	put(uint32(len(bypass)))
	b = append(b, bypass...)
	return b
}

func TestWinHTTPSettings(t *testing.T) {
	target, _ := url.Parse("https://one.example.com:8443/")

	w, err := parseWinHTTPSettings(winHTTPBlob(0x3, "proxy.corp:3128", "<local>;*.corp"))
	if err != nil {
		t.Fatal(err)
	}
	u, err := w.proxyFor(target)
	if err != nil || u == nil || u.Host != "proxy.corp:3128" {
		t.Fatalf("got %v, %v", u, err)
	}
	internal, _ := url.Parse("https://dlp.corp/")
	if u, _ := w.proxyFor(internal); u != nil {
		t.Fatalf("bypass list ignored: %v", u)
	}

	direct, err := parseWinHTTPSettings(winHTTPBlob(0x1, "", ""))
	if err != nil || !direct.direct {
		t.Fatalf("direct setting read as %+v, %v", direct, err)
	}

	perScheme, _ := parseWinHTTPSettings(winHTTPBlob(0x3, "http=p1:3128;https=p2:3129", ""))
	if u, _ := perScheme.proxyFor(target); u == nil || u.Host != "p2:3129" {
		t.Fatalf("per-scheme proxy: got %v", u)
	}

	if _, err := parseWinHTTPSettings([]byte{1, 2, 3}); err == nil {
		t.Fatal("a truncated blob must be an error")
	}
	if _, err := parseWinHTTPSettings(winHTTPBlob(0x3, "proxy:1", "")[:18]); err == nil {
		t.Fatal("a proxy length past the end must be an error")
	}
}

// TestTransportUsesTheProxy is the end-to-end check: a transport built the
// way the agent builds them sends its request to the proxy.
func TestTransportUsesTheProxy(t *testing.T) {
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A forward proxy sees the absolute URL of the real target.
		if r.URL.Host != "control-plane.invalid" {
			http.Error(w, "unexpected target "+r.URL.String(), http.StatusBadGateway)
			return
		}
		hits.Add(1)
		io.WriteString(w, "via proxy")
	}))
	defer proxy.Close()

	withProxyState(t, noEnv, nil)
	if err := SetProxy(proxy.URL); err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{Proxy: ProxyFunc}}
	resp, err := c.Get("http://control-plane.invalid/api/v1/agent/heartbeat")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "via proxy" || hits.Load() != 1 {
		t.Fatalf("request did not go through the proxy: %q, %d hits", body, hits.Load())
	}
}
