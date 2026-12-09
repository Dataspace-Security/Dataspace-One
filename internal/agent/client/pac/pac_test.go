package pac

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// A PAC file of the shape corporate networks publish: plain hosts and the
// intranet direct, a list of domains walked in a loop, a subnet check that
// resolves the host, and two proxies with DIRECT as the last resort.
const corporatePAC = `
// Corporate proxy auto-config
var direct = "DIRECT";
var proxies = "PROXY proxy1.corp.example:3128; PROXY proxy2.corp.example:3128; DIRECT";

function isBypassed(h) {
    var bypass = [".corp.example", ".internal", "localhost"];
    for (var i = 0; i < bypass.length; i++) {
        if (dnsDomainIs(h, bypass[i])) return true;
    }
    return false;
}

function FindProxyForURL(url, host) {
    host = host.toLowerCase();
    if (isPlainHostName(host) || isBypassed(host))
        return direct;
    if (shExpMatch(host, "*.lab.example.net") || shExpMatch(url, "http://10.*"))
        return direct;
    if (isInNet(host, "10.0.0.0", "255.0.0.0") ||
        isInNet(host, "192.168.0.0", "255.255.0.0")) {
        return "DIRECT";
    }
    if (url.substring(0, 6) == "https:" && dnsDomainLevels(host) > 3) {
        return "HTTPS secure-proxy.corp.example:443";
    }
    if (localHostOrDomainIs(host, "socks.example.org"))
        return "SOCKS socks.corp.example:1080";
    return proxies;
}
`

func fakeEnv() Env {
	return Env{
		LookupIP: func(_ context.Context, host string) ([]net.IP, error) {
			switch host {
			case "build.example.com":
				return []net.IP{net.ParseIP("10.20.30.40")}, nil
			case "printer.example.com":
				return []net.IP{net.ParseIP("192.168.1.9")}, nil
			case "one.example.com":
				return []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("203.0.113.7")}, nil
			}
			return nil, errors.New("no such host")
		},
		MyIP: func() string { return "10.1.2.3" },
		Now:  func() time.Time { return time.Date(2026, 12, 9, 14, 30, 0, 0, time.UTC) }, // a Wednesday
	}
}

func run(t *testing.T, src, url, host string) string {
	t.Helper()
	s, err := Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.FindProxyForURL(context.Background(), fakeEnv(), url, host)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCorporatePAC(t *testing.T) {
	for _, tc := range []struct{ url, host, want string }{
		{"https://intranet/", "intranet", "DIRECT"},
		{"https://wiki.corp.example/", "wiki.corp.example", "DIRECT"},
		{"https://WIKI.CORP.EXAMPLE/", "WIKI.CORP.EXAMPLE", "DIRECT"},
		{"https://x.lab.example.net/", "x.lab.example.net", "DIRECT"},
		{"http://10.9.9.9/", "10.9.9.9", "DIRECT"},
		{"https://build.example.com/", "build.example.com", "DIRECT"},
		{"https://printer.example.com/", "printer.example.com", "DIRECT"},
		{"https://a.b.c.example.com/", "a.b.c.example.com", "HTTPS secure-proxy.corp.example:443"},
		{"https://socks.example.org/", "socks.example.org", "SOCKS socks.corp.example:1080"},
		{"https://one.example.com:8443/", "one.example.com",
			"PROXY proxy1.corp.example:3128; PROXY proxy2.corp.example:3128; DIRECT"},
	} {
		if got := run(t, corporatePAC, tc.url, tc.host); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestParseResult(t *testing.T) {
	got, err := ParseResult("PROXY a:3128; HTTPS b:443;SOCKS5 c:1080 ; DIRECT; BOGUS x:1; PROXY noport")
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	if want := "http://a:3128 https://b:443 socks5://c:1080 DIRECT"; strings.Join(s, " ") != want {
		t.Errorf("got %v, want %s", s, want)
	}
	if _, err := ParseResult("  ; garbage"); err == nil {
		t.Error("an answer with nothing usable should be an error")
	}
}

func TestHelpers(t *testing.T) {
	cases := map[string]bool{
		`shExpMatch("a.b.example.com", "*.example.com")`:                         true,
		`shExpMatch("example.com", "*.example.com")`:                             false,
		`shExpMatch("abc", "a?c")`:                                               true,
		`shExpMatch("http://x/y/z", "http://x/*")`:                               true,
		`shExpMatch("` + strings.Repeat("a", 200) + `", "*a*a*a*a*a*a*a*a*a*b")`: false,
		`isPlainHostName("www")`:                                                 true,
		`isPlainHostName("www.example.com")`:                                     false,
		`localHostOrDomainIs("www", "www.example.com")`:                          true,
		`localHostOrDomainIs("www.other.com", "www.example.com")`:                false,
		`isResolvable("build.example.com")`:                                      true,
		`isResolvable("nowhere.example")`:                                        false,
		`dnsResolve("one.example.com") == "203.0.113.7"`:                         true,
		`dnsResolve("nowhere.example") === null`:                                 true,
		`isInNetEx("one.example.com", "2001:db8::/32")`:                          true,
		`myIpAddress() == "10.1.2.3"`:                                            true,
		`isInNet(myIpAddress(), "10.0.0.0", "255.0.0.0")`:                        true,
		`convert_addr("10.0.0.1") == 167772161`:                                  true,
		`weekdayRange("MON", "FRI")`:                                             true,
		`weekdayRange("SAT", "SUN", "GMT")`:                                      false,
		`weekdayRange("FRI", "WED")`:                                             true,
		`timeRange(14, "GMT")`:                                                   true,
		`timeRange(9, 17, "GMT")`:                                                true,
		`timeRange(22, 6, "GMT")`:                                                false,
		`timeRange(14, 0, 0, 14, 30, 0, "GMT")`:                                  false,
		`dateRange("DEC")`:                                                       true,
		`dateRange("NOV", "JAN")`:                                                true,
		`dateRange(1, 8)`:                                                        false,
		`dateRange(1, "DEC", 2026, 31, "DEC", 2026)`:                             true,
		`dateRange(2025)`:                                                        false,
		`typeof dnsResolve == "function"`:                                        true,
		`"a,b,c".split(",").length == 3 && [1, 2].indexOf(2) == 1`:               true,
		`"Hello".charAt(1) + "Hello".substr(-3, 2) == "ell"`:                     true,
		`(1 + 2 * 3) % 4 == 3 && 7 / 2 == 3.5 && "5" == 5 && "5" !== 5`:          true,
	}
	for expr, want := range cases {
		src := "function FindProxyForURL(u, h) { return (" + expr + ") ? \"yes\" : \"no\"; }"
		got := run(t, src, "https://x/", "x")
		if (got == "yes") != want {
			t.Errorf("%s = %s, want %v", expr, got, want)
		}
	}
}

func TestLanguageSubset(t *testing.T) {
	src := `
function FindProxyForURL(url, host) {
    var n = 0, s = "";
    var i = 0;
    while (true) { i++; if (i > 5) break; if (i % 2) continue; n += i; }
    do { s += "x"; } while (s.length < 3);
    var f = function (a) { return a * 2; };
    var arr = [];
    arr[2] = "c";
    arr.push("d");
    return helper(n) + ":" + s + ":" + f(4) + ":" + arr.join("-") + ":" + (undefined == null) + ":" + -n;
}
function helper(x) { return "n=" + x; }
`
	if got, want := run(t, src, "u", "h"), "n=6:xxx:8:--c-d:true:-6"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// What the interpreter refuses, and the limits that stop a hostile file.
func TestSandboxLimits(t *testing.T) {
	for name, src := range map[string]string{
		"no FindProxyForURL": `function other() { return "DIRECT"; }`,
		"regular expression": `function FindProxyForURL(u, h) { if (/corp/.test(h)) return "DIRECT"; }`,
		"for-in":             `function FindProxyForURL(u, h) { for (var k in h) {} return "DIRECT"; }`,
		"syntax error":       `function FindProxyForURL(u, h) { return "DIRECT" `,
		"deep nesting":       `function FindProxyForURL(u, h) { return ` + strings.Repeat("(", 5000) + `1` + strings.Repeat(")", 5000) + `; }`,
	} {
		if _, err := Compile(src); err == nil {
			t.Errorf("%s: compiled, want an error", name)
		}
	}

	for name, tc := range map[string]struct {
		src  string
		want string
	}{
		"endless loop":     {`function FindProxyForURL(u, h) { while (true) {} }`, "step budget"},
		"recursion":        {`function f(x) { return f(x + 1); } function FindProxyForURL(u, h) { return f(0); }`, "nested too deeply"},
		"string doubling":  {`function FindProxyForURL(u, h) { var s = "x"; while (true) s = s + s; }`, "too long"},
		"undefined name":   {`function FindProxyForURL(u, h) { return eval("1"); }`, "not defined"},
		"no global object": {`function FindProxyForURL(u, h) { return this.x; }`, "not defined"},
		"non-string":       {`function FindProxyForURL(u, h) { return 42; }`, "not a string"},
		"array growth":     {`function FindProxyForURL(u, h) { var a = []; while (true) a.push(1); }`, "too large"},
	} {
		s, err := Compile(tc.src)
		if err != nil {
			t.Errorf("%s: compile: %v", name, err)
			continue
		}
		start := time.Now()
		_, err = s.FindProxyForURL(context.Background(), fakeEnv(), "https://x/", "x")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one containing %q", name, err, tc.want)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
	}
}

func TestContextCancelStopsEvaluation(t *testing.T) {
	s, err := Compile(`function FindProxyForURL(u, h) { while (true) {} }`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.FindProxyForURL(ctx, fakeEnv(), "u", "h"); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
}

// Each call starts from a clean global scope: one URL's evaluation cannot
// leave state for the next.
func TestNoStateBetweenCalls(t *testing.T) {
	s, err := Compile(`var count = 0; function FindProxyForURL(u, h) { count++; leaked = "y"; return "PROXY p:" + count; }`)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		got, err := s.FindProxyForURL(context.Background(), fakeEnv(), "u", "h")
		if err != nil || got != "PROXY p:1" {
			t.Fatalf("call %d: %q, %v", i, got, err)
		}
	}
}

func FuzzCompileAndRun(f *testing.F) {
	f.Add(corporatePAC)
	f.Add(`function FindProxyForURL(u,h){return "DIRECT"}`)
	f.Fuzz(func(t *testing.T, src string) {
		s, err := Compile(src)
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = s.FindProxyForURL(ctx, fakeEnv(), "https://x.example/", "x.example")
	})
}
