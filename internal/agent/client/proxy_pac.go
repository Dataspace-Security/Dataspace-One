package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client/pac"
)

// PAC (proxy auto-config) support.
//
// A PAC file is a small JavaScript program a network publishes so clients
// know which proxy to use for which address. It reaches the agent three
// ways, in the order ProxyFunc consults them:
//
//   - the explicit setting "pac:<url>" (http, https or file), or "wpad" for
//     Web Proxy Auto-Discovery by DNS (http://wpad/wpad.dat, then
//     http://wpad.<this machine's domain>/wpad.dat);
//   - the operating system: on Windows the WinHTTP auto-config URL or
//     auto-detect flag, else the machine-wide Internet Settings
//     AutoConfigURL; on macOS the auto-config URL or auto-discovery from
//     `scutil --proxy`.
//
// The file is fetched directly (never through a proxy, which is what it
// describes), with a timeout and a size limit, and kept for pacRefresh; a
// failed refresh keeps the last good copy for up to pacStale. It runs in the
// pac package's interpreter: a bounded subset of JavaScript with no I/O but
// the PAC DNS helpers (see that package for why not a full JS engine).
//
// An answer such as "PROXY a:3128; PROXY b:3128; DIRECT" is a list of
// fallbacks. http.Transport takes one proxy per request, so the first entry
// whose address accepts a TCP connection is used, remembered for
// probeMemory; when none answers, the first is used and the request's own
// error says why.
//
// When the PAC cannot be fetched or run at all, the agent connects DIRECT if
// it can, else through the static proxy (the environment's, else the
// operating system's fixed proxy): a missing PAC must not cut a device off
// from its control plane, and must not silently disable a proxy either.
//
// Authenticated proxies: credentials in the PAC setting's URL
// ("pac:https://user:pass@wpad.corp/proxy.pac") are not sent to the PAC
// server; they are attached to every proxy the PAC names, the way
// user:pass in a plain proxy setting is.

const (
	pacFetchTimeout = 10 * time.Second
	pacEvalTimeout  = 5 * time.Second
	pacMaxSize      = pac.MaxScriptSize
	pacRefresh      = 30 * time.Minute
	pacRetry        = time.Minute
	pacStale        = 24 * time.Hour
	pacAnswerTTL    = 5 * time.Minute
	pacAnswerCap    = 1024
	probeTimeout    = 3 * time.Second
	probeMemory     = time.Minute
)

// ProxyWPAD is the explicit setting for Web Proxy Auto-Discovery.
const ProxyWPAD = "wpad"

// isPACSetting reports whether an explicit setting names a PAC file.
func isPACSetting(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == ProxyWPAD || strings.HasPrefix(s, "pac:")
}

// parsePACSetting returns the PAC URLs to try (one, or the WPAD candidates)
// and the credentials to attach to the proxies it names.
func parsePACSetting(s string) ([]string, *url.Userinfo, error) {
	s = strings.TrimSpace(s)
	if strings.EqualFold(s, ProxyWPAD) {
		return wpadCandidates(), nil, nil
	}
	raw := strings.TrimSpace(s[len("pac:"):])
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("pac url %q: %w", redactProxy(raw), err)
	}
	switch u.Scheme {
	case "http", "https":
		if u.Host == "" {
			return nil, nil, errors.New("pac url: no host")
		}
	case "file":
		if u.Path == "" {
			return nil, nil, errors.New("pac url: no file path")
		}
	default:
		return nil, nil, fmt.Errorf("pac url %q: scheme must be http, https or file", redactProxy(raw))
	}
	creds := u.User
	if creds != nil && u.Scheme == "http" {
		// Whoever can change the PAC decides which hosts receive these
		// credentials, so the file must come over an authenticated channel.
		return nil, nil, errors.New("pac url: proxy credentials need an https:// or file:// PAC URL")
	}
	u.User = nil
	return []string{u.String()}, creds, nil
}

// wpadCandidates is DNS WPAD without the walk up the domain tree: the walk
// is what let wpad.co.uk-style names answer for other people's networks, so
// only the search-domain name and this machine's own domain are tried.
func wpadCandidates() []string {
	out := []string{"http://wpad/wpad.dat"}
	if h, err := os.Hostname(); err == nil {
		if _, domain, ok := strings.Cut(h, "."); ok && strings.Contains(domain, ".") {
			out = append(out, "http://wpad."+domain+"/wpad.dat")
		}
	}
	return out
}

// pacSource is one PAC location with its fetched script and answer cache.
type pacSource struct {
	urls  []string
	creds *url.Userinfo

	mu        sync.Mutex
	script    *pac.Script
	fetchedAt time.Time // when script was fetched
	triedAt   time.Time // last fetch attempt
	lastErr   error
	answers   map[string]pacAnswer
}

type pacAnswer struct {
	proxies []pac.Proxy
	at      time.Time
}

// pacSources keeps one source per setting, so the explicit and system PACs
// do not refetch each other's file.
var (
	pacSourcesMu sync.Mutex
	pacSources   = map[string]*pacSource{}
)

func pacSourceFor(key string, urls []string, creds *url.Userinfo) *pacSource {
	pacSourcesMu.Lock()
	defer pacSourcesMu.Unlock()
	if s, ok := pacSources[key]; ok {
		return s
	}
	s := &pacSource{urls: urls, creds: creds, answers: map[string]pacAnswer{}}
	pacSources[key] = s
	return s
}

// pacFetch fetches a PAC file. Replaced in tests.
var pacFetch = fetchPAC

// pacHTTP fetches PAC files directly: a proxy is what the file describes, so
// it cannot be needed to read it.
var pacHTTP = &http.Client{
	Timeout:   pacFetchTimeout,
	Transport: &http.Transport{Proxy: nil, TLSHandshakeTimeout: pacFetchTimeout, ResponseHeaderTimeout: pacFetchTimeout},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("pac: too many redirects")
		}
		return nil
	},
}

func fetchPAC(ctx context.Context, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme == "file" {
		path := u.Path
		if u.Host != "" && u.Host != "localhost" {
			path = "//" + u.Host + u.Path // a UNC path on Windows
		} else if len(path) > 3 && path[0] == '/' && path[2] == ':' {
			path = path[1:] // file:///C:/proxy.pac on Windows
		}
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		return readLimited(f)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return "", err
	}
	resp, err := pacHTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("pac %s: HTTP %d", raw, resp.StatusCode)
	}
	return readLimited(resp.Body)
}

func readLimited(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, pacMaxSize+1))
	if err != nil {
		return "", err
	}
	if len(b) > pacMaxSize {
		return "", fmt.Errorf("pac file larger than %d bytes", pacMaxSize)
	}
	return string(b), nil
}

// current returns the script to run, fetching or refreshing it when due.
// Callers hold s.mu.
func (s *pacSource) current(now time.Time) (*pac.Script, error) {
	fresh := s.script != nil && now.Sub(s.fetchedAt) < pacRefresh
	if fresh || (!s.triedAt.IsZero() && now.Sub(s.triedAt) < pacRetry) {
		return s.usable(now)
	}
	s.triedAt = now
	var errs []string
	for _, u := range s.urls {
		ctx, cancel := context.WithTimeout(context.Background(), pacFetchTimeout)
		src, err := pacFetch(ctx, u)
		cancel()
		if err == nil {
			var script *pac.Script
			if script, err = pac.Compile(src); err == nil {
				s.script, s.fetchedAt, s.lastErr = script, now, nil
				s.answers = map[string]pacAnswer{}
				return script, nil
			}
		}
		errs = append(errs, err.Error())
	}
	s.lastErr = errors.New(strings.Join(errs, "; "))
	return s.usable(now)
}

// usable is the cached script if it is not too old to trust.
func (s *pacSource) usable(now time.Time) (*pac.Script, error) {
	if s.script != nil && now.Sub(s.fetchedAt) < pacStale {
		return s.script, nil
	}
	if s.lastErr == nil {
		return nil, errors.New("pac: not fetched")
	}
	return nil, s.lastErr
}

// pacURLFor is what the script is shown of the request: for https only the
// scheme, host and port, as browsers do, so a PAC server's script cannot see
// paths and query strings of TLS traffic; for http the URL without
// credentials or fragment.
func pacURLFor(target *url.URL) string {
	u := *target
	u.User = nil
	u.Fragment = ""
	if u.Scheme == "https" {
		u.Path, u.RawPath, u.RawQuery = "/", "", ""
	}
	return u.String()
}

// proxies returns the PAC's answer for target, from the cache when recent.
func (s *pacSource) proxies(target *url.URL) ([]pac.Proxy, error) {
	now := time.Now()
	key := target.Scheme + "://" + target.Host
	s.mu.Lock()
	script, err := s.current(now)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if a, ok := s.answers[key]; ok && now.Sub(a.at) < pacAnswerTTL {
		s.mu.Unlock()
		return a.proxies, nil
	}
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), pacEvalTimeout)
	defer cancel()
	raw, err := script.FindProxyForURL(ctx, pac.Env{}, pacURLFor(target), target.Hostname())
	if err != nil {
		return nil, err
	}
	list, err := pac.ParseResult(raw)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if len(s.answers) >= pacAnswerCap {
		s.answers = map[string]pacAnswer{}
	}
	s.answers[key] = pacAnswer{proxies: list, at: now}
	s.mu.Unlock()
	return list, nil
}

// resolve picks the proxy for target from the PAC, or from the fallback
// (DIRECT, then static) when the PAC is unavailable.
func (s *pacSource) resolve(target *url.URL, static func() (*url.URL, error)) (*url.URL, error) {
	list, err := s.proxies(target)
	if err != nil {
		var cands []candidate
		cands = append(cands, candidate{direct: true})
		if u, serr := static(); serr == nil && u != nil {
			cands = append(cands, candidate{proxy: u})
		}
		return pick(target, cands), nil
	}
	cands := make([]candidate, 0, len(list))
	for _, p := range list {
		if p.Direct {
			cands = append(cands, candidate{direct: true})
			continue
		}
		u := &url.URL{Scheme: p.Scheme, Host: p.Host, User: s.creds}
		cands = append(cands, candidate{proxy: u})
	}
	return pick(target, cands), nil
}

type candidate struct {
	direct bool
	proxy  *url.URL
}

// probe reports whether a TCP connection to addr succeeds. Replaced in tests.
var probe = func(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, probeTimeout) // #nosec G704 -- the point is to test whether the proxy the PAC named answers; only a connect, nothing is sent
	if err != nil {
		return false
	}
	c.Close()
	return true
}

var (
	probeMu    sync.Mutex
	probeCache = map[string]probeResult{}
)

type probeResult struct {
	ok bool
	at time.Time
}

func reachable(addr string) bool {
	probeMu.Lock()
	r, ok := probeCache[addr]
	probeMu.Unlock()
	if ok && time.Since(r.at) < probeMemory {
		return r.ok
	}
	up := probe(addr)
	probeMu.Lock()
	if len(probeCache) > pacAnswerCap {
		probeCache = map[string]probeResult{}
	}
	probeCache[addr] = probeResult{ok: up, at: time.Now()}
	probeMu.Unlock()
	return up
}

func targetAddr(target *url.URL) string {
	port := target.Port()
	if port == "" {
		port = "80"
		if target.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(target.Hostname(), port)
}

// pick returns the first candidate that answers. A single candidate is used
// without a probe: there is nothing to choose between, and the request's own
// error is the better report.
func pick(target *url.URL, cands []candidate) *url.URL {
	if len(cands) == 0 {
		return nil
	}
	if len(cands) > 1 {
		for _, c := range cands {
			addr := targetAddr(target)
			if !c.direct {
				addr = c.proxy.Host
			}
			if reachable(addr) {
				return c.proxy
			}
		}
	}
	return cands[0].proxy
}

// macProxy is what `scutil --proxy` reports: the system-wide proxy settings
// from System Settings or a configuration profile.
type macProxy struct {
	pacURL     string
	autoDetect bool
	http       string // host:port, empty when off
	https      string
	bypass     string // ExceptionsList, comma separated
}

// parseScutilProxy reads `scutil --proxy` output. Kept platform-independent
// so it is tested everywhere.
func parseScutilProxy(out string) macProxy {
	kv := map[string]string{}
	var exceptions []string
	inExceptions := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ExceptionsList") {
			inExceptions = true
			continue
		}
		if inExceptions {
			if line == "}" {
				inExceptions = false
				continue
			}
			if _, v, ok := strings.Cut(line, " : "); ok {
				exceptions = append(exceptions, strings.TrimSpace(v))
			}
			continue
		}
		if k, v, ok := strings.Cut(line, " : "); ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	var m macProxy
	if kv["ProxyAutoConfigEnable"] == "1" {
		m.pacURL = kv["ProxyAutoConfigURLString"]
	}
	m.autoDetect = kv["ProxyAutoDiscoveryEnable"] == "1"
	hostPort := func(prefix string) string {
		if kv[prefix+"Enable"] != "1" || kv[prefix+"Proxy"] == "" {
			return ""
		}
		port := kv[prefix+"Port"]
		if port == "" {
			port = "80"
		}
		return net.JoinHostPort(kv[prefix+"Proxy"], port)
	}
	m.http, m.https = hostPort("HTTP"), hostPort("HTTPS")
	m.bypass = strings.Join(exceptions, ",")
	return m
}

// proxyFor is the fixed proxy for target, or nil for direct.
func (m macProxy) proxyFor(target *url.URL) (*url.URL, error) {
	server := m.http
	if target.Scheme == "https" && m.https != "" {
		server = m.https
	}
	if server == "" || bypassed(target.Hostname(), m.bypass) {
		return nil, nil
	}
	return parseProxyURL(server)
}

// resetPACState forgets fetched scripts and probe results (tests).
func resetPACState() {
	pacSourcesMu.Lock()
	pacSources = map[string]*pacSource{}
	pacSourcesMu.Unlock()
	probeMu.Lock()
	probeCache = map[string]probeResult{}
	probeMu.Unlock()
}
