package client

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
)

// Proxy support for every connection the agent makes: the control plane,
// enrolment, certificate recovery and patch downloads.
//
// A bank's first pilot fails at "push to 500 machines behind our proxy" if
// the agent ignores the proxy, and until this file it did: every transport
// was built without a Proxy function. The order, first match wins:
//
//  1. An explicit setting (`-proxy` at enrol/install, saved in the agent's
//     config, or DSSONE_PROXY). "none" or "direct" means no proxy at all,
//     for a site whose proxy must be bypassed.
//  2. The standard environment: HTTPS_PROXY / HTTP_PROXY with NO_PROXY.
//  3. The operating system's machine-wide setting. On Windows that is the
//     WinHTTP proxy (`netsh winhttp set proxy`), which is what a service
//     running as LocalSystem is meant to use; elsewhere there is none.
//
// PAC files are not followed (yet): a site that only publishes a PAC sets the
// proxy explicitly.

// ProxyNone is the explicit setting for "connect directly".
const ProxyNone = "none"

var explicitProxy atomic.Pointer[string]

// SetProxy sets the explicit proxy for every transport this package builds
// from now on. Empty clears it, so the environment and the system decide.
func SetProxy(s string) error {
	s = strings.TrimSpace(s)
	if s != "" && !isDirect(s) {
		if _, err := parseProxyURL(s); err != nil {
			return err
		}
	}
	explicitProxy.Store(&s)
	return nil
}

// ProxySetting reports the explicit proxy in force, for logs and heartbeats.
func ProxySetting() string {
	if p := explicitProxy.Load(); p != nil {
		return *p
	}
	return ""
}

func isDirect(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == ProxyNone || s == "direct"
}

// ValidateProxy reports whether s is an acceptable explicit proxy setting.
func ValidateProxy(s string) error {
	s = strings.TrimSpace(s)
	if s == "" || isDirect(s) {
		return nil
	}
	_, err := parseProxyURL(s)
	return err
}

// parseProxyURL accepts "host:port", "http://host:port" and
// "http://user:pass@host:port". A bare host:port is taken as http://, the
// way every proxy setting on every platform means it.
func parseProxyURL(s string) (*url.URL, error) {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("proxy %q: %w", redactProxy(s), err)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	default:
		return nil, fmt.Errorf("proxy %q: scheme must be http, https or socks5", redactProxy(s))
	}
	if u.Host == "" {
		return nil, errors.New("proxy: no host")
	}
	return u, nil
}

// redactProxy hides a password in a proxy URL before it reaches a log or an
// error message.
func redactProxy(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.User == nil {
		return s
	}
	if _, has := u.User.Password(); has {
		u.User = url.UserPassword(u.User.Username(), "xxxxx")
	}
	return u.String()
}

// envProxy is the standard environment lookup, read once per process by the
// standard library.
var envProxy = http.ProxyFromEnvironment

// systemProxyFor is the operating system's machine-wide proxy, if any. Set by
// proxy_windows.go; nil elsewhere.
var systemProxyFor func(target *url.URL) (*url.URL, error)

// ProxyFunc is the Proxy field for every http.Transport the agent builds.
func ProxyFunc(req *http.Request) (*url.URL, error) {
	explicit := ProxySetting()
	if isDirect(explicit) {
		return nil, nil
	}
	if explicit != "" {
		if bypassed(req.URL.Hostname(), os.Getenv("NO_PROXY")+","+os.Getenv("no_proxy")) {
			return nil, nil
		}
		return parseProxyURL(explicit)
	}
	if u, err := envProxy(req); err != nil || u != nil {
		return u, err
	}
	if systemProxyFor != nil {
		return systemProxyFor(req.URL)
	}
	return nil, nil
}

// EffectiveProxy is the proxy one target URL would go through under
// ProxyFunc, or nil when it connects directly. Isolation keeps it reachable
// too: a device whose control plane rides an environment or system proxy,
// not the explicit setting, would otherwise be cut off from the one thing
// that can let it back on.
func EffectiveProxy(target string) *url.URL {
	u, err := url.Parse(target)
	if err != nil {
		return nil
	}
	if u.Scheme == "" {
		u.Scheme = "https"
	}
	if u.Host == "" {
		return nil
	}
	if p, err := ProxyFunc(&http.Request{URL: u}); err == nil && p != nil {
		return p
	}
	return nil
}

// bypassed reports whether host matches a NO_PROXY-style list: comma or
// semicolon separated, "*" for everything, ".corp.example" or "*.corp.example"
// for a domain and its hosts, "<local>" for names without a dot (the Windows
// convention), and exact names or IPs otherwise.
func bypassed(host, list string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	if host == "localhost" || net.ParseIP(host).IsLoopback() {
		return true
	}
	for _, raw := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		e := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case e == "":
			continue
		case e == "*":
			return true
		case e == "<local>":
			if !strings.Contains(host, ".") {
				return true
			}
		case strings.HasPrefix(e, "*."):
			if strings.HasSuffix(host, e[1:]) || host == e[2:] {
				return true
			}
		case strings.HasPrefix(e, "."):
			if strings.HasSuffix(host, e) || host == e[1:] {
				return true
			}
		default:
			if h, _, err := net.SplitHostPort(e); err == nil {
				e = h
			}
			if host == e || strings.HasSuffix(host, "."+e) {
				return true
			}
		}
	}
	return false
}

// winHTTPProxy is the parsed WinHTTP setting: the proxy for a scheme and the
// bypass list.
type winHTTPProxy struct {
	direct bool
	server string
	bypass string
}

// parseWinHTTPSettings reads the WinHttpSettings registry value
// (HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\
// Connections), the blob `netsh winhttp set proxy` writes:
//
//	uint32 version (0x18)   uint32 counter   uint32 flags (bit 0x2 = proxy set)
//	uint32 len, proxy string     uint32 len, bypass string
//
// Kept platform-independent so the parser is tested everywhere.
func parseWinHTTPSettings(b []byte) (winHTTPProxy, error) {
	u32 := func(off int) (uint32, bool) {
		if off+4 > len(b) {
			return 0, false
		}
		return uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16 | uint32(b[off+3])<<24, true
	}
	flags, ok := u32(8)
	if !ok {
		return winHTTPProxy{}, errors.New("winhttp settings: too short")
	}
	if flags&0x2 == 0 {
		return winHTTPProxy{direct: true}, nil
	}
	n, ok := u32(12)
	if !ok || 16+int(n) > len(b) {
		return winHTTPProxy{}, errors.New("winhttp settings: bad proxy length")
	}
	server := string(b[16 : 16+int(n)])
	off := 16 + int(n)
	var bypass string
	if m, ok := u32(off); ok && off+4+int(m) <= len(b) {
		bypass = string(b[off+4 : off+4+int(m)])
	}
	return winHTTPProxy{server: strings.TrimSpace(server), bypass: bypass}, nil
}

// proxyFor picks the proxy for target from a WinHTTP setting. The server is
// either one "host:port" for every scheme, or a list like
// "http=host:3128;https=host:3129".
func (w winHTTPProxy) proxyFor(target *url.URL) (*url.URL, error) {
	if w.direct || w.server == "" || bypassed(target.Hostname(), w.bypass) {
		return nil, nil
	}
	server := w.server
	if strings.Contains(server, "=") {
		server = ""
		var fallback string
		for _, part := range strings.Split(w.server, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			switch strings.ToLower(k) {
			case target.Scheme:
				server = v
			case "http":
				fallback = v
			}
		}
		if server == "" {
			server = fallback
		}
		if server == "" {
			return nil, nil
		}
	}
	return parseProxyURL(server)
}
