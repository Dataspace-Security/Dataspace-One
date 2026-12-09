package pac

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Env is what a PAC script may learn about the world. Every field is
// optional; the zero Env resolves names with the system resolver and uses the
// real clock.
type Env struct {
	// LookupIP resolves a host name. It is called with a context that carries
	// the per-lookup timeout.
	LookupIP func(ctx context.Context, host string) ([]net.IP, error)
	// MyIP is this machine's address on the network the proxy serves, for
	// myIpAddress(). Empty: the address of the interface that routes to the
	// internet, or 127.0.0.1.
	MyIP func() string
	// Now is the clock for weekdayRange, dateRange and timeRange.
	Now func() time.Time

	ctx context.Context // the evaluation's context, set by FindProxyForURL
}

// DNSTimeout bounds each lookup a script asks for. PAC files resolve hosts
// in isInNet and isResolvable; a slow resolver must not stall the request
// that is waiting for its proxy.
const DNSTimeout = 2 * time.Second

// Script is a compiled PAC file. It is safe for concurrent use: every call
// runs in a fresh global scope, so one evaluation cannot leave state behind
// for the next.
type Script struct {
	prog []stmt
}

// Compile parses a PAC file. It fails when the file uses JavaScript outside
// the supported subset, or does not define FindProxyForURL.
func Compile(src string) (*Script, error) {
	prog, err := parse(src)
	if err != nil {
		return nil, err
	}
	for _, s := range prog {
		if f, ok := s.(funcDecl); ok && f.fn.name == "FindProxyForURL" {
			return &Script{prog: prog}, nil
		}
	}
	return nil, errors.New("pac: the file does not define FindProxyForURL")
}

// FindProxyForURL runs the script for one URL and returns its raw answer,
// e.g. "PROXY a:3128; PROXY b:3128; DIRECT".
func (s *Script) FindProxyForURL(ctx context.Context, env Env, rawURL, host string) (string, error) {
	m := &machine{env: &env}
	m.env.ctx = ctx
	global := newScope(nil)
	for name, fn := range builtins {
		global.vars[name] = fn
	}
	declare(s.prog, global)
	if _, _, err := m.execList(s.prog, global); err != nil {
		return "", err
	}
	fn := global.vars["FindProxyForURL"]
	v, err := m.invoke(fn, []value{rawURL, host})
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	out, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("pac: FindProxyForURL returned %s, not a string", typeOf(v))
	}
	return out, nil
}

// Proxy is one entry of a PAC answer.
type Proxy struct {
	// Direct: connect without a proxy. Otherwise Scheme and Host are set.
	Direct bool
	// Scheme is http, https or socks5 (a Go proxy URL scheme).
	Scheme string
	// Host is host:port.
	Host string
}

func (p Proxy) String() string {
	if p.Direct {
		return "DIRECT"
	}
	return p.Scheme + "://" + p.Host
}

// ParseResult splits a FindProxyForURL answer into its entries, in order.
// Entries it does not understand are skipped; an answer with none it
// understands is an error, so the caller falls back rather than guessing.
func ParseResult(s string) ([]Proxy, error) {
	var out []Proxy
	for _, part := range strings.Split(s, ";") {
		f := strings.Fields(part)
		if len(f) == 0 {
			continue
		}
		kind := strings.ToUpper(f[0])
		if kind == "DIRECT" {
			out = append(out, Proxy{Direct: true})
			continue
		}
		if len(f) != 2 {
			continue
		}
		host := f[1]
		h, port, err := net.SplitHostPort(host)
		if err != nil || h == "" || port == "" {
			continue
		}
		switch kind {
		case "PROXY", "HTTP":
			out = append(out, Proxy{Scheme: "http", Host: host})
		case "HTTPS":
			out = append(out, Proxy{Scheme: "https", Host: host})
		case "SOCKS", "SOCKS5":
			// Go's transport speaks SOCKS5 only; "SOCKS" in a PAC file is
			// nominally SOCKS4, which every SOCKS5 server also accepts in
			// practice for the CONNECT this agent needs.
			out = append(out, Proxy{Scheme: "socks5", Host: host})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("pac: no usable entry in %q", s)
	}
	return out, nil
}
