package api

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Where a request came from.
//
// clientIP is best effort: recorded for the session list and used to key
// the per-source throttles, never for authorisation. X-Forwarded-For is
// written by whoever sent the request unless a proxy this deployment trusts
// rewrites it, so a naive "take the first hop" lets any caller name a fresh
// source on every request and walk straight past every per-source limit.
//
// The rule here is the one every reverse proxy documents. The direct peer is
// either a trusted proxy or it is not. When it is not, it is the client, and
// the header is ignored entirely: a caller in front of nothing but this
// process cannot say anything about where it came from. When it is, the hops
// it and the proxies before it appended are walked from the right, and the
// first one that is not itself a trusted proxy is the client; whatever is to
// its left was written by the client or by something before the edge, and
// is not believed.
//
// Which addresses are trusted is -trusted-proxies (Options.TrustedProxies).
// Empty means no proxy is trusted and the peer is always the client, which
// is the right answer for a process exposed directly and the safe default
// for one whose operator has not said otherwise.

type clientIPKey struct{}

// ParseTrustedProxies reads the -trusted-proxies flag: comma-separated
// CIDRs, with a bare address accepted as a /32 or /128 so an operator can
// name one load balancer without writing the mask.
func ParseTrustedProxies(spec string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, err
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

// resolveClientIP is the middleware that works the address out once, at the
// edge of the request where the trusted-proxy list is at hand, and parks it
// on the context for clientIP to read. Handlers never see the list and so
// cannot apply the rule differently from one another.
func (s *Server) resolveClientIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIPFor(r.RemoteAddr, r.Header.Values("X-Forwarded-For"), s.trustedProxies)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIPKey{}, ip)))
	})
}

// clientIP is what resolveClientIP decided. A request that did not pass
// through ServeHTTP -- a handler called directly from a test -- has nothing
// on its context and is answered from RemoteAddr alone, the no-trusted-proxy
// rule, so the fallback is never more permissive than the middleware.
func clientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey{}).(string); ok && ip != "" {
		return ip
	}
	return clientIPFor(r.RemoteAddr, nil, nil)
}

// clientIPFor applies the rule to one request's peer address and its
// X-Forwarded-For values (several headers are read as one list, in order).
// Pure, so the whole contract fits in a table test.
func clientIPFor(remoteAddr string, forwarded []string, trusted []netip.Prefix) string {
	return resolveClientIPView(remoteAddr, forwarded, trusted).ip
}

// clientIPView is clientIPFor broken out into the parts a caller that has
// to explain its answer needs: the address it will use, the peer that
// produced it, and whether the peer is trusted.
type clientIPView struct {
	// ip is what clientIPFor returns: the address to key a request on.
	ip string
	// peer is the direct peer, as it appears on the wire.
	peer string
	// trusted says whether the peer is in the trusted ranges. When it is
	// not, ip == peer and no forwarded value was read.
	trusted bool
	// forwarded says whether the request carried an X-Forwarded-For value
	// at all, trusted or not: a proxy in front of an untrusted server
	// still writes the header, and that combination is the one the IP
	// allow-list's save path has to flag.
	forwarded bool
}

func resolveClientIPView(remoteAddr string, forwarded []string, trusted []netip.Prefix) clientIPView {
	peer := hostOf(remoteAddr)
	view := clientIPView{ip: peer, peer: peer, trusted: trustedProxy(peer, trusted), forwarded: len(forwarded) > 0}
	if !view.trusted {
		return view
	}
	var hops []string
	for _, header := range forwarded {
		hops = append(hops, strings.Split(header, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			continue
		}
		if !trustedProxy(hop, trusted) {
			view.ip = hop
			return view
		}
	}
	// Every hop was one of ours, or there were none: the proxy in front
	// named nobody else, and it is the nearest honest answer.
	return view
}

// forwardedPresent reports whether a request reached the server with an
// X-Forwarded-For value, and the peer was not a configured trusted proxy
// so none of it was believed: the load balancer's address is the client,
// and whatever the header says about the user behind it is not on hand.
// That is the configuration the IP allow-list's save path warns about.
func forwardedPresent(r *http.Request, trusted []netip.Prefix) bool {
	hdr := r.Header.Values("X-Forwarded-For")
	return len(hdr) > 0 && !trustedProxy(hostOf(r.RemoteAddr), trusted)
}

// hostOf strips the port from a peer address, keeping an IPv6 literal whole
// ("[::1]:443" is ::1), and returns the input as it was when it carries no
// port at all.
func hostOf(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return strings.Trim(remoteAddr, "[]")
}

// trustedProxy reports whether an address falls in one of the trusted
// ranges. Anything that is not an address -- a hop someone typed by hand --
// is no proxy of ours, and so is the client it claims to be.
func trustedProxy(host string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
