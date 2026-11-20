package agentapi

import (
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Every route on this listener except enrollment requires a client certificate.
//
// TLSConfig's own comment has said so since it was written, and nothing checked
// it. `/heartbeat` had a test; the other four did not, and a route added without
// requireDevice would have passed the whole suite. An unauthenticated route
// here is reachable by anything that can route to the control plane, and would
// act on a body naming whatever device it liked -- which is the tenant boundary,
// not a detail.
//
// The point of enumerating the table rather than listing paths is that a route
// added tomorrow is covered the day it is added, without anyone remembering to
// extend a list.
//
// An internal test because it reads the route table. The behaviour it asserts is
// also exercised from outside in agentapi_test.go, over a real TLS handshake;
// this is the half that cannot be forgotten.

func TestEveryRouteExceptEnrollmentAndRecoveryRequiresACertificate(t *testing.T) {
	s := &Server{mux: http.NewServeMux()}

	var anonymous []string
	for _, rt := range s.routes() {
		if rt.Anonymous {
			anonymous = append(anonymous, rt.Pattern)
		}
	}

	// Exactly two, each one that cannot present a valid certificate: an agent
	// that has not enrolled yet, and an agent whose certificate has expired,
	// which the TLS handshake refuses. Each has its own credential (an enrollment
	// token; proof of the expired certificate's key) and is rate limited.
	want := map[string]bool{"/enroll": false, "/certificate/recover": false}
	for _, p := range anonymous {
		matched := false
		for suffix := range want {
			if strings.HasSuffix(p, suffix) {
				want[suffix], matched = true, true
			}
		}
		if !matched {
			t.Fatalf("the anonymous route is %q. Adding an unauthenticated route to the "+
				"agent listener means anything that can reach the control plane can "+
				"call it", p)
		}
	}
	for suffix, found := range want {
		if !found {
			t.Errorf("no anonymous %s route; routes reachable without a client "+
				"certificate: %v", suffix, anonymous)
		}
	}
	if len(anonymous) != len(want) {
		t.Fatalf("routes reachable without a client certificate: %v, want exactly %d",
			anonymous, len(want))
	}
}

// And an unauthenticated call to each of them is actually refused.
//
// Driven through the real mux with no TLS peer certificate, which is exactly
// what an unauthenticated caller presents.
//
// This asserts the outcome, not the mechanism, and the distinction is worth
// recording because mutation testing made it visible: deleting the
// requireDevice wrapper from register() does **not** fail this test. Every
// handler independently pulls the device out of the request context and refuses
// the same way when it is absent, so an unwrapped route still answers 401.
//
// That is defence in depth rather than redundancy, and it is the more valuable
// half: the property that matters is "an anonymous caller cannot make this
// route do anything", and it survives one of the two layers being removed. What
// is genuinely unguarded is a *future* handler that forgets its own check and is
// also registered without the wrapper -- for which the table's Anonymous count,
// asserted above, is the guard.
func TestUnauthenticatedCallsToEveryGuardedRouteAreRefused(t *testing.T) {
	// svc and db stay nil: Authenticate returns ErrNoClientCert before it
	// touches either, which is the path under test. A logger is needed because
	// the refusal is logged.
	s := &Server{mux: http.NewServeMux(), log: slog.New(slog.DiscardHandler)}
	s.register()

	for _, rt := range s.routes() {
		if rt.Anonymous {
			continue
		}
		t.Run(rt.Pattern, func(t *testing.T) {
			method, path, ok := strings.Cut(rt.Pattern, " ")
			if !ok {
				t.Fatalf("route %q has no method", rt.Pattern)
			}

			req := httptest.NewRequest(method, path, strings.NewReader("{}"))
			// A TLS connection with no peer certificate: the handshake succeeded
			// (RequestClientCert allows it) and the caller presented nothing.
			req.TLS = &tls.ConnectionState{}

			rec := httptest.NewRecorder()
			s.mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s = %d, want 401: this route is reachable without a client "+
					"certificate, so anything that can route to the control plane can "+
					"call it", rt.Pattern, rec.Code)
			}
		})
	}
}

// The table is what gets registered. A route present in the table but never
// wired, or wired under a different pattern, would make the checks above
// describe something the server does not serve.
func TestEveryRouteInTheTableIsRegistered(t *testing.T) {
	s := &Server{mux: http.NewServeMux(), log: slog.New(slog.DiscardHandler)}
	s.register()

	for _, rt := range s.routes() {
		method, path, _ := strings.Cut(rt.Pattern, " ")
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.TLS = &tls.ConnectionState{}

		if _, pattern := s.mux.Handler(req); pattern == "" {
			t.Errorf("%s is in the route table but nothing is registered for it", rt.Pattern)
		}
	}
}
