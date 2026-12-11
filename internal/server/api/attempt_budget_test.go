package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// An attempt budget whose counter cannot be reached refuses the attempt: it
// bounds guessing of passwords, one-time codes and second factors, so
// failing open would lift the bound exactly when the store is struggling.
func TestAttemptBudgetFailsClosedOnStoreError(t *testing.T) {
	env := storetest.Start(t)
	s := newServer(t, env.DB, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the store call fails: the context is already done
	r := httptest.NewRequest(http.MethodPost, "/api/v1/me/mfa/verify", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	if s.checkAttemptBudget(w, r, "mfa-verify:test", time.Minute, 5) {
		t.Fatal("budget allowed an attempt it could not count")
	}
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Fatalf("refusal = %d (Retry-After %q), want 503 with Retry-After", w.Code, w.Header().Get("Retry-After"))
	}

	// The same budget with a working store still counts and allows.
	r = httptest.NewRequest(http.MethodPost, "/api/v1/me/mfa/verify", nil)
	w = httptest.NewRecorder()
	if !s.checkAttemptBudget(w, r, "mfa-verify:test", time.Minute, 5) {
		t.Fatalf("first counted attempt refused: %d %s", w.Code, w.Body)
	}
}

// Background work a request starts derives from the server's lifetime
// context, so shutdown reaches it.
func TestServerBaseContextIsTheLifetime(t *testing.T) {
	env := storetest.Start(t)
	if newServer(t, env.DB, nil).baseCtx == nil {
		t.Fatal("no base context without Options.BaseContext")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := newServer(t, env.DB, func(o *Options) { o.BaseContext = ctx })
	cancel()
	if s.baseCtx.Err() == nil {
		t.Fatal("the server's base context outlived the one it was given")
	}
}
