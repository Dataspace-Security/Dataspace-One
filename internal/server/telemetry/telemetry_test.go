package telemetry

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestHealthAndHeartbeatsAreNotTraced(t *testing.T) {
	for _, path := range []string{"/healthz", "/readyz", "/metrics", "/api/agent/v1/heartbeat"} {
		if !skipTrace(path) {
			t.Errorf("%s should not be traced", path)
		}
	}
	if skipTrace("/api/v1/incidents/abc") {
		t.Error("an incident request should be traced")
	}
}

func TestSpanNameIsTheRouteTemplate(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	tracing = true
	t.Cleanup(func() {
		tracing = false
		otel.SetTracerProvider(prev)
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/items/{id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	h := HTTP(mux)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/items/123", nil)
	h.ServeHTTP(httptest.NewRecorder(), req)

	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("spans = %d, want 1", len(spans))
	}
	if got := spans[0].Name(); got != "GET /api/v1/items/{id}" {
		t.Errorf("span name = %q", got)
	}
}

func TestEnvelopeRejectsAnotherHost(t *testing.T) {
	t.Setenv("SENTRY_DSN", "https://public@temps.example/42")
	body := []byte("{\"dsn\":\"https://public@evil.example/42\"}\n{}\n")
	if envelopeMatches(body, "https://public@temps.example/42") {
		t.Fatal("an envelope for another host was accepted")
	}
	ok := []byte("{\"dsn\":\"https://public@temps.example/42\"}\n{}\n")
	if !envelopeMatches(ok, "https://public@temps.example/42") {
		t.Fatal("an envelope for the configured project was rejected")
	}
	dest, err := envelopeURL("https://public@temps.example/42")
	if err != nil || dest != "https://temps.example/api/42/envelope/" {
		t.Fatalf("envelope url = %q, %v", dest, err)
	}
}

func TestBrowserTagFollowsTheDSN(t *testing.T) {
	if BrowserScriptTag() != "" {
		t.Fatal("tag without a DSN")
	}
	t.Setenv("SENTRY_DSN", "https://public@temps.example/42")
	if BrowserScriptTag() != `<script src="/api/v1/telemetry.js"></script>` {
		t.Fatalf("tag = %q", BrowserScriptTag())
	}
}
