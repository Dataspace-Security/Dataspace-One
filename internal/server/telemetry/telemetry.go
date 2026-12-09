// Package telemetry reports errors and traces to Temps.
//
// Temps injects SENTRY_DSN and the OTEL_EXPORTER_OTLP_* variables into a
// deployment. Nothing here is sent when those are unset, and a private
// install that never sets them behaves as before. The browser is given only
// the Sentry DSN, which is a public write key, and posts events back through
// this process so the page's connect-src can stay 'self'. OpenTelemetry
// headers never leave the server.
package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/getsentry/sentry-go"
	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdkresource "go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

const (
	scriptPath  = "/api/v1/telemetry.js"
	maxEnvelope = 1 << 20
)

// tracing is set once Start has installed a tracer provider. Tests set it
// directly so a handler can be exercised without an exporter.
var tracing bool

// Start installs Sentry and OpenTelemetry when the process has somewhere to
// send them. The returned function flushes both and is safe to call when
// Start did nothing.
func Start(ctx context.Context, log *slog.Logger) (func(context.Context), error) {
	stopSentry := startSentry(log)
	stopTrace, err := startTrace(ctx, log)
	if err != nil {
		stopSentry()
		return func(context.Context) {}, err
	}
	return func(ctx context.Context) {
		stopTrace(ctx)
		stopSentry()
	}, nil
}

func startSentry(log *slog.Logger) func() {
	dsn := os.Getenv("SENTRY_DSN")
	if dsn == "" {
		return func() {}
	}
	if err := sentry.Init(sentry.ClientOptions{
		Dsn: dsn,
		// Release is left unset so the SDK keeps the SENTRY_RELEASE Temps
		// injects. Setting it here would break source-map matching.
		BeforeSend: func(event *sentry.Event, _ *sentry.EventHint) *sentry.Event {
			// The request would carry the session cookie and the path of a
			// document someone was looking at. The route template and the
			// request id, added at the capture site, are enough.
			event.Request = nil
			event.User = sentry.User{}
			return event
		},
	}); err != nil {
		log.Error("sentry disabled", "err", err)
		return func() {}
	}
	log.Info("sentry enabled")
	return func() { sentry.Flush(2 * time.Second) }
}

func startTrace(ctx context.Context, log *slog.Logger) (func(context.Context), error) {
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" {
		return func(context.Context) {}, nil
	}
	exp, err := autoexport.NewSpanExporter(ctx)
	if err != nil {
		return nil, fmt.Errorf("opentelemetry exporter: %w", err)
	}
	res, err := sdkresource.New(ctx,
		sdkresource.WithTelemetrySDK(),
		sdkresource.WithFromEnv(),
	)
	if err != nil {
		return nil, fmt.Errorf("opentelemetry resource: %w", err)
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(samplerFromEnv()),
	)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	tracing = true
	log.Info("opentelemetry enabled")
	return func(ctx context.Context) {
		shut, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_ = tp.Shutdown(shut)
	}, nil
}

// samplerFromEnv honours the two variables Temps sets. Unset means keep every
// trace whose parent was sampled, which is the OpenTelemetry default, so the
// first deployment is visible.
func samplerFromEnv() sdktrace.Sampler {
	ratio := 1.0
	if raw := os.Getenv("OTEL_TRACES_SAMPLER_ARG"); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && v >= 0 && v <= 1 {
			ratio = v
		}
	}
	switch os.Getenv("OTEL_TRACES_SAMPLER") {
	case "always_on":
		return sdktrace.AlwaysSample()
	case "always_off":
		return sdktrace.NeverSample()
	case "traceidratio":
		return sdktrace.TraceIDRatioBased(ratio)
	case "parentbased_always_off":
		return sdktrace.ParentBased(sdktrace.NeverSample())
	case "parentbased_traceidratio":
		return sdktrace.ParentBased(sdktrace.TraceIDRatioBased(ratio))
	default:
		return sdktrace.ParentBased(sdktrace.AlwaysSample())
	}
}

// HTTP traces next, except health probes and agent heartbeats. Span names
// are rewritten to the route template once the mux has matched, so a device
// id or an incident id never becomes a span name.
func HTTP(next http.Handler) http.Handler {
	if next == nil || !tracing {
		return next
	}
	return otelhttp.NewHandler(next, "http",
		otelhttp.WithFilter(func(r *http.Request) bool { return !skipTrace(r.URL.Path) }),
		// Called again after the mux has filled r.Pattern, so the exported
		// name is the template ("GET /api/v1/items/{id}"), not the raw URL.
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
			// Go's mux stores the method in the pattern ("GET /api/v1/items/{id}").
			if r.Pattern != "" {
				return r.Pattern
			}
			return r.Method
		}),
	)
}

func skipTrace(path string) bool {
	switch path {
	case "/healthz", "/readyz", "/metrics", "/api/agent/v1/heartbeat":
		return true
	default:
		return false
	}
}

// CapturePanic reports a recovered handler panic. route is the mux pattern,
// not the requested path.
func CapturePanic(recovered any, route, requestID string) {
	if os.Getenv("SENTRY_DSN") == "" || recovered == nil {
		return
	}
	sentry.WithScope(func(scope *sentry.Scope) {
		if route != "" {
			scope.SetTag("route", route)
		}
		if requestID != "" {
			scope.SetTag("request_id", requestID)
		}
		switch err := recovered.(type) {
		case error:
			sentry.CaptureException(err)
		default:
			sentry.CaptureMessage(fmt.Sprint(recovered))
		}
	})
}

// BrowserScriptTag is the script element inserted into the console shell
// when a DSN is configured. Empty means the shell is served unchanged.
func BrowserScriptTag() string {
	if os.Getenv("SENTRY_DSN") == "" {
		return ""
	}
	return `<script src="` + scriptPath + `"></script>`
}

// HandleScript tells the console the public DSN. The value is the same one
// already in the browser-facing Sentry DSN; it is not an API token.
func HandleScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = fmt.Fprintf(w, "window.__DSSONE_SENTRY_DSN=%s;\n", strconv.Quote(os.Getenv("SENTRY_DSN")))
}

// HandleTunnel accepts a Sentry envelope from the console and forwards it to
// the DSN host. An envelope aimed at any other host is refused, so this
// route cannot be used to call an arbitrary URL.
func HandleTunnel(w http.ResponseWriter, r *http.Request) {
	dest, err := envelopeURL(os.Getenv("SENTRY_DSN"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxEnvelope+1))
	if err != nil || len(body) > maxEnvelope {
		http.Error(w, "envelope too large", http.StatusRequestEntityTooLarge)
		return
	}
	if !envelopeMatches(body, os.Getenv("SENTRY_DSN")) {
		http.Error(w, "rejected", http.StatusBadRequest)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, dest, bytes.NewReader(body)) // #nosec G704 -- destination is the operator's SENTRY_DSN, and the envelope must match it
	if err != nil {
		http.Error(w, "rejected", http.StatusBadRequest)
		return
	}
	req.Header.Set("Content-Type", "application/x-sentry-envelope")
	resp, err := tunnelClient.Do(req) // #nosec G704 -- destination is the operator's SENTRY_DSN, and the envelope must match it
	if err != nil {
		http.Error(w, "unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4096))
}

var tunnelClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func envelopeURL(dsn string) (string, error) {
	u, project, err := splitDSN(dsn)
	if err != nil {
		return "", err
	}
	u.User = nil
	u.Path = "/api/" + project + "/envelope/"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func envelopeMatches(body []byte, dsn string) bool {
	line, _, _ := bytes.Cut(body, []byte("\n"))
	var hdr struct {
		DSN string `json:"dsn"`
	}
	if json.Unmarshal(line, &hdr) != nil || hdr.DSN == "" {
		return false
	}
	wantHost, wantProject, err := splitDSN(dsn)
	if err != nil {
		return false
	}
	gotHost, gotProject, err := splitDSN(hdr.DSN)
	if err != nil {
		return false
	}
	return strings.EqualFold(gotHost.Host, wantHost.Host) && gotProject == wantProject
}

func splitDSN(dsn string) (*url.URL, string, error) {
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, "", fmt.Errorf("invalid dsn")
	}
	project := strings.Trim(u.Path, "/")
	if project == "" || strings.Contains(project, "/") {
		return nil, "", fmt.Errorf("invalid dsn")
	}
	return u, project, nil
}
