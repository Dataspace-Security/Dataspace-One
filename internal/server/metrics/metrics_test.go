package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// The exposition surface.
//
// Two of these matter more than the arithmetic. A metrics endpoint on a
// multi-tenant control plane must never carry a customer identifier, and the
// route label must be the pattern rather than the path -- both because one
// series per device is how /metrics becomes the thing that falls over, and
// because a scraper is an infrastructure surface, not a product one.

func TestCountersAndGaugesRender(t *testing.T) {
	r := New()
	r.Counter("dssone_things_total", "Things.", map[string]string{"kind": "a"}, 1)
	r.Counter("dssone_things_total", "Things.", map[string]string{"kind": "a"}, 2)
	r.Counter("dssone_things_total", "Things.", map[string]string{"kind": "b"}, 5)
	r.Gauge("dssone_depth", "Depth.", nil, 7)

	out := r.Render()
	for _, want := range []string{
		"# HELP dssone_things_total Things.",
		"# TYPE dssone_things_total counter",
		`dssone_things_total{kind="a"} 3`,
		`dssone_things_total{kind="b"} 5`,
		"# TYPE dssone_depth gauge",
		"dssone_depth 7",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestHistogramBucketsAreCumulative(t *testing.T) {
	r := New()
	for _, v := range []float64{0.001, 0.02, 0.3, 30} {
		r.Observe("dssone_latency_seconds", "Latency.", nil, v)
	}
	out := r.Render()

	// Prometheus histograms are cumulative: le="0.05" counts everything at or
	// below 0.05, not just what fell in that band. Getting this wrong produces a
	// chart that looks plausible and is wrong at every quantile.
	for _, want := range []string{
		`dssone_latency_seconds_bucket{le="0.005"} 1`,
		`dssone_latency_seconds_bucket{le="0.05"} 2`,
		`dssone_latency_seconds_bucket{le="0.5"} 3`,
		`dssone_latency_seconds_bucket{le="+Inf"} 4`,
		"dssone_latency_seconds_count 4",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	// The one above every bucket must still be in +Inf and in the sum, or a
	// timeout disappears from the very chart drawn to find timeouts.
	if !strings.Contains(out, "dssone_latency_seconds_sum 30.321") {
		t.Errorf("the sum omits the outlier:\n%s", out)
	}
}

// TestATenantLabelIsRefused is the rule this package exists to enforce.
func TestATenantLabelIsRefused(t *testing.T) {
	for _, labels := range []map[string]string{
		{"tenant": "alpha-bank"},
		{"tenant_id": "alpha"},
		{"device_id": "LAPTOP-1"},
		{"email": "samiran@alpha.example"},
		// Not a forbidden name, but a value that is plainly an id: one series per
		// row, and the customer list handed to whoever scrapes.
		{"route": "01a0a08b-724b-77e3-92ce-d6418d4e3a23"},
	} {
		if err := Check(labels); err == nil {
			t.Errorf("Check accepted %v", labels)
		}
	}

	// And the setters do not merely return it -- they panic, because an error
	// from an instrumentation call is an error nobody checks, and the metric
	// ships.
	func() {
		defer func() {
			if recover() == nil {
				t.Error("Counter accepted a tenant label without panicking")
			}
		}()
		New().Counter("dssone_x_total", "x", map[string]string{"tenant": "alpha"}, 1)
	}()
}

func TestOrdinaryLabelsAreAccepted(t *testing.T) {
	// The guard has to leave the useful labels alone. A check that refused
	// everything would be satisfied by the test above and useless in practice.
	ok := map[string]string{
		"listener": "console",
		"method":   "GET",
		"route":    "/api/v1/devices/{id}",
		"status":   "2xx",
		"worker":   "retention",
		"version":  "1.4.2",
	}
	if err := Check(ok); err != nil {
		t.Fatalf("a normal label set was refused: %v", err)
	}
}

func TestRenderIsStable(t *testing.T) {
	r := New()
	for _, kind := range []string{"c", "a", "b"} {
		r.Counter("dssone_z_total", "Z.", map[string]string{"kind": kind}, 1)
	}
	r.Gauge("dssone_a_gauge", "A.", nil, 1)

	// Byte-identical between scrapes of an unchanged process. That is what makes
	// a diff meaningful and the output readable during an incident, and it is
	// not free -- Go map iteration is randomised.
	first := r.Render()
	for range 20 {
		if got := r.Render(); got != first {
			t.Fatalf("render is not stable:\n%s\n---\n%s", first, got)
		}
	}
	if strings.Index(first, "dssone_a_gauge") > strings.Index(first, "dssone_z_total") {
		t.Error("metric names are not sorted")
	}
}

// TestTheRouteLabelIsThePatternNotThePath is the cardinality guarantee, taken
// end to end through a real ServeMux.
func TestTheRouteLabelIsThePatternNotThePath(t *testing.T) {
	r := New()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/devices/{id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := Middleware(r, "console", mux)

	for _, id := range []string{"aaa", "bbb", "ccc"} {
		h.ServeHTTP(httptest.NewRecorder(),
			httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+id, nil))
	}

	out := r.Render()
	if !strings.Contains(out, `route="/api/v1/devices/{id}"`) {
		t.Fatalf("the route label is not the pattern:\n%s", out)
	}
	for _, id := range []string{"aaa", "bbb", "ccc"} {
		if strings.Contains(out, id) {
			t.Errorf("the path segment %q reached the metrics output:\n%s", id, out)
		}
	}
	if !strings.Contains(out, `dssone_http_requests_total{listener="console",method="GET",route="/api/v1/devices/{id}",status="2xx"} 3`) {
		t.Errorf("three requests did not collapse into one series:\n%s", out)
	}
}

// TestAnUnmatchedPathIsNotALabel: the path of a request that matched no route is
// attacker-controlled. One bucket for all of them is also the whole signal -- a
// spike means a scanner, and which paths it tried belongs in the log.
func TestAnUnmatchedPathIsNotALabel(t *testing.T) {
	r := New()
	h := Middleware(r, "console", http.NewServeMux())

	for _, path := range []string{"/wp-admin", "/.env", "/../../etc/passwd"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}

	out := r.Render()
	if !strings.Contains(out, `route="unmatched"`) {
		t.Fatalf("unmatched requests are not counted:\n%s", out)
	}
	for _, path := range []string{"wp-admin", ".env", "passwd"} {
		if strings.Contains(out, path) {
			t.Errorf("a scanner's path %q became a label:\n%s", path, out)
		}
	}
}

func TestStatusIsBucketedByClass(t *testing.T) {
	r := New()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /boom", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	mux.HandleFunc("GET /fine", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	h := Middleware(r, "console", mux)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/boom", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/fine", nil))

	out := r.Render()
	if !strings.Contains(out, `status="5xx"`) {
		t.Errorf("a 502 was not counted as 5xx:\n%s", out)
	}
	// A handler that only calls Write, never WriteHeader, still served a 200.
	if !strings.Contains(out, `status="2xx"`) {
		t.Errorf("an implicit 200 was not counted:\n%s", out)
	}
	if strings.Contains(out, `status="502"`) {
		t.Error("the exact code became a label; that is one series per code per route")
	}
}

func TestWorkerPassRecordsTheHeartbeat(t *testing.T) {
	r := New()
	r.WorkerPass("retention", nil)
	r.WorkerPass("retention", nil)
	r.WorkerPass("retention", errAny{})

	out := r.Render()
	if !strings.Contains(out, `dssone_worker_runs_total{worker="retention"} 3`) {
		t.Errorf("runs not counted:\n%s", out)
	}
	if !strings.Contains(out, `dssone_worker_errors_total{worker="retention"} 1`) {
		t.Errorf("errors not counted:\n%s", out)
	}
	// The timestamp is the point: a counter that stops rising is only visible to
	// somebody watching a rate, but a stalled timestamp is a one-line alert.
	if !strings.Contains(out, `dssone_worker_last_run_timestamp_seconds{worker="retention"}`) {
		t.Errorf("no heartbeat timestamp:\n%s", out)
	}
}

type errAny struct{}

func (errAny) Error() string { return "failed" }

func TestANilRegistryIsSafe(t *testing.T) {
	// Workers take a registry that may be nil, so that a deployment with no
	// -metrics-addr and every test that constructs one can pass nothing rather
	// than a stub.
	var r *Registry
	r.Counter("x", "x", nil, 1)
	r.Gauge("x", "x", nil, 1)
	r.Observe("x", "x", nil, 1)
	r.WorkerPass("x", nil)
	if got := r.Render(); got != "" {
		t.Errorf("a nil registry rendered %q", got)
	}
	// And Middleware passes traffic straight through rather than dropping it.
	called := false
	Middleware(nil, "console", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !called {
		t.Error("a nil registry swallowed the request")
	}
}

func TestConcurrentUpdatesDoNotRace(t *testing.T) {
	// Every counter here is written from a request goroutine and read by a
	// scrape. Run with -race, this is the test that says the locking is right.
	r := New()
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r.Counter("dssone_c_total", "C.", map[string]string{"n": string(rune('a' + i%5))}, 1)
			r.Observe("dssone_h_seconds", "H.", nil, float64(i)/100)
			_ = r.Render()
		}(i)
	}
	wg.Wait()

	if !strings.Contains(r.Render(), "dssone_h_seconds_count 50") {
		t.Errorf("lost an observation:\n%s", r.Render())
	}
}

func TestLabelValuesAreEscaped(t *testing.T) {
	r := New()
	// A proxy can put anything in a method. One unescaped quote breaks every
	// metric in the response, not only the offending line.
	r.Counter("dssone_x_total", "X.", map[string]string{"method": `GE"T`}, 1)
	if !strings.Contains(r.Render(), `method="GE\"T"`) {
		t.Errorf("a quote was not escaped:\n%s", r.Render())
	}
}

func TestHandlerServesTheTextFormat(t *testing.T) {
	r := New()
	r.Gauge("dssone_up", "Up.", nil, 1)

	rec := httptest.NewRecorder()
	Handler(r).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("content type %q", ct)
	}
	// A cached scrape is a flat line that reads as a healthy idle system.
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("cache-control %q", cc)
	}
	if !strings.Contains(rec.Body.String(), "dssone_up 1") {
		t.Errorf("body:\n%s", rec.Body.String())
	}
}

// TestMiddlewareMustWrapTheMuxDirectly pins the constraint that this got wrong
// in its first deployment.
//
// http.ServeMux sets r.Pattern on the request it is handed. Any middleware
// between this one and the mux that clones the request -- requestID does, with
// WithContext -- means the mux writes the pattern onto the clone, and the
// original still carries whatever an outer mux matched. The symptom was every
// console route collapsing into one series called "/api/", which is worse than
// no metric: it looks like data.
func TestMiddlewareMustWrapTheMuxDirectly(t *testing.T) {
	inner := http.NewServeMux()
	inner.HandleFunc("GET /api/v1/devices/{id}", func(w http.ResponseWriter, _ *http.Request) {})

	// Correct: nothing between the middleware and the mux.
	good := New()
	Middleware(good, "console", inner).ServeHTTP(httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/api/v1/devices/abc", nil))
	if !strings.Contains(good.Render(), `route="/api/v1/devices/{id}"`) {
		t.Fatalf("wrapping the mux directly did not capture the pattern:\n%s", good.Render())
	}

	// Wrong: a cloning middleware in between. Asserted so that anyone who
	// reintroduces the layering sees this test rather than a flat dashboard.
	cloning := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r.WithContext(r.Context()))
	})
	bad := New()
	Middleware(bad, "console", cloning).ServeHTTP(httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/api/v1/devices/abc", nil))
	if strings.Contains(bad.Render(), `route="/api/v1/devices/{id}"`) {
		t.Fatal("a cloning middleware no longer hides the pattern; " +
			"if net/http changed, simplify the wiring in api.New and agentapi.New")
	}
	if !strings.Contains(bad.Render(), `route="unmatched"`) {
		t.Errorf("expected the pattern to be lost entirely:\n%s", bad.Render())
	}
}
