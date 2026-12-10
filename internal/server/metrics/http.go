package metrics

import (
	"net/http"
	"strings"
	"time"
)

// Metric names. Gathered here rather than typed at each call site, because a
// typo produces a second silent time series rather than an error.
const (
	HTTPRequests = "dssone_http_requests_total"
	HTTPDuration = "dssone_http_request_duration_seconds"
	BuildInfo    = "dssone_build_info"
	DBPool       = "dssone_db_pool_connections"
	// DBPoolWaits counts the acquires that had to wait for a free connection
	// since the process started: a rising rate is the early warning that the
	// request-path pool is too small.
	DBPoolWaits  = "dssone_db_pool_acquire_waits_total"
	WorkerRuns   = "dssone_worker_runs_total"
	WorkerErrors = "dssone_worker_errors_total"
	// EventPartitionsCreated counts monthly events partitions the maintenance
	// worker created. It moves about once a month; a flat line in a month
	// where it should have moved is the early warning for the failure that
	// otherwise shows up as rejected ingest.
	EventPartitionsCreated = "dssone_events_partitions_created_total"

	// RetentionPartitionsDropped counts whole events partitions the retention
	// sweep dropped because every row in them was past its own tenant's window.
	RetentionPartitionsDropped = "dssone_retention_partitions_dropped_total"

	// The optional log lake (internal/server/lake). All deployment-wide and
	// unlabelled by tenant, like every other series here.
	LakeObjectsWritten = "dssone_lake_objects_written_total"
	LakeBytesWritten   = "dssone_lake_bytes_written_total"
	// LakeRecordsDropped counts records the lake could not take (mirror mode
	// under backpressure or after a shutdown drain gave up). In tiered mode
	// nothing is dropped: the batch is refused instead.
	LakeRecordsDropped = "dssone_lake_records_dropped_total"
	LakeFlushErrors    = "dssone_lake_flush_errors_total"
	LakeBufferedBytes  = "dssone_lake_buffered_bytes"
	// RetentionLakeObjectsDeleted counts lake objects the retention sweep removed.
	RetentionLakeObjectsDeleted = "dssone_retention_lake_objects_deleted_total"

	// The fleet. These two were declared when this package was written and
	// incremented by nothing, so the control plane's only signal that a bank's
	// endpoints were still reporting was the HTTP request count -- which stays
	// healthy while every event in every batch is being thrown away.
	//
	// EventsTotal carries an outcome: accepted, duplicate or rejected. The split
	// matters because the three failure modes look identical from outside.
	// Duplicates are normal and expected; the agent retries hard by design.
	EventsTotal = "dssone_events_total"
	// RiskLookupFailures counts risk-scoring lookups that failed and were
	// scored as if there were no history (fail open), by which lookup.
	RiskLookupFailures = "dssone_risk_lookup_failures_total"
	// EventsRejected breaks the rejected outcome down by reason. A rejected
	// event is a permanently lost event -- the agent is told to drop it from its
	// spool -- so this is the series that catches a fleet and a control plane
	// that have stopped agreeing about the protocol.
	//
	// The reason label comes from a closed set of codes, never from the
	// rejection message. Two of those messages quote what the agent sent, and a
	// label taken from one would let a single misbehaving endpoint mint
	// unbounded series. The registry's own guard does not catch that: it
	// defends against disclosure and id-shaped values, not against cardinality.
	EventsRejected = "dssone_events_rejected_total"
	// IngestThrottled is batches refused because the tenant that sent them was
	// over its per-tenant ingest rate limit (ADR-0003's mitigation for a noisy
	// tenant sharing a database with everyone else). Deliberately not folded
	// into EventsRejected: that series means an event is permanently gone --
	// the agent is told to drop it -- and a throttled batch is the opposite,
	// unacknowledged and still spooled, tried again once the window rolls
	// over. Counted once per throttled batch, not per event inside it, the
	// same granularity the decision was made at.
	IngestThrottled = "dssone_ingest_throttled_total"
	// IngestBackpressure is batches the control plane accepted and stored in
	// full while asking the tenant that sent them to slow down: over a soft
	// threshold below the hard cap, but not yet over the cap. The distinction
	// from IngestThrottled is the whole point of having two series.
	// IngestThrottled is a batch *refused* -- unacknowledged, still spooled,
	// retried once the window rolls over -- and this is the opposite, a batch
	// kept and acknowledged with a Retry-After hint on the 200 so the agent
	// paces its spool rather than dropping anything. One is "we would not take
	// this", the other is "we took it, but ease off", and an operator watching
	// a tenant climb toward its cap needs to see the second start moving
	// before the first does. Counted once per backpressured batch, the same
	// granularity the decision is made at, matching IngestThrottled.
	IngestBackpressure = "dssone_ingest_backpressure_total"
	EnrollTotal        = "dssone_enrollments_total"
	// EventsDropped is events the *endpoints* threw away because their spools
	// were full -- data the product has already lost, as distinct from
	// EventsRejected, which is data the control plane refused.
	//
	// Worth its own series rather than a column somebody has to go and look at.
	// A fleet that cannot reach the control plane is exactly a fleet whose
	// console nobody is watching, and by the time anyone looks the events are
	// gone.
	EventsDropped = "dssone_endpoint_events_dropped_total"

	// What the fleet is still holding, as distinct from what it has already
	// lost. EventsDropped above is the loss; these are the warning that comes
	// before it, and until now they existed only per device in the console --
	// which is to say, only where somebody had to already suspect a problem and
	// go looking.
	//
	// FleetDevices is live endpoints across the whole deployment. It is here
	// because it is the denominator for everything else on this list and,
	// in the multi-tenant service, nothing else publishes it: LicenseSeatsUsed
	// would, but the service runs without a licence by design, so exactly the
	// deployment where these numbers matter most is the one with no fleet size
	// to read them against. Zero queued events across zero devices and zero
	// queued across a healthy fleet are the same reading without it.
	FleetDevices = "dssone_fleet_devices"
	// SpoolEvents is events sitting undelivered on endpoint disks, summed. A
	// risk rather than a loss -- they drain when the uplink returns -- but it is
	// the number that rises before EventsDropped starts moving, and the only one
	// that can be acted on while the data still exists.
	SpoolEvents = "dssone_endpoint_spool_events"
	// SpoolEventsMax is the deepest single endpoint. Published alongside the sum
	// because the sum cannot tell one laptop that spent a fortnight offline from
	// a site that lost egress this morning, and those want different people.
	SpoolEventsMax = "dssone_endpoint_spool_events_max"

	// SIEM forwarding. SIEMBacklogSeconds is the age of the oldest un-forwarded
	// event across every enabled destination in the deployment: the quiet
	// failure, a feed delivering successfully every pass and more slowly than
	// events arrive, with nothing erroring anywhere.
	//
	// The threshold lives in the alerting rule, not here. What is published is
	// the measurement.
	SIEMBacklogSeconds = "dssone_siem_backlog_seconds"
	// SIEMDestinations is how many enabled destinations exist, and it is what
	// stops a zero backlog from lying. No feeds configured and every feed
	// current both read as zero seconds; only this tells them apart.
	SIEMDestinations = "dssone_siem_destinations"

	// Licence. Seats used against seats bought is the number an operator wants
	// an alert on well before it is reached, because the alternative is finding
	// out when a rollout stops halfway through a branch.
	LicenseValid     = "dssone_license_valid"
	LicenseExpiry    = "dssone_license_expiry_timestamp_seconds"
	LicenseSeatsUsed = "dssone_license_seats_used"
	LicenseSeatsMax  = "dssone_license_seats_max"

	// ContentVersion is the detector content pack in use. 0 means the built-in
	// set. Worth a series because detection quietly not improving is invisible.
	ContentVersion = "dssone_content_pack_version"

	// Detection accuracy against the labelled corpus, measured at startup.
	// These make a precision or recall regression visible in a scrape rather
	// than only in a customer report.
	DetectionPrecision = "dssone_detection_precision"
	DetectionRecall    = "dssone_detection_recall"
	DetectionF1        = "dssone_detection_f1"
	CorpusDocuments    = "dssone_corpus_documents"
	CorpusPositives    = "dssone_corpus_positives"
	CorpusNegatives    = "dssone_corpus_negatives"

	// The customer's key manager. Worth its own series because when it is down,
	// every symptom elsewhere -- enrollments failing, bundles not publishing --
	// points somewhere else entirely.
	KMSRequests = "dssone_kms_requests_total"
	KMSDuration = "dssone_kms_request_duration_seconds"

	// Outbound integration circuit breakers (internal/server/breaker): how many
	// are not closed, per integration kind. Never per host -- the host is
	// tenant configuration.
	CircuitBreakersOpen = "dssone_circuit_breakers_open"

	// Background job queue (internal/server/jobs): jobs per kind and state,
	// and the age of the oldest job still waiting per kind. The age is the
	// series to alert on: a deep queue that is draining is fine, a shallow one
	// whose oldest job keeps getting older is not.
	JobQueueDepth      = "dssone_job_queue_depth"
	JobQueueOldest     = "dssone_job_queue_oldest_seconds"
	JobsDeadLettered   = "dssone_jobs_dead_lettered_total"
	PatchQueueDepth    = "dssone_patch_queue_depth"
	PatchQueueOldest   = "dssone_patch_queue_oldest_seconds"
	IdempotentReplays  = "dssone_idempotent_replays_total"
	DeprecatedAPICalls = "dssone_deprecated_api_calls_total"
)

// statusRecorder captures the status code, which http.ResponseWriter does not
// otherwise expose.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the connection underneath, so a
// handler behind this middleware can still set its own deadlines and flush.
func (w *statusRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Middleware records a count and a duration for every request.
//
// listener names which port this is -- console or agent -- because the two have
// entirely different traffic shapes and mixing them into one series makes both
// unreadable.
//
// The route label is the ServeMux *pattern*, not the path. `/api/v1/devices/{id}`
// is one series; the path would be one per device, which is how a metrics
// endpoint becomes the thing that falls over.
func Middleware(reg *Registry, listener string, next http.Handler) http.Handler {
	if reg == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}

		next.ServeHTTP(rec, r)

		status := rec.status
		if status == 0 {
			// A handler that returned without writing anything: net/http will
			// send 200, so that is what was served.
			status = http.StatusOK
		}

		labels := map[string]string{
			"listener": listener,
			"method":   r.Method,
			"route":    routeOf(r),
			"status":   statusClass(status),
		}
		reg.Counter(HTTPRequests, "Requests served, by route and status class.", labels, 1)

		// Duration is labelled without the status: a 500 and a 200 on the same
		// route belong in the same latency distribution, and splitting them
		// quadruples the series for no question anybody asks.
		reg.Observe(HTTPDuration, "Request duration in seconds, by route.",
			map[string]string{"listener": listener, "route": labels["route"]},
			time.Since(start).Seconds())
	})
}

// routeOf returns the matched pattern, or "unmatched".
//
// A request that matched nothing has an attacker-controlled path, so it must not
// become a label. One bucket for all of them is the whole signal anyway: a spike
// in unmatched requests is a scanner, and which paths it tried belongs in the
// log.
func routeOf(r *http.Request) string {
	if r.Pattern == "" {
		return "unmatched"
	}
	// The pattern includes the method ("GET /api/v1/devices/{id}"); the method is
	// already its own label, so strip it rather than crossing the two.
	if i := strings.IndexByte(r.Pattern, ' '); i >= 0 {
		return r.Pattern[i+1:]
	}
	return r.Pattern
}

// statusClass buckets the code as 2xx/4xx/5xx.
//
// The exact code is in the log with the request id. Here it would multiply every
// route by however many codes it can return, to answer a question -- "are we
// serving errors" -- that the class answers exactly as well.
func statusClass(code int) string {
	switch {
	case code >= 500:
		return "5xx"
	case code >= 400:
		return "4xx"
	case code >= 300:
		return "3xx"
	default:
		return "2xx"
	}
}

// Handler serves the exposition format.
//
// Deliberately not mounted on the console or the agent listener. See
// cmd/dssone-server's -metrics-addr.
func Handler(reg *Registry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		// No caching: a cached scrape is a flat line that looks like a healthy
		// system with nothing happening.
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(reg.Render()))
	})
}

// WorkerLastRun is when a background worker last completed a pass.
const WorkerLastRun = "dssone_worker_last_run_timestamp_seconds"

// WorkerPass records that a background worker finished a pass.
//
// One call per worker per pass, and the timestamp is the point of it. A counter
// that stops increasing is only visible if somebody is watching the rate; a
// timestamp that stops moving is an alert anyone can write in one line
// (`time() - dssone_worker_last_run_timestamp_seconds > 3600`). This codebase has
// already shipped two background jobs that never ran at all, and neither was
// noticed by anything.
func (r *Registry) WorkerPass(name string, err error) {
	if r == nil {
		return
	}
	labels := map[string]string{"worker": name}
	r.Counter(WorkerRuns, "Background worker passes completed.", labels, 1)
	if err != nil {
		r.Counter(WorkerErrors, "Background worker passes that failed.", labels, 1)
	}
	r.Gauge(WorkerLastRun, "Unix time of the last completed pass, per worker.",
		labels, float64(time.Now().Unix()))
}
