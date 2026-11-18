package api

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/dataset"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Usage and quotas: what this workspace consumes against what the server
// allows.
//
// Every limit reported here is one the server actually enforces, read from
// the constant that enforces it, so the page cannot drift from the code: the
// evidence cap is ingest.MaxEvidenceLen, the bundle cap is
// bundle.MaxBundleBytes, the ingest throttle is ingest.IngestRateLimitMaxEvents,
// the API throttle is whatever SetAPIRateLimit left in effect. Where the board
// names a quota this server has no limit for -- events per device, cursors,
// members -- the row is still shown with the measured value and a null limit,
// rather than a made-up ceiling an operator would plan against.

// usageWindows is the only ranges the endpoint accepts. Fixed rather than
// free-form so the per-day scan stays bounded by the caller's choice of three,
// and so the CSV filename (usage-30d.csv) names a range a reader recognises.
var usageWindows = map[int]bool{7: true, 30: true, 90: true}

const defaultUsageDays = 30

type usageSeats struct {
	Used int `json:"used"`
	// Max is the licence's seat count on a licensed deployment, the tenant's
	// own seat limit when the schema carries one, or null: the multi-tenant
	// service with no limit column has no cap to report.
	Max  *int `json:"max"`
	Left *int `json:"left"`
	// Source says where Max came from: "licence", "tenant", or "" for none.
	Source string `json:"source,omitempty"`
}

type usageRetention struct {
	EventDays int `json:"event_days"`
	// IsDefault is true when the tenant never chose a window -- the same flag
	// GET /api/v1/retention carries, so this page can label the number the
	// same way that one does.
	IsDefault bool `json:"is_default"`
	// OldestEventDays is how old the earliest kept event is, null with none.
	OldestEventDays *int    `json:"oldest_event_days"`
	OldestEventAt   *string `json:"oldest_event_at,omitempty"`
}

type usageEDM struct {
	Datasets       int   `json:"datasets"`
	DatasetRecords int64 `json:"dataset_records"`
	Fingerprints   int   `json:"fingerprints"`
	Shingles       int64 `json:"fingerprint_shingles"`
	// Limit is null: no plan bounds how many datasets or rows a tenant may
	// index in total. MaxRowsPerDataset is the one real ceiling, per upload.
	Limit             *int64 `json:"limit"`
	MaxRowsPerDataset int    `json:"max_rows_per_dataset"`
}

type usageDayRow struct {
	Day        string `json:"day"`
	Total      int64  `json:"total"`
	WouldBlock int64  `json:"would_block"`
}

type usageChannelRow struct {
	Channel string `json:"channel"`
	Events  int64  `json:"events"`
}

type usageAPI struct {
	// LimitPerMinute is the per-caller throttle every authenticated endpoint
	// shares (checkAPIRateLimit), expressed per minute whatever window is in
	// effect. Per user, not per tenant: that is how the throttle is keyed.
	LimitPerMinute int `json:"limit_per_minute"`
	WindowSeconds  int `json:"window_seconds"`
	// PeakPerMinute is null. The counter behind the throttle keeps one
	// current window per caller and no history, so there is no honest peak
	// to report for a range of days.
	PeakPerMinute *int64 `json:"peak_per_minute"`
}

// usageQuota is one row of the quota table.
type usageQuota struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Limit is null where this server enforces no such limit. Real says the
	// same thing the other way round, for a reader scanning the table.
	Limit *int64 `json:"limit"`
	Real  bool   `json:"real"`
	// Peak is the measured high-water mark in the window; null where nothing
	// records it (webhook deliveries are counted in total, not per minute).
	Peak  *int64 `json:"peak"`
	Unit  string `json:"unit"`
	State string `json:"state"`
	Note  string `json:"note,omitempty"`
}

// quotaState is the badge: over at the limit, near from 80 % of it, ok below
// that or where there is no limit to be near.
func quotaState(peak, limit *int64) string {
	if limit == nil || peak == nil || *limit <= 0 {
		return "ok"
	}
	switch {
	case *peak >= *limit:
		return "over"
	case *peak*5 >= *limit*4:
		return "near"
	default:
		return "ok"
	}
}

func i64(v int64) *int64 { return &v }

// usageDays parses ?days=, defaulting to 30 and refusing anything but the
// three ranges the page offers.
func usageDays(r *http.Request) (int, error) {
	raw := r.URL.Query().Get("days")
	if raw == "" {
		return defaultUsageDays, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || !usageWindows[n] {
		return 0, errors.New("days must be 7, 30 or 90")
	}
	return n, nil
}

// usageSince is the start of the window: midnight UTC, days-1 days ago, so a
// 7-day window is seven calendar days ending today rather than 168 hours
// that split today's bar from yesterday's at whatever minute it is now.
func usageSince(now time.Time, days int) time.Time {
	now = now.UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	return today.AddDate(0, 0, -(days - 1))
}

// handleGetUsage reports consumption and quotas for the caller's tenant.
//
// GET /api/v1/usage?days=7|30|90
//
// Readable by every role, auditors included, for the reason handleGetLicense
// gives for seats: these are facts about how much the installation is being
// used, which disclose nothing an analyst cannot already count off the
// Devices and Events pages, and the retention figure in particular is
// exactly what an auditor is here to check.
func (s *Server) handleGetUsage(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	days, err := usageDays(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	now := time.Now()
	since := usageSince(now, days)
	u, err := s.db.UsageFor(r.Context(), tenantID, since, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// Seats: the licence's count wins because it is what enrollment is
	// refused against; a tenant limit column is the multi-tenant service's
	// equivalent when the schema has it.
	seats := usageSeats{Used: u.DevicesLive}
	lic, err := s.licensing.State(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	switch {
	case lic.Licensed && lic.SeatsMax > 0:
		m := lic.SeatsMax
		seats.Max, seats.Source = &m, "licence"
	case u.SeatLimit != nil:
		m := *u.SeatLimit
		seats.Max, seats.Source = &m, "tenant"
	}
	if seats.Max != nil {
		left := max(*seats.Max-seats.Used, 0)
		seats.Left = &left
	}

	// Retention: the configured window, or the shipped default and a flag
	// saying so -- the same fallback handleGetRetention makes.
	settings, err := s.db.RetentionSettingsFor(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoRetentionSettings) {
		settings = retention.Defaults
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	// What is actually kept is the shorter of the configured window and the
	// plan's cap, which is what the sweeper applies. Showing the configured
	// 400 days on a plan that keeps 30 told the owner of a Starter workspace
	// they had a year of history.
	eventDays := settings.EventDays
	if cap := billing.TenantRetentionCap(r.Context(), s.db, tenantID); cap > 0 && eventDays > cap {
		eventDays = cap
	}
	ret := usageRetention{EventDays: eventDays, IsDefault: settings.Default}
	if u.OldestEvent != nil {
		age := int(now.Sub(*u.OldestEvent).Hours() / 24)
		at := u.OldestEvent.UTC().Format(time.RFC3339)
		ret.OldestEventDays, ret.OldestEventAt = &age, &at
	}

	edm := usageEDM{
		Datasets: u.Datasets, DatasetRecords: u.DatasetRecords,
		Fingerprints: u.Fingerprints, Shingles: u.FingerprintShingles,
		MaxRowsPerDataset: dataset.MaxRows,
	}

	daysOut := make([]usageDayRow, 0, len(u.Days))
	for _, d := range u.Days {
		daysOut = append(daysOut, usageDayRow{
			Day: d.Day.Format("2006-01-02"), Total: d.Total, WouldBlock: d.WouldBlock,
		})
	}
	channels := make([]usageChannelRow, 0, len(u.Channels))
	for _, c := range u.Channels {
		channels = append(channels, usageChannelRow{Channel: c.Channel, Events: c.Events})
	}

	window := s.apiRateLimitWindowFor()
	apiLimit := usageAPI{
		LimitPerMinute: int(float64(s.apiRateLimitMaxFor()) * (float64(time.Minute) / float64(window))),
		WindowSeconds:  int(window.Seconds()),
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"days":           days,
		"since":          since.Format(time.RFC3339),
		"generated_at":   now.UTC().Format(time.RFC3339),
		"seats":          seats,
		"retention":      ret,
		"edm":            edm,
		"events_per_day": daysOut,
		"by_channel":     channels,
		"api":            apiLimit,
		"quotas":         usageQuotas(u),
		// Metered paid-feature lines for the current period, priced by the
		// live price source and with the platform kill switch applied: a
		// killed feature yields no line and is withheld before it is metered.
		// This is billing.MeteringLines' first live (non-test) caller.
		"metering": s.meteringLines(r.Context(), tenantID),
		// What happens at a limit, stated by the server that enforces it
		// rather than assumed by the page. A throttled batch is refused with
		// Retry-After and stays spooled on the endpoint (agentapi/events.go);
		// nothing is acknowledged and so nothing is dropped here. The one
		// place events are lost is an endpoint whose spool overflows, which
		// the Devices page reports per machine.
		"ingest": map[string]any{
			"throttle_drops_events": false,
			"retry_after_seconds":   int(ingest.IngestRateLimitWindow.Seconds()),
		},
	})
}

// usageMeteringLine is one metered paid-feature charge as the usage page
// reads it: the product, the feature, how many distinct endpoints had it on
// this period, the per-endpoint price and the line total, all in paise.
type usageMeteringLine struct {
	Product           string `json:"product"`
	Feature           string `json:"feature"`
	DistinctEndpoints int    `json:"distinct_endpoints"`
	UnitPaise         int64  `json:"unit_paise"`
	AmountPaise       int64  `json:"amount_paise"`
}

// usageMetering is the metered side of usage: the lines and their sum. It is
// the live consumer of both deferred Phase-5 seams -- billing.PriceSource (via
// s.priceSource) and billing.KillSet (via s.killSetFor) -- threaded into the
// pure billing.MeteringLines resolver.
type usageMetering struct {
	Lines      []usageMeteringLine `json:"lines"`
	TotalPaise int64               `json:"total_paise"`
}

// meteringLines resolves the current-period metered invoice lines for the
// tenant across both products. It is the first live caller of
// billing.MeteringLines, and it is where the two Phase-5 deferred seams are
// finally consumed on a request path:
//
//   - s.priceSource(ctx) supplies the concrete billing.PriceSource (the SaaS
//     feature_prices catalogue or the on-prem licence grant), removing the
//     unused-seam vet risk by giving the selector a real caller; and
//   - s.killSetFor(ctx) supplies the platform billing.KillSet, so a killed
//     feature is WITHHELD before it is metered -- it produces no invoice line
//     at all, not a zero-priced one.
//
// Everything after the seams is the pure resolver: billing.MeteringLines
// prices one line per entitled paid feature from its distinct live-endpoint
// count (store.MeterFeature), skipping defaults. Fails soft: a per-tenant read
// error logs and yields no lines rather than failing the whole usage page,
// which also reports quotas, seats and retention.
func (s *Server) meteringLines(ctx context.Context, tenantID uuid.UUID) usageMetering {
	src := s.priceSource(ctx)
	// The workspace's negotiated feature prices sit over the deployment
	// sheet, so the usage page shows what the invoice will charge.
	if raw, err := s.db.TenantCustomPrices(ctx, tenantID); err == nil {
		if sheet, perr := billing.ParseCustomPrices(raw); perr == nil {
			src = billing.WithCustomPrices(src, sheet)
		}
	}
	kills := s.killSetFor(ctx)

	// The entitlement authority: the licence grant on-prem, tenant_entitlements
	// in SaaS, resolved by the single seam (entsource.go) so metering agrees
	// with prices and the account view. Soft-fails to no views, so the usage
	// page still reports quotas, seats and retention.
	ents := s.entitledProducts(ctx, tenantID)

	out := usageMetering{Lines: []usageMeteringLine{}}
	for _, view := range ents {
		product := view.Product

		// The distinct live-endpoint count per entitled paid feature, with a
		// killed feature withheld: it is dropped from the count map entirely
		// so MeteringLines emits no line for it.
		counts := map[billing.Feature]int{}
		for _, f := range billing.PaidFeatures(product) {
			if !view.Allowed[f] || kills.Killed(product, f) {
				continue
			}
			n, err := s.db.MeterFeature(ctx, tenantID, string(product), string(f))
			if err != nil {
				s.log.Warn("could not meter feature; skipping it",
					"tenant", tenantID, "product", product, "feature", f, "err", err)
				continue
			}
			counts[f] = n
		}

		for _, line := range billing.MeteringLines(src, view, counts) {
			// A killed feature was already dropped from counts; MeteringLines
			// still emits a zero line for an entitled feature we withheld, so
			// skip any feature the kill set covers to keep the invoice honest.
			if kills.Killed(product, line.Feature) {
				continue
			}
			out.Lines = append(out.Lines, usageMeteringLine{
				Product:           string(line.Product),
				Feature:           string(line.Feature),
				DistinctEndpoints: line.DistinctEndpoints,
				UnitPaise:         line.UnitPaise,
				AmountPaise:       line.AmountPaise,
			})
			out.TotalPaise += line.AmountPaise
		}
	}
	return out
}

// usageQuotas builds the quota table from the server's own constants and the
// window's measured peaks. Order matches the board.
func usageQuotas(u store.Usage) []usageQuota {
	// The forwarder sends at most MaxBatchesPerPass batches to one destination
	// per pass, one pass per Interval: that product is the real ceiling on
	// deliveries a destination can receive in a minute.
	webhookPerMinute := int64(siem.MaxBatchesPerPass) * int64(time.Minute/siem.Interval)

	rows := []usageQuota{
		{
			ID: "events_per_device_hour", Name: "Events per device per hour",
			Limit: nil, Real: false, Peak: i64(u.PeakDeviceHour), Unit: "events",
			Note: "No per-device limit; the ingest throttle is per workspace, below.",
		},
		{
			ID: "events_per_minute", Name: "Events per workspace per minute",
			Limit: i64(ingest.IngestRateLimitMaxEvents), Real: true,
			Peak: i64(u.PeakMinute), Unit: "events",
			Note: "Over the limit a batch is refused with Retry-After and stays spooled on the endpoint.",
		},
		{
			ID: "evidence_bytes", Name: "Evidence bytes per event",
			Limit: i64(ingest.MaxEvidenceLen), Real: true,
			Peak: i64(u.PeakEvidenceBytes), Unit: "bytes",
			Note: "Agents send at most 20 masked matches, well inside this.",
		},
		{
			ID: "event_cursors", Name: "Concurrent event cursors",
			Limit: nil, Real: false, Peak: i64(int64(u.SIEMDestinations)), Unit: "cursors",
			Note: "One per enabled SIEM destination; no cap on destinations.",
		},
		{
			ID: "webhook_deliveries_per_minute", Name: "Webhook deliveries per minute",
			Limit: i64(webhookPerMinute), Real: true, Peak: nil, Unit: "deliveries",
			Note: fmt.Sprintf("Per destination: %d batches of up to %d events every %s. Deliveries are counted in total, not per minute.",
				siem.MaxBatchesPerPass, siem.BatchSize, siem.Interval),
		},
		{
			ID: "bundle_bytes", Name: "Policy bundle size",
			Limit: i64(bundle.MaxBundleBytes), Real: true, Peak: i64(u.BundleBytes), Unit: "bytes",
			Note: "Publishing is refused past the limit; the fleet keeps the last bundle.",
		},
		{
			ID: "members", Name: "Members",
			Limit: nil, Real: false, Peak: i64(int64(u.Members)), Unit: "members",
			Note: "Console accounts that are not disabled. No cap.",
		},
	}
	for i := range rows {
		rows[i].State = quotaState(rows[i].Peak, rows[i].Limit)
	}
	return rows
}

// handleExportUsage is events_per_day as a CSV, the "Usage report" button.
//
// GET /api/v1/usage/export?days=7|30|90
//
// Same role rule as handleGetUsage. Detector counts only, no contents: the
// columns are a day and two integers, which is the whole point of a file
// finance can be sent monthly without a privacy review.
func (s *Server) handleExportUsage(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	days, err := usageDays(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	now := time.Now()
	u, err := s.db.UsageFor(r.Context(), tenantID, usageSince(now, days), now)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="usage-%dd.csv"`, days))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"day", "total", "would_block"})
	for _, d := range u.Days {
		_ = cw.Write([]string{
			d.Day.Format("2006-01-02"),
			strconv.FormatInt(d.Total, 10),
			strconv.FormatInt(d.WouldBlock, 10),
		})
	}
	cw.Flush()
}
