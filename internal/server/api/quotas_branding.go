package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Per-tenant quotas and branding (PRD 15, 0534).
//
//	GET  /api/v1/quotas                          the workspace's quotas and what it uses (owner, admin, auditor)
//	PUT  /api/v1/quotas                          set them -- the owner, on a private install only
//	PUT  /api/v1/platform/tenants/{slug}/quotas  set them -- the platform operator
//	GET  /api/v1/branding                        the workspace's branding (any member: the console paints itself)
//	PUT  /api/v1/branding                        product name and colours (owner, admin)
//	PUT  /api/v1/branding/logo                   a PNG or JPEG, at most 64 KB (owner, admin)
//	DELETE /api/v1/branding/logo
//	GET  /api/v1/branding/logo                   the logo
//
// Quotas are enforced where the resource is consumed, each refusal naming
// the quota and its number (store.QuotaError): enrolment (devices),
// bearer-token API calls (checkAPIQuota, 429 with Retry-After to the next
// UTC midnight), and stored files (compliance evidence uploads and retrieved
// files, 413). In the multi-tenant service a workspace cannot raise its own.

// quotaCacheTTL bounds how stale a per-call quota read may be: a new limit
// is in force within a minute on every replica.
const quotaCacheTTL = time.Minute

type cachedQuota struct {
	q  store.TenantQuotas
	at time.Time
}

var (
	quotaCacheMu sync.Mutex
	quotaCache   = map[uuid.UUID]cachedQuota{}
)

func (s *Server) quotasCached(r *http.Request, tenantID uuid.UUID) (store.TenantQuotas, error) {
	quotaCacheMu.Lock()
	c, ok := quotaCache[tenantID]
	quotaCacheMu.Unlock()
	if ok && time.Since(c.at) < quotaCacheTTL {
		return c.q, nil
	}
	q, err := s.db.QuotasFor(r.Context(), tenantID)
	if err != nil {
		return store.TenantQuotas{}, err
	}
	quotaCacheMu.Lock()
	quotaCache[tenantID] = cachedQuota{q: q, at: time.Now()}
	quotaCacheMu.Unlock()
	return q, nil
}

func forgetQuota(tenantID uuid.UUID) {
	quotaCacheMu.Lock()
	delete(quotaCache, tenantID)
	quotaCacheMu.Unlock()
}

func apiQuotaKey(tenantID uuid.UUID, now time.Time) string {
	return "quota-api:" + tenantID.String() + ":" + now.UTC().Format("2006-01-02")
}

// checkAPIQuota counts one bearer-token call against the workspace's daily
// API quota and answers 429 past it. Console sessions are not counted: the
// quota is on integrations, and a person locked out of their own console by
// a script's traffic would be the wrong way round. A failure to count
// allows the call, the same choice checkAPIRateLimit makes.
func (s *Server) checkAPIQuota(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) bool {
	q, err := s.quotasCached(r, tenantID)
	if err != nil || q.MaxAPICallsPerDay == nil {
		return true
	}
	now := time.Now()
	n, err := s.db.RecordLoginAttempt(r.Context(), apiQuotaKey(tenantID, now), 25*time.Hour, now)
	if err != nil {
		s.log.Warn("api quota count failed; allowing the call", "err", err)
		return true
	}
	if int64(n) > *q.MaxAPICallsPerDay {
		midnight := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
		w.Header().Set("Retry-After", fmt.Sprint(int(midnight.Sub(now).Seconds())+1))
		qe := &store.QuotaError{Quota: "api_calls_per_day", Limit: *q.MaxAPICallsPerDay}
		writeErrorCode(w, r, http.StatusTooManyRequests, "quota_exceeded", qe.Error(), nil)
		return false
	}
	return true
}

// quotaRefusal answers a *store.QuotaError, true when err was one.
func quotaRefusal(w http.ResponseWriter, r *http.Request, err error) bool {
	var qe *store.QuotaError
	if !errors.As(err, &qe) {
		return false
	}
	status := http.StatusForbidden
	if qe.Quota == "storage_bytes" {
		status = http.StatusRequestEntityTooLarge
	}
	writeErrorCode(w, r, status, "quota_exceeded", qe.Error(), nil)
	return true
}

type quotaUse struct {
	Devices         int64 `json:"devices"`
	APICallsToday   int64 `json:"api_calls_today"`
	StorageBytes    int64 `json:"storage_bytes"`
	CanEdit         bool  `json:"can_edit"`
	SetByPlatform   bool  `json:"set_by_platform"`
	ResetsAtUTCHour int   `json:"resets_at_utc_hour"`
}

func (s *Server) handleGetQuotas(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	if !p.IsAdmin() && p.Role != "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	q, err := s.db.QuotasFor(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var use quotaUse
	devices, err := s.db.ListDevices(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, d := range devices {
		if !d.Retired() {
			use.Devices++
		}
	}
	if n, err := s.db.RateLimitUsage(r.Context(), apiQuotaKey(p.TenantID, time.Now()), 25*time.Hour, time.Now()); err == nil {
		use.APICallsToday = int64(n)
	}
	if use.StorageBytes, err = s.db.StorageUsed(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	use.CanEdit = s.singleTenant && p.Role == "owner"
	use.SetByPlatform = !s.singleTenant
	writeJSON(w, r, http.StatusOK, map[string]any{"quotas": q, "use": use})
}

func decodeQuotas(w http.ResponseWriter, r *http.Request) (store.TenantQuotas, bool) {
	var q store.TenantQuotas
	if err := decodeJSON(w, r, &q); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return q, false
	}
	for _, v := range []*int64{q.MaxDevices, q.MaxAPICallsPerDay, q.MaxStorageBytes} {
		if v != nil && *v < 0 {
			writeError(w, r, http.StatusBadRequest, "a quota cannot be negative; leave it empty for no limit")
			return q, false
		}
	}
	return q, true
}

func (s *Server) handlePutQuotas(w http.ResponseWriter, r *http.Request) {
	if !s.singleTenant {
		writeError(w, r, http.StatusForbidden, "quotas are set by the platform operator")
		return
	}
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	q, ok := decodeQuotas(w, r)
	if !ok {
		return
	}
	if err := s.db.PutQuotas(r.Context(), p.TenantID, q, "owner:"+p.Email); err != nil {
		s.fail(w, r, err)
		return
	}
	forgetQuota(p.TenantID)
	s.auditOn(r, p, "quotas.set", "tenant", p.TenantID.String(), map[string]any{
		"max_devices": q.MaxDevices, "max_api_calls_per_day": q.MaxAPICallsPerDay, "max_storage_bytes": q.MaxStorageBytes,
	})
	s.handleGetQuotas(w, r)
}

func (s *Server) handlePlatformPutQuotas(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	tenantID, err := s.db.TenantIDBySlug(r.Context(), strings.TrimSpace(r.PathValue("slug")))
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no such tenant")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q, ok := decodeQuotas(w, r)
	if !ok {
		return
	}
	if err := s.db.PutQuotas(r.Context(), tenantID, q, "platform"); err != nil {
		s.fail(w, r, err)
		return
	}
	forgetQuota(tenantID)
	s.auditAsPlatform(r, tenantID, "quotas.set", map[string]any{
		"max_devices": q.MaxDevices, "max_api_calls_per_day": q.MaxAPICallsPerDay, "max_storage_bytes": q.MaxStorageBytes,
	})
	writeJSON(w, r, http.StatusOK, q)
}

// --- Branding ----------------------------------------------------------------

func (s *Server) handleGetBranding(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	b, err := s.db.BrandingOf(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, b)
}

func (s *Server) handlePutBranding(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var b store.TenantBranding
	if err := decodeJSON(w, r, &b); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := s.db.PutBranding(r.Context(), p.TenantID, b, p.Email); err != nil {
		if strings.HasPrefix(err.Error(), "store: ") {
			writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "store: "))
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "branding.set", "tenant", p.TenantID.String(), map[string]any{
		"product_name": strings.TrimSpace(b.ProductName), "primary_color": b.PrimaryColor, "accent_color": b.AccentColor,
	})
	s.handleGetBranding(w, r)
}

func (s *Server) handlePutBrandingLogo(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, store.MaxPartnerLogo+1))
	if err != nil || len(body) > store.MaxPartnerLogo {
		writeError(w, r, http.StatusRequestEntityTooLarge, fmt.Sprintf("the logo must be at most %d KB", store.MaxPartnerLogo>>10))
		return
	}
	ct, ok := store.SniffLogo(body)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "the logo must be a PNG or JPEG image")
		return
	}
	if err := s.db.PutBrandingLogo(r.Context(), p.TenantID, body, ct, p.Email); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "branding.logo", "tenant", p.TenantID.String(), map[string]any{"bytes": len(body), "type": ct})
	writeJSON(w, r, http.StatusOK, map[string]any{"has_logo": true})
}

func (s *Server) handleDeleteBrandingLogo(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := s.db.PutBrandingLogo(r.Context(), p.TenantID, nil, "", p.Email); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "branding.logo_removed", "tenant", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"has_logo": false})
}

// handleBrandingLogo serves the logo as an image and nothing else, with the
// same headers as the partner logo.
func (s *Server) handleBrandingLogo(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	logo, ct, err := s.db.BrandingLogo(r.Context(), tenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no logo")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(logo)
}
