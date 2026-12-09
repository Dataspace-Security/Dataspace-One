package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// PRD 45 branding and metering (0413).
//
//	GET    /api/v1/partner/branding         the partner's branding (staff)
//	PUT    /api/v1/partner/branding         name and support contacts (partner admin)
//	PUT    /api/v1/partner/branding/logo    a PNG or JPEG, at most 64 KB (partner admin)
//	DELETE /api/v1/partner/branding/logo
//	GET    /api/v1/partner-logo/{partner}   the logo, to the partner and its customers
//	GET    /api/v1/managed-by               the partners managing this workspace
//	GET    /api/v1/partner/usage?month=     metered usage per customer (partner admin; &format=csv)
//	GET    /api/v1/partner-access/usage?partner=&month=   the same figures about this customer

func (s *Server) handleGetPartnerBranding(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.partnerStaffOr403(w, r)
	if !ok {
		return
	}
	b, err := s.db.PartnerBrandingOf(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, b)
}

func (s *Server) handlePutPartnerBranding(w http.ResponseWriter, r *http.Request) {
	p, ok := s.partnerAdminOr403(w, r)
	if !ok {
		return
	}
	var in store.PartnerBranding
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := s.db.PutPartnerBranding(r.Context(), p.TenantID, in, p.Email, time.Now().UTC()); err != nil {
		if strings.HasPrefix(err.Error(), "store: ") {
			writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "store: "))
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.branding.set", "tenant", p.TenantID.String(), map[string]any{
		"display_name": in.DisplayName, "support_email": in.SupportEmail, "support_url": in.SupportURL,
	})
	b, err := s.db.PartnerBrandingOf(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, b)
}

func (s *Server) handlePutPartnerLogo(w http.ResponseWriter, r *http.Request) {
	p, ok := s.partnerAdminOr403(w, r)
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
	if err := s.db.PutPartnerLogo(r.Context(), p.TenantID, body, ct, p.Email, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.branding.logo", "tenant", p.TenantID.String(), map[string]any{"bytes": len(body), "type": ct})
	writeJSON(w, r, http.StatusOK, map[string]any{"has_logo": true})
}

func (s *Server) handleDeletePartnerLogo(w http.ResponseWriter, r *http.Request) {
	p, ok := s.partnerAdminOr403(w, r)
	if !ok {
		return
	}
	if err := s.db.PutPartnerLogo(r.Context(), p.TenantID, nil, "", p.Email, time.Now().UTC()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "partner.branding.logo_removed", "tenant", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"has_logo": false})
}

// handlePartnerLogo serves a logo as an image and nothing else: the stored
// type (sniffed at upload), no sniffing by the browser, and a policy that
// would stop it running anything even if it were not an image.
func (s *Server) handlePartnerLogo(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	partnerID, err := uuid.Parse(r.PathValue("partner"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed partner id")
		return
	}
	logo, ct, err := s.db.PartnerLogoFor(r.Context(), tenantID, partnerID)
	if errors.Is(err, store.ErrNotPartner) {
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
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(logo)
}

// handleManagedBy is the partners managing this workspace, for the
// console's "managed by" line: names and support contacts, never more.
func (s *Server) handleManagedBy(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ManagedBy(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if list == nil {
		list = []store.PartnerBranding{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"partners": list})
}

func parseMonth(raw string) (time.Time, error) {
	if raw == "" {
		now := time.Now().UTC()
		return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC), nil
	}
	return time.Parse("2006-01", raw)
}

func (s *Server) handlePartnerUsage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.partnerAdminOr403(w, r)
	if !ok {
		return
	}
	month, err := parseMonth(r.URL.Query().Get("month"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "month must be YYYY-MM")
		return
	}
	rows, err := s.db.PartnerUsage(r.Context(), p.TenantID, nil, month)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.UsageMonth{}
	}
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="usage-%s.csv"`, month.Format("2006-01")))
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"customer", "workspace", "days_metered", "peak_devices", "average_devices", "device_days", "peak_patch_endpoints"})
		for _, u := range rows {
			_ = cw.Write([]string{csvSafe(u.CustomerName), u.CustomerSlug, strconv.Itoa(u.DaysMetered), strconv.Itoa(u.PeakDevices),
				strconv.FormatFloat(u.AverageDevices, 'f', 1, 64), strconv.Itoa(u.DeviceDays), strconv.Itoa(u.PeakPatchEndpoints)})
		}
		cw.Flush()
		s.auditOn(r, p, "partner.usage.export", "tenant", p.TenantID.String(), map[string]any{"month": month.Format("2006-01")})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"month": month.Format("2006-01"), "customers": rows})
}

// handleCustomerUsage shows a customer what its partner meters about it.
func (s *Server) handleCustomerUsage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.customerAdminOr403(w, r)
	if !ok {
		return
	}
	partnerID, err := uuid.Parse(r.URL.Query().Get("partner"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "partner is required")
		return
	}
	month, err := parseMonth(r.URL.Query().Get("month"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "month must be YYYY-MM")
		return
	}
	rows, err := s.db.PartnerUsage(r.Context(), partnerID, &p.TenantID, month)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.UsageMonth{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"month": month.Format("2006-01"), "usage": rows})
}
