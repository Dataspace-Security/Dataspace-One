package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

// handleComplianceStatus evaluates every framework against this tenant.
//
// Not admin-gated. An auditor's whole job is reading this page, and the auditor
// role exists precisely so somebody can be given that and nothing else. Nothing
// here is writable and nothing here is evidence -- the findings are counts and
// measurements, never the matched values.
//
// Recomputed on every request rather than served from a cache. The page's one
// claim is that it reflects the system as it is now; a cached compliance status
// is the checkbox this feature was built to avoid, with a timestamp on it.
func (s *Server) handleComplianceStatus(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if s.compliance == nil {
		writeError(w, r, http.StatusServiceUnavailable, "compliance evaluation is not configured")
		return
	}

	frameworks, err := s.compliance.Evaluate(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"frameworks": frameworks,
		"totals":     totalsOf(frameworks),
	})
}

// handleComplianceGaps returns the remediation list, worst first.
func (s *Server) handleComplianceGaps(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if s.compliance == nil {
		writeError(w, r, http.StatusServiceUnavailable, "compliance evaluation is not configured")
		return
	}

	gaps, err := s.compliance.Gaps(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if gaps == nil {
		gaps = []compliance.Gap{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"gaps": gaps})
}

// totalsOf adds the per-framework summaries into one.
//
// Controls are counted once per framework they appear in rather than
// deduplicated across frameworks, because that is what a compliance officer is
// asked for: "how do we stand against DPDP" and "how do we stand against PCI"
// are separate questions with separate denominators, and one weakness
// legitimately counts against both.
func totalsOf(frameworks []compliance.FrameworkStatus) compliance.Summary {
	var t compliance.Summary
	for _, fw := range frameworks {
		t.Total += fw.Summary.Total
		t.Satisfied += fw.Summary.Satisfied
		t.Gaps += fw.Summary.Gaps
		t.Manual += fw.Summary.Manual
		t.Unknown += fw.Summary.Unknown
	}
	return t
}

// handleComplianceExport writes the current evaluation as CSV.
//
// CSV rather than the API's JSON because the recipient is a spreadsheet or a
// GRC tool, and because it is a format that cannot silently lose a field. The
// filename carries the date so that a folder of these sorts and an auditor can
// see at a glance which one they were sent.
func (s *Server) handleComplianceExport(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if s.compliance == nil {
		writeError(w, r, http.StatusServiceUnavailable, "compliance evaluation is not configured")
		return
	}

	frameworks, err := s.compliance.Evaluate(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	now := time.Now().UTC()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(
		`attachment; filename="compliance-%s.csv"`, now.Format(time.DateOnly)))

	if err := compliance.CSV(w, frameworks, now); err != nil {
		// The header is already written, so there is no status left to send.
		// Logged rather than swallowed: a truncated compliance export that
		// nobody knew was truncated is the worst outcome available here.
		s.log.Error("compliance export failed mid-write", "err", err)
	}
}

// handleComplianceExportPDF writes the current evaluation as a document, not a
// spreadsheet -- for the auditor who wants something to attach to an email or
// hand upward, the same data CSV serves in the shape a GRC tool's importer
// wants instead. See compliance.PDF's own comment for why this is a
// hand-rolled writer rather than a new dependency.
func (s *Server) handleComplianceExportPDF(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if s.compliance == nil {
		writeError(w, r, http.StatusServiceUnavailable, "compliance evaluation is not configured")
		return
	}

	frameworks, err := s.compliance.Evaluate(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// The tenant's display name is a courtesy on the report's own title page,
	// not load-bearing: a lookup failure here should not turn an otherwise
	// working export into a 500, so the report just omits it.
	var tenantName string
	if tenant, err := s.db.GetTenant(r.Context(), tenantID); err == nil {
		tenantName = tenant.Name
	}

	now := time.Now().UTC()
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(
		`attachment; filename="compliance-%s.pdf"`, now.Format(time.DateOnly)))

	if err := compliance.PDF(w, frameworks, now, tenantName); err != nil {
		s.log.Error("compliance PDF export failed mid-write", "err", err)
	}
}

// handleComplianceGapsExport writes the remediation list as CSV.
func (s *Server) handleComplianceGapsExport(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if s.compliance == nil {
		writeError(w, r, http.StatusServiceUnavailable, "compliance evaluation is not configured")
		return
	}

	gaps, err := s.compliance.Gaps(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(
		`attachment; filename="compliance-gaps-%s.csv"`, time.Now().UTC().Format(time.DateOnly)))

	if err := compliance.GapsCSV(w, gaps); err != nil {
		s.log.Error("compliance gap export failed mid-write", "err", err)
	}
}

// handleComplianceHistory returns the counts over time.
//
// Counts only, without the stored documents: a year of history is a year of
// full evaluations, and a trend line wants five integers per day.
func (s *Server) handleComplianceHistory(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	history, err := s.db.ComplianceHistory(r.Context(), tenantID, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if history == nil {
		history = []store.ComplianceSnapshot{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"snapshots": history})
}

// handleComplianceSnapshot returns the stored evaluation for one date, or takes
// one for today.
//
// The GET matches the date exactly. An auditor asking for 12 March is told
// there is no record for 12 March rather than handed the 4th's and left to
// notice in a footer.
func (s *Server) handleComplianceSnapshot(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	on, err := time.Parse(time.DateOnly, r.PathValue("date"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "date must be YYYY-MM-DD")
		return
	}

	snapshot, err := s.db.ComplianceSnapshotOn(r.Context(), tenantID, on)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "no compliance snapshot was recorded for that date")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, snapshot)
}

// handleTakeComplianceSnapshot records today's status on demand.
//
// Admin-only and audited. The scheduled worker files one a day; this is for the
// moment before an audit when somebody wants the record to say today rather
// than yesterday. It is a no-op if today already has one, because the archive
// is append-only and a second run must not be able to overwrite the first.
func (s *Server) handleTakeComplianceSnapshot(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.snapshots == nil {
		writeError(w, r, http.StatusServiceUnavailable, "compliance snapshots are not configured")
		return
	}

	taken, err := s.snapshots.Take(r.Context(), p.TenantID, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "compliance.snapshot", "compliance", "", map[string]any{"taken": taken})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"taken": taken,
		"note": map[bool]string{
			true:  "today's status has been recorded",
			false: "today already has a snapshot; the archive is append-only",
		}[taken],
	})
}
