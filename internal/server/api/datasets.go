package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/dataset"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

// handleUploadDataset builds an exact-match index from a CSV.
//
// The body is streamed into the index builder and discarded. It is never
// written to disk, never held whole in memory, and never logged -- see the
// dataset package comment. Nothing in this handler retains a row, and the
// response is counts only.
//
// Admin-only: an index decides what the fleet treats as the tenant's own data,
// and the upload is the tenant handing us their customer list.
func (s *Server) handleUploadDataset(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.datasets == nil {
		writeError(w, r, http.StatusServiceUnavailable, "exact data matching is not configured")
		return
	}
	if !s.requireFeature(w, r, p, billing.FeatureEDM) {
		return
	}

	name := r.URL.Query().Get("name")
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))

	summary, err := s.datasets.Build(r.Context(), p.TenantID, name, rows,
		http.MaxBytesReader(w, r.Body, dataset.MaxUploadBytes), &p.UserID)
	switch {
	case errors.Is(err, dataset.ErrBadName),
		errors.Is(err, dataset.ErrNoHeader),
		errors.Is(err, dataset.ErrHeaderLooksLikeData),
		errors.Is(err, dataset.ErrNoRows),
		errors.Is(err, dataset.ErrTooManyRows):
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		// Deliberately not wrapping the error into the response. An error from
		// the CSV reader can quote the row it failed on, and that row is the
		// tenant's customer data -- it must not reach a response body, and
		// s.fail keeps it out of the log too.
		s.fail(w, r, err)
		return
	}

	// Counts, never content.
	s.auditOn(r, p, "dataset.upload", "dataset", summary.Name, map[string]any{
		"rows": summary.Rows, "indexed": summary.Indexed, "fields": summary.Fields,
	})
	writeJSON(w, r, http.StatusCreated, summary)
}

type datasetSummary struct {
	store.Dataset
	SizeBytes int `json:"size_bytes"`
}

func (s *Server) handleListDatasets(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	stored, err := s.db.ListDatasets(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The catalogue names the tenant's own PII indexes, so a workspace without
	// exact-data-matching that has no indexes has nothing here to enumerate:
	// a 402 is what the console's PlanNotice(feature=edm) anticipates. A
	// downgraded workspace keeps its indexes until an owner deletes them, so
	// a non-empty catalogue stays readable -- listing is how the owner sees
	// what still has to go. Uploads and new policies stay behind the gate.
	if !s.planAllows(r.Context(), p.TenantID, billing.FeatureEDM) && len(stored) == 0 {
		writePlanRequired(w, r, billing.FeatureEDM)
		return
	}

	out := make([]datasetSummary, 0, len(stored))
	for _, d := range stored {
		out = append(out, datasetSummary{Dataset: d, SizeBytes: d.SizeBytes()})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"datasets": out})
}

// handleDeleteDataset removes an index.
//
// Refused while an enabled policy matches on it (enabledPoliciesUsing): that
// policy would keep shipping and never fire. A disabled policy naming it does
// not hold the delete up, and enabling one later re-checks its references.
func (s *Server) handleDeleteDataset(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	name := r.PathValue("name")
	using, err := s.enabledPoliciesUsing(r.Context(), p.TenantID, name, "")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(using) > 0 {
		writeError(w, r, http.StatusConflict, inUseMessage("dataset", name, using))
		return
	}
	if err := s.db.DeleteDataset(r.Context(), p.TenantID, name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "dataset.delete", "dataset", name, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": name})
}
