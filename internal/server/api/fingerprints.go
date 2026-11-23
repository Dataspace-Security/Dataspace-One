package api

import (
	"errors"
	"net/http"

	fingerprintsvc "github.com/dataspace-security/dssone/internal/server/fingerprint"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

// handleUploadFingerprint builds a document fingerprint from an upload.
//
// The body is read once, shingled into the index builder, and discarded --
// see internal/fingerprint's own package comment. Nothing in this handler
// retains the document's text, and the response is counts only.
//
// Admin-only: a fingerprint decides what the fleet treats as one of the
// tenant's own known-sensitive documents, the same reasoning dataset upload
// follows for a customer list.
func (s *Server) handleUploadFingerprint(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.fingerprints == nil {
		writeError(w, r, http.StatusServiceUnavailable, "document fingerprinting is not configured")
		return
	}

	name := r.URL.Query().Get("name")

	summary, err := s.fingerprints.Build(r.Context(), p.TenantID, name,
		http.MaxBytesReader(w, r.Body, fingerprintsvc.MaxUploadBytes), &p.UserID)
	switch {
	case errors.Is(err, fingerprintsvc.ErrBadName),
		errors.Is(err, fingerprintsvc.ErrEmpty),
		errors.Is(err, fingerprintsvc.ErrTooShort),
		errors.Is(err, fingerprintsvc.ErrEncrypted):
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		// Not wrapping the error into the response, the same discipline
		// handleUploadDataset follows: an error from a malformed upload must
		// not become a channel back to the tenant's own document text.
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "fingerprint.upload", "fingerprint", summary.Name, map[string]any{
		"shingles": summary.Shingles,
	})
	writeJSON(w, r, http.StatusCreated, summary)
}

type fingerprintSummary struct {
	store.Fingerprint
	SizeBytes int `json:"size_bytes"`
}

func (s *Server) handleListFingerprints(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	stored, err := s.db.ListFingerprints(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	out := make([]fingerprintSummary, 0, len(stored))
	for _, f := range stored {
		out = append(out, fingerprintSummary{Fingerprint: f, SizeBytes: f.SizeBytes()})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"fingerprints": out})
}

// handleDeleteFingerprint removes a fingerprint.
//
// A file that matched it keeps its existing label; only future scans stop
// raising one for this name, the same "removing a reference stops future
// matches, it does not rewrite history" behaviour handleDeleteDataset
// follows.
func (s *Server) handleDeleteFingerprint(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	name := r.PathValue("name")
	using, err := s.enabledPoliciesUsing(r.Context(), p.TenantID, "", name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(using) > 0 {
		writeError(w, r, http.StatusConflict, inUseMessage("fingerprint", name, using))
		return
	}
	if err := s.db.DeleteFingerprint(r.Context(), p.TenantID, name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "fingerprint.delete", "fingerprint", name, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": name})
}
