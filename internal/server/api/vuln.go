package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"log/slog"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

const maxVulnRecords = 2000

var vulnCVE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

type vulnImport struct {
	Source  string                `json:"source"`
	Records []protocol.VulnRecord `json:"records"`
}

func (s *Server) handleVulnCatalogue(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	meta, _, _, err := s.db.VulnCatalogue(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoVulnCatalogue) {
		writeJSON(w, r, http.StatusOK, store.VulnCatalogueMeta{})
		return
	}
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, r, http.StatusOK, meta)
}

func (s *Server) handleVulnFindings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.VulnFindings(r.Context(), tenantID, 500)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "internal error")
		return
	}
	if list == nil {
		list = []store.VulnFinding{}
	}
	imported, err := s.db.KEVImported(r.Context(), tenantID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"findings": list, "kev_imported": imported})
}

func (s *Server) handleImportVulnCatalogue(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner", "admin")
	if !ok {
		return
	}
	if s.bundles == nil {
		writeError(w, r, http.StatusServiceUnavailable, "signing is not configured")
		return
	}
	var in vulnImport
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Source = strings.TrimSpace(in.Source)
	if in.Source == "" || len(in.Source) > 200 {
		writeError(w, r, http.StatusBadRequest, "source required")
		return
	}
	if len(in.Records) > maxVulnRecords {
		writeError(w, r, http.StatusBadRequest, "too many records")
		return
	}
	for i := range in.Records {
		in.Records[i].Product = strings.TrimSpace(in.Records[i].Product)
		in.Records[i].Version = strings.TrimSpace(in.Records[i].Version)
		in.Records[i].CVE = strings.ToUpper(strings.TrimSpace(in.Records[i].CVE))
		in.Records[i].Title = strings.TrimSpace(in.Records[i].Title)
		if in.Records[i].Product == "" || in.Records[i].Version == "" || !vulnCVE.MatchString(in.Records[i].CVE) {
			writeError(w, r, http.StatusBadRequest, "each record needs a product, a version and a CVE id")
			return
		}
	}
	at := time.Now().UTC()
	cat := protocol.VulnCatalogue{
		Source: in.Source, ImportedAt: at.Format(time.RFC3339), Records: in.Records,
	}
	payload, err := json.Marshal(cat)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "internal error")
		return
	}
	sig, err := s.bundles.SignPayload(r.Context(), p.TenantID, payload)
	if err != nil {
		slog.Error("sign vulnerability catalogue", "err", err)
		writeError(w, r, http.StatusInternalServerError, "internal error")
		return
	}
	meta := store.VulnCatalogueMeta{Source: in.Source, ImportedAt: at, RecordCount: len(in.Records)}
	if err := s.db.PutVulnCatalogue(r.Context(), p.TenantID, meta, payload, sig); err != nil {
		slog.Error("store vulnerability catalogue", "err", err)
		writeError(w, r, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditOn(r, p, "vuln.catalogue.imported", "vuln_catalogue", p.TenantID.String(), map[string]any{
		"source": in.Source, "record_count": len(in.Records),
	})
	writeJSON(w, r, http.StatusOK, meta)
}
