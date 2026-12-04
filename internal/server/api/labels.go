package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

// labelNameRE matches the migration's own tenant_labels_name_check
// constraint -- validated here too so a bad name is a 400 with a reason,
// not a 500 from a constraint violation the caller cannot see the text of.
var labelNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 _-]{1,62}$`)

// tenantLabelsAsDetection translates store.TenantLabel rows into the shape
// detection.ParseLabelNameIn checks against -- name and rank, nothing else
// either package needs to know about the other for.
func tenantLabelsAsDetection(rows []store.TenantLabel) []detection.Label {
	out := make([]detection.Label, len(rows))
	for i, r := range rows {
		out[i] = detection.Label{Name: r.Name, Rank: r.Rank}
	}
	return out
}

// maxTenantLabelRank bounds a custom label's rank. Not a hard requirement of
// anything the policy evaluator does -- Rank is just an int it compares --
// but an unbounded value is a typo (4000 meant for "400") with no error to
// catch it, and the four built-ins only ever span 0-3.
const maxTenantLabelRank = 1000

type putLabelRequest struct {
	Name string `json:"name"`
	Rank int    `json:"rank"`
}

// handlePutLabel creates or replaces one of a tenant's own custom labels.
//
// Admin-gated: this reshapes the hierarchy every future label-floor set and
// every policy condition naming a label by this name reads against, the
// same bar dataset and fingerprint configuration already clears for the
// same reason -- it changes what the fleet treats as sensitive, not what
// one person investigates.
func (s *Server) handlePutLabel(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	var req putLabelRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	name := strings.TrimSpace(req.Name)
	if !labelNameRE.MatchString(name) {
		writeError(w, r, http.StatusBadRequest,
			"name must start with a letter and contain only letters, digits, spaces, hyphens, or underscores, 2-63 characters")
		return
	}
	// A custom label that shadowed a built-in name would make
	// ParseLabelNameIn's "custom checked first" order matter in a way
	// nobody configuring it would expect -- refused here rather than left
	// as an edge case for that function to resolve.
	if _, builtIn := detection.ParseLabelName(name); builtIn {
		writeError(w, r, http.StatusBadRequest,
			"name collides with a built-in label (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, HIGHLY_RESTRICTED)")
		return
	}
	if req.Rank < 0 || req.Rank > maxTenantLabelRank {
		writeError(w, r, http.StatusBadRequest, "rank must be between 0 and 1000")
		return
	}

	label, err := s.db.PutTenantLabel(r.Context(), store.TenantLabel{
		TenantID: p.TenantID, Name: name, Rank: req.Rank, CreatedBy: &p.UserID,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "label.put", "label", label.Name, map[string]any{"rank": label.Rank})
	writeJSON(w, r, http.StatusOK, label)
}

// handleListLabels returns a tenant's custom label hierarchy. Open to every
// role, the same as handleListFingerprints: reading what the hierarchy is
// is not a fleet-changing action, only writing it is.
func (s *Server) handleListLabels(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	labels, err := s.db.ListTenantLabels(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"labels": labels})
}

// handleDeleteLabel removes one of a tenant's custom labels.
//
// A file already floored with it keeps its existing classification; only a
// future label-floor set or policy evaluation stops recognising the name --
// the same "removing a reference stops future use, it does not rewrite
// history" behaviour handleDeleteFingerprint and handleDeleteDataset
// already follow.
func (s *Server) handleDeleteLabel(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	name := r.PathValue("name")
	if err := s.db.DeleteTenantLabel(r.Context(), p.TenantID, name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such label")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "label.delete", "label", name, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": name})
}

var vendorLabelRanks = map[string]bool{
	"PUBLIC": true, "INTERNAL": true, "CONFIDENTIAL": true,
	"RESTRICTED": true, "HIGHLY_RESTRICTED": true,
}

type putVendorLabelRequest struct {
	Vendor        string `json:"vendor"`
	VendorLabelID string `json:"vendor_label_id"`
	RankName      string `json:"rank_name"`
}

func (s *Server) handleListLabelVendorMaps(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rows, err := s.db.ListLabelVendorMaps(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.LabelVendorMap{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"maps": rows})
}

func (s *Server) handlePutLabelVendorMap(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req putVendorLabelRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	vendor := strings.ToLower(strings.TrimSpace(req.Vendor))
	if vendor != "purview" && vendor != "workspace" {
		writeError(w, r, http.StatusBadRequest, "vendor must be purview or workspace")
		return
	}
	id := strings.TrimSpace(req.VendorLabelID)
	if id == "" || len(id) > 200 {
		writeError(w, r, http.StatusBadRequest, "vendor_label_id is required (at most 200 characters)")
		return
	}
	rank := strings.ToUpper(strings.TrimSpace(req.RankName))
	if !vendorLabelRanks[rank] {
		writeError(w, r, http.StatusBadRequest, "rank_name must be a built-in label rank")
		return
	}
	row := store.LabelVendorMap{Vendor: vendor, VendorLabelID: id, RankName: rank}
	if err := s.db.PutLabelVendorMap(r.Context(), p.TenantID, row); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "label.vendor_map.put", "label_vendor", vendor+":"+id, map[string]any{"rank": rank})
	writeJSON(w, r, http.StatusOK, row)
}

func (s *Server) handleDeleteLabelVendorMap(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	vendor := r.PathValue("vendor")
	id := r.PathValue("id")
	if err := s.db.DeleteLabelVendorMap(r.Context(), p.TenantID, vendor, id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "label.vendor_map.delete", "label_vendor", vendor+":"+id, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}
