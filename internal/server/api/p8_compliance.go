package api

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// gaps-p8, GB9: compliance control owners and outside evidence.
//
// Who may do what (the Compliance Center's own rule):
//   - reading owners and the list of documents, downloading one: owner,
//     admin, auditor;
//   - assigning an owner, uploading or deleting a document: owner, admin.
//
// Every write and every download is audited.

func (s *Server) p8ComplianceRoutes() {
	s.mux.Handle("GET /api/v1/compliance/extras", s.authenticated(s.handleComplianceExtras))
	s.mux.Handle("PUT /api/v1/compliance/control-owner", s.authenticated(s.handleSetControlOwner))
	s.mux.Handle("POST /api/v1/compliance/evidence", s.authenticated(s.handleUploadControlEvidence))
	s.mux.Handle("GET /api/v1/compliance/evidence/{id}", s.authenticated(s.handleDownloadControlEvidence))
	s.mux.Handle("DELETE /api/v1/compliance/evidence/{id}", s.authenticated(s.handleDeleteControlEvidence))
}

// EvidenceMaxBytes caps one outside-evidence upload (the database refuses
// anything larger too).
const EvidenceMaxBytes = 10 << 20

// evidenceTypes is the upload allow-list: extension → the media type it is
// stored and served as, and the sniffed types accepted for it.
var evidenceTypes = map[string]struct {
	media   string
	sniffed []string
}{
	".pdf":  {"application/pdf", []string{"application/pdf"}},
	".png":  {"image/png", []string{"image/png"}},
	".jpg":  {"image/jpeg", []string{"image/jpeg"}},
	".jpeg": {"image/jpeg", []string{"image/jpeg"}},
	// Office files are ZIP containers; DetectContentType sees the ZIP.
	".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document", []string{"application/zip"}},
	".xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", []string{"application/zip"}},
	".txt":  {"text/plain", []string{"text/plain"}},
	".csv":  {"text/csv", []string{"text/plain"}},
}

// EvidenceExtensions lists the accepted extensions, for the console.
func evidenceExtensions() []string {
	return []string{".pdf", ".png", ".jpg", ".jpeg", ".docx", ".xlsx", ".txt", ".csv"}
}

// catalogueControl finds a control by framework id and ref.
func catalogueControl(frameworkID, ref string) (compliance.Control, bool) {
	for _, fw := range compliance.Frameworks() {
		if fw.ID != frameworkID {
			continue
		}
		for _, c := range fw.Controls {
			if c.Ref == ref {
				return c, true
			}
		}
	}
	return compliance.Control{}, false
}

// handleComplianceExtras returns control owners and outside-evidence
// documents, for the console to lay beside the live evaluation.
//
// GET /api/v1/compliance/extras
func (s *Server) handleComplianceExtras(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	owners, err := s.db.ListControlOwners(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	docs, err := s.db.ListControlEvidence(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"owners":   owners,
		"evidence": docs,
		"limits": map[string]any{
			"max_bytes":  EvidenceMaxBytes,
			"extensions": evidenceExtensions(),
		},
	})
}

type setControlOwnerRequest struct {
	FrameworkID string  `json:"framework_id"`
	Ref         string  `json:"ref"`
	OwnerID     *string `json:"owner_id"`
}

// handleSetControlOwner assigns or clears a control's owner.
//
// PUT /api/v1/compliance/control-owner {framework_id, ref, owner_id|null}
func (s *Server) handleSetControlOwner(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req setControlOwnerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if _, ok := catalogueControl(req.FrameworkID, req.Ref); !ok {
		writeError(w, r, http.StatusBadRequest, "no such control")
		return
	}
	var owner *uuid.UUID
	if req.OwnerID != nil && *req.OwnerID != "" {
		id, err := uuid.Parse(*req.OwnerID)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "owner_id must be a user id")
			return
		}
		owner = &id
	}
	now, was, err := s.db.SetControlOwner(r.Context(), p.TenantID, req.FrameworkID, req.Ref, owner, p.UserID)
	if errors.Is(err, store.ErrOwnerNotMember) {
		writeError(w, r, http.StatusBadRequest, "the owner must be an active member of this workspace")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ownerOf := func(o *store.ControlOwner) any {
		if o == nil {
			return nil
		}
		return map[string]any{"owner": o.OwnerEmail}
	}
	s.auditChange(r, p, "compliance.owner_set", "compliance_control", req.FrameworkID+":"+req.Ref,
		map[string]any{"framework": req.FrameworkID, "ref": req.Ref}, ownerOf(was), ownerOf(now))
	writeJSON(w, r, http.StatusOK, map[string]any{"owner": now})
}

// cleanFilename keeps a display name safe to store and to put back in a
// Content-Disposition header: the base name only, printable, no quotes.
func cleanFilename(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, `\`, "/"))
	name = strings.Map(func(r rune) rune {
		if r == '"' || r == '/' || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if len([]rune(name)) > 200 {
		name = string([]rune(name)[:200])
	}
	if name == "." || name == ".." {
		return ""
	}
	return name
}

// handleUploadControlEvidence stores one outside-evidence document for a
// control the product cannot check. The body is the file itself.
//
// POST /api/v1/compliance/evidence?framework=&ref=&filename=&note=
func (s *Server) handleUploadControlEvidence(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	frameworkID, ref := q.Get("framework"), q.Get("ref")
	ctl, ok := catalogueControl(frameworkID, ref)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "no such control")
		return
	}
	if len(ctl.Probes) > 0 {
		writeError(w, r, http.StatusBadRequest,
			"this control is checked by the product; outside evidence is for controls it cannot see")
		return
	}
	name := cleanFilename(q.Get("filename"))
	if name == "" {
		writeError(w, r, http.StatusBadRequest, "filename is required")
		return
	}
	note := strings.TrimSpace(q.Get("note"))
	if len([]rune(note)) > 500 {
		writeError(w, r, http.StatusBadRequest, "note is at most 500 characters")
		return
	}
	kind, ok := evidenceTypes[strings.ToLower(filepath.Ext(name))]
	if !ok {
		writeError(w, r, http.StatusUnsupportedMediaType,
			"only PDF, PNG, JPEG, DOCX, XLSX, TXT and CSV files can be uploaded")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, EvidenceMaxBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, r, http.StatusRequestEntityTooLarge,
				fmt.Sprintf("the file is larger than %d MB", EvidenceMaxBytes>>20))
			return
		}
		writeError(w, r, http.StatusBadRequest, "could not read the file")
		return
	}
	if len(body) == 0 {
		writeError(w, r, http.StatusBadRequest, "the file is empty")
		return
	}
	sniffed := http.DetectContentType(body)
	if i := strings.IndexByte(sniffed, ';'); i >= 0 {
		sniffed = sniffed[:i]
	}
	match := false
	for _, t := range kind.sniffed {
		if sniffed == t {
			match = true
		}
	}
	// An OOXML file is a ZIP whose first entry is [Content_Types].xml; a
	// plain ZIP renamed .docx is refused.
	if match && sniffed == "application/zip" && !bytes.Contains(body[:min(len(body), 2048)], []byte("[Content_Types].xml")) {
		match = false
	}
	if !match {
		writeError(w, r, http.StatusUnsupportedMediaType,
			"the file's content does not match its extension")
		return
	}
	doc, err := s.db.AddControlEvidence(r.Context(), p.TenantID, store.ControlEvidence{
		FrameworkID: frameworkID, ControlRef: ref, Filename: name, ContentType: kind.media,
		Note: note, Content: body,
	}, p.UserID)
	if quotaRefusal(w, r, err) {
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditChange(r, p, "compliance.evidence_upload", "compliance_control", frameworkID+":"+ref,
		map[string]any{"framework": frameworkID, "ref": ref, "evidence": doc.ID.String()},
		nil, map[string]any{"filename": doc.Filename, "size_bytes": doc.SizeBytes, "sha256": doc.SHA256Hex})
	writeJSON(w, r, http.StatusCreated, doc)
}

func (s *Server) handleDownloadControlEvidence(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	doc, err := s.db.GetControlEvidence(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "compliance.evidence_download", "compliance_control", doc.FrameworkID+":"+doc.ControlRef,
		map[string]any{"evidence": doc.ID.String(), "filename": doc.Filename})
	w.Header().Set("Content-Type", doc.ContentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, doc.Filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Content-SHA256", doc.SHA256Hex)
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write(doc.Content)
}

func (s *Server) handleDeleteControlEvidence(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	doc, err := s.db.DeleteControlEvidence(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrHoldBlocksDeletion) {
		writeError(w, r, http.StatusConflict,
			"A legal hold is in force, so outside evidence can't be deleted until it is released.")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditChange(r, p, "compliance.evidence_delete", "compliance_control", doc.FrameworkID+":"+doc.ControlRef,
		map[string]any{"framework": doc.FrameworkID, "ref": doc.ControlRef, "evidence": doc.ID.String()},
		map[string]any{"filename": doc.Filename, "size_bytes": doc.SizeBytes, "sha256": doc.SHA256Hex}, nil)
	w.WriteHeader(http.StatusNoContent)
}
