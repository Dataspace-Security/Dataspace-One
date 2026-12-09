package api

import (
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/filecrypt"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Encrypt verdict, the console side: listing and rotating the workspace's
// file keys, and an owner's recovery of an encrypted file. Key material
// never leaves the server here; recovery returns the opened file only.

const maxRecoveryBytes = 1 << 30

func (s *Server) fileKeyOwner(w http.ResponseWriter, r *http.Request, action string) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return p, false
	}
	if p.Role != "owner" || p.Partner || p.ServiceAccountTokenID != uuid.Nil {
		writeError(w, r, http.StatusForbidden, "only the workspace owner can do this")
		return p, false
	}
	if !s.itops.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "file encryption needs a key encryption key on this server")
		return p, false
	}
	if action != "" && !s.requireStepUp(w, r, p, action) {
		return p, false
	}
	return p, true
}

func (s *Server) handleListFileKeys(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	rows, err := s.db.FileKeys(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for i, k := range rows {
		out = append(out, map[string]any{"id": k.ID, "created_at": k.CreatedAt, "created_by": k.CreatedBy, "current": i == 0})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"keys": out})
}

func (s *Server) handleRotateFileKey(w http.ResponseWriter, r *http.Request) {
	p, ok := s.fileKeyOwner(w, r, "files.key_rotate")
	if !ok {
		return
	}
	id, err := s.itops.RotateFileKey(r.Context(), p.TenantID, p.Email)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "file_key.rotate", "file_key", id, nil)
	writeJSON(w, r, http.StatusCreated, map[string]any{"id": id})
}

// handleRecoverFile opens an encrypted file for the owner: multipart with
// "reason" then "file". The plaintext is written to a private temporary file
// first and sent only once it has authenticated completely.
func (s *Server) handleRecoverFile(w http.ResponseWriter, r *http.Request) {
	p, ok := s.fileKeyOwner(w, r, "files.decrypt")
	if !ok {
		return
	}
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" || params["boundary"] == "" {
		writeError(w, r, http.StatusUnsupportedMediaType, "send multipart/form-data with a reason and the file")
		return
	}
	mr := multipart.NewReader(http.MaxBytesReader(w, r.Body, maxRecoveryBytes+1<<20), params["boundary"])
	var reason string
	var part *multipart.Part
	for {
		pt, err := mr.NextPart()
		if err != nil {
			break
		}
		if pt.FormName() == "reason" {
			b, _ := io.ReadAll(io.LimitReader(pt, 600))
			reason = strings.TrimSpace(string(b))
			continue
		}
		if pt.FormName() == "file" {
			part = pt
			break
		}
	}
	if reason == "" || len(reason) > 500 {
		writeError(w, r, http.StatusBadRequest, "a reason is required (at most 500 characters), before the file")
		return
	}
	if part == nil {
		writeError(w, r, http.StatusBadRequest, "no file was sent")
		return
	}
	keys, err := s.itops.FileKeys(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ring := filecrypt.Keys{}
	for _, k := range keys {
		ring[k.ID] = k.Key
	}
	tmp, err := os.CreateTemp("", "dssone-recover-*")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h, derr := filecrypt.Decrypt(tmp, part, ring)
	detail := map[string]any{"reason": reason, "name": h.Name, "key_id": h.KeyID, "sha256": h.SHA256, "size": h.Size}
	switch {
	case errors.Is(derr, filecrypt.ErrNotEncrypted):
		writeError(w, r, http.StatusBadRequest, "this is not a DSS ONE encrypted file")
		return
	case errors.Is(derr, filecrypt.ErrUnknownKey):
		s.auditOn(r, p, "file.decrypt_refused", "file", h.Name, detail)
		writeError(w, r, http.StatusConflict, "this file was not encrypted by this workspace")
		return
	case derr != nil:
		s.auditOn(r, p, "file.decrypt_refused", "file", h.Name, detail)
		writeError(w, r, http.StatusUnprocessableEntity, "the file is damaged or was altered, so it was not opened")
		return
	}
	s.auditOn(r, p, "file.decrypt", "file", h.Name, detail)
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		s.fail(w, r, err)
		return
	}
	name := filepath.Base(h.Name)
	if name == "" || name == "." || name == "/" {
		name = "recovered"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, tmp)
}
