package api

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/patch/held"
	"github.com/dataspace-security/dssone/internal/server/rbac"
)

const heldMaxBytes = 32 << 20

// handleImportHeldPackage admits one file the operator already has. The
// hash and signature are checked before a catalogue row is written.
func (s *Server) handleImportHeldPackage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	if !s.patchConfigured(w, r) {
		return
	}
	file, err := io.ReadAll(http.MaxBytesReader(w, r.Body, heldMaxBytes+1))
	if err != nil {
		writeError(w, r, http.StatusRequestEntityTooLarge, "the package exceeds 32 MB")
		return
	}
	if len(file) > heldMaxBytes {
		writeError(w, r, http.StatusRequestEntityTooLarge, "the package exceeds 32 MB")
		return
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r.Header.Get("X-DSS-Signature")))
	if err != nil || len(sig) == 0 {
		writeError(w, r, http.StatusBadRequest, "a detached signature is required")
		return
	}
	id, err := s.patch.ImportHeld(r.Context(), p.TenantID, patchActor(p.Email),
		r.Header.Get("X-DSS-Key-Id"), r.URL.Query().Get("filename"),
		r.Header.Get("X-DSS-SHA256"), file, sig)
	if err != nil {
		if errors.Is(err, held.ErrHash) || errors.Is(err, held.ErrSignature) || errors.Is(err, held.ErrEmpty) {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"package_id": id,
		"state":      "quarantined",
	})
}
