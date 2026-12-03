package api

import (
	"encoding/json"
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/screen"
)

func (s *Server) handleScreenSample(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminOr403(w, r); !ok {
		return
	}
	var in struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, screen.MaxBytes+4096)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	out, err := screen.Sample(in.Text)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}
