package api

import (
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/avexclusions"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Antivirus and EDR exclusions (Rule 22): the published list of what another
// security product should exclude so it and DSS One coexist.
//
//	GET /api/v1/agent/av-exclusions          every OS's list, with each product's shape
//	GET /api/v1/agent/av-exclusions/{file}   windows|macos|linux .json or .md, as a download
//
// Any signed-in member may read it: it names install paths, nothing about the
// workspace.
func (s *Server) handleAVExclusions(w http.ResponseWriter, r *http.Request) {
	if _, err := tenancy.FromContext(r.Context()); err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"version": avexclusions.Version, "lists": avexclusions.All(),
	})
}

func (s *Server) handleAVExclusionsFile(w http.ResponseWriter, r *http.Request) {
	if _, err := tenancy.FromContext(r.Context()); err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	name := r.PathValue("file")
	stem, ext, ok := strings.Cut(name, ".")
	osName := map[string]string{"windows": avexclusions.Windows, "macos": avexclusions.MacOS, "linux": avexclusions.Linux}[stem]
	if !ok || osName == "" || (ext != "json" && ext != "md") {
		writeError(w, r, http.StatusNotFound, "no such exclusion list")
		return
	}
	var body []byte
	if ext == "json" {
		b, err := avexclusions.JSON(osName)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		body = b
		w.Header().Set("Content-Type", "application/json")
	} else {
		body = []byte(avexclusions.Markdown(osName))
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="dssone-av-exclusions-`+stem+`.`+ext+`"`)
	_, _ = w.Write(body)
}
