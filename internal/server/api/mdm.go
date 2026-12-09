package api

import (
	"encoding/json"
	"errors"
	"github.com/dataspace-security/dssone/internal/server/discovery"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/mdm"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

type mdmPut struct {
	Kind    string `json:"kind"`
	BaseURL string `json:"base_url"`
	Token   string `json:"token"`
}

func (s *Server) handleGetMDM(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	conn, _, err := s.db.MDMConnection(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoMDM) {
		writeJSON(w, r, http.StatusOK, map[string]any{"connected": false, "line": mdm.Line("", false, "", "", nil, false, false)})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "connection": conn})
}

func (s *Server) handlePutMDM(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "mdm.put", nil, nil, "connect an MDM for a posture read") {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	var in mdmPut
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Kind = strings.TrimSpace(in.Kind)
	in.Token = strings.TrimSpace(in.Token)
	if in.Token == "" || len(in.Token) > 4000 {
		writeError(w, r, http.StatusBadRequest, "a read token is required")
		return
	}
	base := ""
	switch in.Kind {
	case "intune":
		base = "https://graph.microsoft.com"
	case "jamf":
		readURL, err := mdm.JamfReadURL(in.BaseURL)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if err := mdm.ReadOnlyURL(readURL); err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		base = strings.TrimRight(strings.TrimSpace(in.BaseURL), "/")
	default:
		writeError(w, r, http.StatusBadRequest, "kind must be intune or jamf")
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(in.Token))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	at := time.Now().UTC()
	if err := s.db.PutMDMConnection(r.Context(), p.TenantID, in.Kind, base, sealed, at); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mdm.connected", "mdm", p.TenantID.String(), map[string]any{"kind": in.Kind, "base_url": base})
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": true, "kind": in.Kind})
}

func (s *Server) handleDeleteMDM(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "mdm.delete", nil, nil, "disconnect MDM") {
		return
	}
	if err := s.db.DeleteMDMConnection(r.Context(), p.TenantID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "mdm.disconnected", "mdm", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"connected": false})
}

func (s *Server) handleReadMDM(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	conn, sealed, err := s.db.MDMConnection(r.Context(), p.TenantID)
	if errors.Is(err, store.ErrNoMDM) {
		writeError(w, r, http.StatusConflict, "MDM is not connected")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	token, err := s.sealer.Open(r.Context(), sealed)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rawURL := mdm.IntuneReadURL()
	if conn.Kind == "jamf" {
		rawURL, err = mdm.JamfReadURL(conn.BaseURL)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
	}
	body, err := (&mdm.Client{}).Get(r.Context(), rawURL, string(token))
	if err != nil {
		_ = s.db.NoteMDMRead(r.Context(), p.TenantID, time.Time{}, 0, err.Error())
		writeError(w, r, http.StatusBadGateway, "the MDM read failed")
		return
	}
	var postures []mdm.Posture
	if conn.Kind == "jamf" {
		postures, err = mdm.ParseJamf(body)
	} else {
		postures, err = mdm.ParseIntune(body)
	}
	if err != nil {
		_ = s.db.NoteMDMRead(r.Context(), p.TenantID, time.Time{}, 0, err.Error())
		writeError(w, r, http.StatusBadGateway, err.Error())
		return
	}
	hosts, err := s.db.DeviceHostnames(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var matches []store.MDMMatch
	var unmanaged []store.MDMUnmanaged
	for _, post := range postures {
		key := strings.ToLower(strings.TrimSpace(post.Hostname))
		ids := hosts[key]
		if len(ids) == 0 {
			if key != "" {
				unmanaged = append(unmanaged, store.MDMUnmanaged{
					Hostname: key, State: post.State, OSVersion: post.OSVersion, Encrypted: post.Encrypted,
				})
			}
			continue
		}
		for _, id := range ids {
			matches = append(matches, store.MDMMatch{
				DeviceID: id, State: post.State, OSVersion: post.OSVersion, Encrypted: post.Encrypted,
			})
		}
	}
	at := time.Now().UTC()
	if err := s.db.ReplaceMDMPosture(r.Context(), p.TenantID, at, matches); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.ReplaceMDMUnmanaged(r.Context(), p.TenantID, at, unmanaged); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.NoteMDMRead(r.Context(), p.TenantID, at, len(postures), ""); err != nil {
		s.fail(w, r, err)
		return
	}
	// PRD 33: every host the MDM named joins the estate, matched or not, so
	// the coverage figures count the MDM's machines once with the others.
	found := make([]discovery.Asset, 0, len(postures))
	for _, post := range postures {
		found = append(found, discovery.Asset{Hostname: post.Hostname, OS: post.OSVersion})
	}
	s.recordDiscovered(r, p.TenantID, conn.Kind, found, true)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"read": len(postures), "matched": len(matches), "unmanaged": len(unmanaged),
	})
}

func (s *Server) handleListMDMUnmanaged(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	rows, err := s.db.ListMDMUnmanaged(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.MDMUnmanaged{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"devices": rows})
}

func (s *Server) handleDeviceMDM(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	conn, _, err := s.db.MDMConnection(r.Context(), tenantID)
	if errors.Is(err, store.ErrNoMDM) {
		writeJSON(w, r, http.StatusOK, map[string]any{
			"connected": false,
			"line":      mdm.Line("", false, "", "", nil, false, false),
		})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	posture, perr := s.db.MDMPostureForDevice(r.Context(), tenantID, deviceID)
	if perr != nil && !errors.Is(perr, store.ErrNoMDM) {
		s.fail(w, r, perr)
		return
	}
	matched := perr == nil
	read := conn.LastReadAt != nil
	var enc *bool
	state, osVersion := "", ""
	if matched {
		state, osVersion, enc = posture.State, posture.OSVersion, posture.Encrypted
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"connected":  true,
		"kind":       conn.Kind,
		"matched":    matched,
		"state":      state,
		"os_version": osVersion,
		"line":       mdm.Line(conn.Kind, true, state, osVersion, enc, read, matched),
	})
}
