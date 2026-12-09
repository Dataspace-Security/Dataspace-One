package api

// Rollout: the per-move history, per-device detail of a rollout, and the
// per-ring gate settings (gaps GA27, GA28, GA29).

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/rollout"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

type rolloutHistoryResponse struct {
	Moves []rolloutMoveView `json:"moves"`
	Total int               `json:"total"`
	Limit int               `json:"limit"`
	// Offset is where this page starts in the newest-first list.
	Offset int `json:"offset"`
}

type rolloutMoveView struct {
	store.RolloutMove
	ToRingName   string `json:"to_ring_name"`
	FromRingName string `json:"from_ring_name,omitempty"`
}

// handleRolloutHistory lists every rollout move, newest first.
//
// GET /api/v1/rollouts/history?limit=25&offset=0
//
// Every role, like GET /api/v1/rollouts: an auditor reads the history of
// every move as much as anyone.
func (s *Server) handleRolloutHistory(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	limit, offset := 25, 0
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			writeError(w, r, http.StatusBadRequest, "limit must be 1 to 200")
			return
		}
		limit = n
	}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			writeError(w, r, http.StatusBadRequest, "offset must be 0 or more")
			return
		}
		offset = n
	}
	moves, total, err := s.db.RolloutMoves(r.Context(), tenantID, limit, offset)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := rolloutHistoryResponse{Moves: make([]rolloutMoveView, 0, len(moves)), Total: total, Limit: limit, Offset: offset}
	for _, m := range moves {
		v := rolloutMoveView{RolloutMove: m, ToRingName: rollout.RingName(m.ToRing)}
		if m.FromRing != nil {
			v.FromRingName = rollout.RingName(*m.FromRing)
		}
		out.Moves = append(out.Moves, v)
	}
	writeJSON(w, r, http.StatusOK, out)
}

type ringDetail struct {
	Ring     int16  `json:"ring"`
	Name     string `json:"name"`
	Devices  int    `json:"devices"`
	OnBundle int    `json:"on_bundle"`
	// Loaded is devices on the bundle that refused nothing it carries.
	Loaded int `json:"loaded"`
	// EventsSincePublish is events the ring's devices reported on the
	// bundle since the rollout started.
	EventsSincePublish int `json:"events_since_publish"`
}

type rolloutDevicesResponse struct {
	RolloutID     uuid.UUID             `json:"rollout_id"`
	BundleVersion int64                 `json:"bundle_version"`
	Rings         []ringDetail          `json:"rings"`
	Devices       []store.RolloutDevice `json:"devices"`
}

// handleRolloutDevices is one rollout seen device by device.
//
// GET /api/v1/rollouts/{id}/devices
//
// Every device in the rollout's scope: its ring, the bundle it runs and for
// how long, whether the bundle loaded without refusing anything, and events
// since publish -- plus the same summed per ring. Every role.
func (s *Server) handleRolloutDevices(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rollout id")
		return
	}
	ro, err := s.db.RolloutByID(r.Context(), tenantID, id)
	if errors.Is(err, store.ErrNoRollout) {
		writeError(w, r, http.StatusNotFound, "no such rollout")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	devices, err := s.db.RolloutDevices(r.Context(), tenantID, ro)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rings := make([]ringDetail, store.MaxRing+1)
	for i := range rings {
		rings[i] = ringDetail{Ring: int16(i), Name: rollout.RingName(int16(i))}
	}
	for _, d := range devices {
		if d.Ring < 0 || int(d.Ring) >= len(rings) {
			continue
		}
		rd := &rings[d.Ring]
		rd.Devices++
		if d.OnVersion {
			rd.OnBundle++
		}
		if d.PoliciesLoaded {
			rd.Loaded++
		}
		rd.EventsSincePublish += d.EventsSincePublish
	}
	writeJSON(w, r, http.StatusOK, rolloutDevicesResponse{
		RolloutID: ro.ID, BundleVersion: ro.BundleVersion, Rings: rings, Devices: devices,
	})
}

type ringGateView struct {
	store.RingGate
	Name string `json:"name"`
	// NextName is the ring the gate lets the rollout into.
	NextName string `json:"next_name"`
}

type ringGatesResponse struct {
	Gates []ringGateView `json:"gates"`
	// DefaultSoakSeconds is the built-in soak a gate can only lengthen.
	DefaultSoakSeconds int `json:"default_soak_seconds"`
	// CanEdit is whether the caller holds rollout.manage.
	CanEdit bool `json:"can_edit"`
}

func gateViews(gates []store.RingGate) []ringGateView {
	out := make([]ringGateView, 0, len(gates))
	for _, g := range gates {
		out = append(out, ringGateView{RingGate: g, Name: rollout.RingName(g.Ring), NextName: rollout.RingName(g.Ring + 1)})
	}
	return out
}

// handleRingGates reads the gate after every ring.
//
// GET /api/v1/rollouts/gates
func (s *Server) handleRingGates(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	gates, err := s.db.RingGates(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := ringGatesResponse{Gates: gateViews(gates), DefaultSoakSeconds: int(rollout.Soak.Seconds())}
	if set, _, err := s.effectivePermissions(r.Context(), p); err == nil {
		out.CanEdit = set.Has(rbac.RolloutManage)
	}
	writeJSON(w, r, http.StatusOK, out)
}

// handleSetRingGate sets the gate after one ring.
//
// PUT /api/v1/rollouts/gates/{ring}  {"mode": "auto"|"manual", "soak_seconds": 86400|null}
//
// The same permission as promoting and setting the promotion window
// (rollout.manage), and audited. A gate can only make a ring more careful:
// "manual" makes it wait for a person, and a soak can only be longer than
// the built-in 30 minutes; every promotion safety check still runs
// (internal/server/rollout/gates.go).
func (s *Server) handleSetRingGate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.RolloutManage)
	if !ok {
		return
	}
	ring, err := strconv.Atoi(r.PathValue("ring"))
	if err != nil || ring < 0 || ring >= store.MaxRing {
		writeError(w, r, http.StatusBadRequest, "ring must be 0 (pilot) to 3 (broad); the general ring has no gate after it")
		return
	}
	var req struct {
		Mode        string `json:"mode"`
		SoakSeconds *int   `json:"soak_seconds"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Mode != store.GateAuto && req.Mode != store.GateManual {
		writeError(w, r, http.StatusBadRequest, "mode must be auto or manual")
		return
	}
	if req.SoakSeconds != nil && (*req.SoakSeconds < store.MinGateSoakSeconds || *req.SoakSeconds > store.MaxGateSoakSeconds) {
		writeError(w, r, http.StatusBadRequest,
			"soak_seconds must be from 1800 (30 minutes, the built-in soak) to 1209600 (14 days); a gate can lengthen a soak, never shorten it")
		return
	}
	before, err := s.db.RingGateFor(r.Context(), p.TenantID, int16(ring)) // #nosec G109 -- ring checked to be within 0..MaxRing above
	if err != nil {
		s.fail(w, r, err)
		return
	}
	g := store.RingGate{Ring: int16(ring), Mode: req.Mode, SoakSeconds: req.SoakSeconds} // #nosec G109 -- ring checked to be within 0..MaxRing above
	if err := s.db.SetRingGate(r.Context(), p.TenantID, g, &p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	detail := map[string]any{
		"ring": ring, "ring_name": rollout.RingName(int16(ring)), // #nosec G109 -- ring checked to be within 0..MaxRing above
		"mode": req.Mode, "soak_seconds": req.SoakSeconds,
		"before_mode": before.Mode, "before_soak_seconds": before.SoakSeconds,
	}
	s.auditOn(r, p, "rollout.gate", "tenant", p.TenantID.String(), detail)

	gates, err := s.db.RingGates(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, ringGatesResponse{Gates: gateViews(gates),
		DefaultSoakSeconds: int(rollout.Soak.Seconds()), CanEdit: true})
}
