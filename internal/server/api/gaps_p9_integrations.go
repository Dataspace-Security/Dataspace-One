package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/ticketing"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Integration detail (GC8).
//
//	GET  /api/v1/siem/delivery?days=7      any role that can read /siem: hourly deliveries per destination
//	POST /api/v1/siem/test-all             admin: one test event to every enabled destination
//	PUT  /api/v1/ticketing/{name}/options  admin; turning real names ON is the owner's alone;
//	                                       an integration change under GC6's two-person gate

type siemDeliveryResponse struct {
	Since time.Time                `json:"since"`
	Hours []store.SIEMDeliveryHour `json:"hours"`
	// DelayThresholdSeconds is what "delayed" means: delivered more than
	// this long after the server received the event.
	DelayThresholdSeconds int `json:"delay_threshold_seconds"`
}

func (s *Server) handleSIEMDelivery(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	days := 7
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 30 {
			writeError(w, r, http.StatusBadRequest, "days must be 1-30")
			return
		}
		days = n
	}
	since := time.Now().UTC().Truncate(time.Hour).Add(-time.Duration(days)*24*time.Hour + time.Hour)
	hours, err := s.db.SIEMDeliverySince(r.Context(), tenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, siemDeliveryResponse{
		Since: since, Hours: hours, DelayThresholdSeconds: int(store.SIEMDelayThreshold / time.Second),
	})
}

type siemTestAllResult struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

func (s *Server) handleTestAllSIEM(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if !s.requireFeature(w, r, p, billing.FeatureSIEM) {
		return
	}
	dests, err := s.db.ListSIEMDestinations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	results := []siemTestAllResult{}
	for _, d := range dests {
		if !d.Enabled {
			continue
		}
		stored, err := s.siemByName(r, p.TenantID, d.Name)
		if err != nil {
			results = append(results, siemTestAllResult{Name: d.Name, Error: "could not be read"})
			continue
		}
		sendErr, badConfig, internal := s.sendSIEMTest(r, p, stored)
		switch {
		case internal != nil:
			s.log.Warn("siem test-all: open credential", "destination", d.Name, "err", internal)
			results = append(results, siemTestAllResult{Name: d.Name, Error: "its credential could not be opened"})
		case badConfig != nil:
			results = append(results, siemTestAllResult{Name: d.Name, Error: integrationMessage(badConfig)})
		case sendErr != nil:
			results = append(results, siemTestAllResult{Name: d.Name, Error: integrationMessage(sendErr)})
		default:
			results = append(results, siemTestAllResult{Name: d.Name, OK: true})
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"results": results})
}

// ticketingOptionsSummary names what a held options change does, the way
// the queue shows it: "turn ON real names on tickets for jira-prod".
func ticketingOptionsSummary(name string, b ticketingOptionsBody) string {
	var parts []string
	if b.IncludeRealName != nil {
		if *b.IncludeRealName {
			parts = append(parts, "turn ON real names on tickets for "+name)
		} else {
			parts = append(parts, "turn off real names on tickets for "+name)
		}
	}
	if b.CloseOnResolve != nil {
		if *b.CloseOnResolve {
			parts = append(parts, "close "+name+" tickets when the incident is resolved")
		} else {
			parts = append(parts, "stop closing "+name+" tickets when the incident is resolved")
		}
	}
	if len(parts) == 0 {
		return "change the options of ticketing destination " + name
	}
	return strings.Join(parts, ", and ")
}

type ticketingOptionsBody struct {
	CloseOnResolve  *bool `json:"close_on_resolve"`
	IncludeRealName *bool `json:"include_real_name"`
}

func (s *Server) handlePutTicketingOptions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	var body ticketingOptionsBody
	if err := json.Unmarshal(raw, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if body.CloseOnResolve == nil && body.IncludeRealName == nil {
		writeError(w, r, http.StatusBadRequest, "nothing to change")
		return
	}
	// Real names leave the workspace on every ticket once this is on, past
	// the pseudonym setting the owner chose: the same person decides.
	if body.IncludeRealName != nil && *body.IncludeRealName && p.Role != "owner" {
		writeError(w, r, http.StatusForbidden, "only an owner can put real names on tickets")
		return
	}
	name := r.PathValue("name")
	// gaps security L3: these options decide what a ticket carries out of
	// the workspace -- real names among it -- so they are an integration
	// change like saving the destination, and wait for a second person
	// when the workspace asks (GC6). Only taking real names off is never
	// held: it sends less, not more.
	takingNamesOff := body.CloseOnResolve == nil && body.IncludeRealName != nil && !*body.IncludeRealName
	if !takingNamesOff && s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "ticketing.options",
		map[string]string{"name": name}, raw, ticketingOptionsSummary(name, body)) {
		return
	}
	cur, err := s.db.ListTicketingDestinations(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, d := range cur {
		if d.Name == name && body.CloseOnResolve != nil && *body.CloseOnResolve && !ticketing.Native(d.Kind) {
			writeError(w, r, http.StatusBadRequest, "a webhook destination makes no ticket DSS ONE could close")
			return
		}
	}
	before, after, err := s.db.SetTicketingOptions(r.Context(), p.TenantID, name, body.CloseOnResolve, body.IncludeRealName)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if before.CloseOnResolve != after.CloseOnResolve || before.IncludeRealName != after.IncludeRealName {
		s.auditOn(r, p, "ticketing.options", "ticketing_destination", name, map[string]any{
			"before": map[string]any{"close_on_resolve": before.CloseOnResolve, "include_real_name": before.IncludeRealName},
			"after":  map[string]any{"close_on_resolve": after.CloseOnResolve, "include_real_name": after.IncludeRealName},
		})
	}
	writeJSON(w, r, http.StatusOK, after)
}

// playbookConditions fills a playbook's device-group and SLA conditions
// from the request: a left-out field keeps the stored value on an update
// (and the empty default on a create); every device group must be this
// tenant's.
func (s *Server) playbookConditions(r *http.Request, tenantID, id uuid.UUID, req playbookRequest, pb *store.Playbook) error {
	if id != uuid.Nil && (req.DeviceGroupIDs == nil || req.SLABreached == nil) {
		stored, err := s.db.GetPlaybook(r.Context(), tenantID, id)
		if err != nil {
			return err
		}
		pb.DeviceGroupIDs, pb.SLABreached = stored.DeviceGroupIDs, stored.SLABreached
	}
	if req.SLABreached != nil {
		pb.SLABreached = *req.SLABreached
	}
	if pb.SLABreached && !slices.Contains(pb.Triggers, store.TriggerEscalated) {
		return errors.New("\"passes its SLA\" needs the playbook to run when an incident escalates")
	}
	if req.DeviceGroupIDs == nil {
		return nil
	}
	ids := *req.DeviceGroupIDs
	if len(ids) > 20 {
		return errors.New("a playbook names at most 20 device groups")
	}
	groups, err := s.db.ListDeviceGroups(r.Context(), tenantID)
	if err != nil {
		return err
	}
	known := make(map[uuid.UUID]bool, len(groups))
	for _, g := range groups {
		known[g.ID] = true
	}
	pb.DeviceGroupIDs = []uuid.UUID{}
	for _, gid := range ids {
		if !known[gid] {
			return errors.New("no such device group")
		}
		if !slices.Contains(pb.DeviceGroupIDs, gid) {
			pb.DeviceGroupIDs = append(pb.DeviceGroupIDs, gid)
		}
	}
	return nil
}
