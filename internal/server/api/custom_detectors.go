package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// An organisation's own detectors: keyword lists and patterns its
// administrators define, compiled to detection.PatternSpec, shipped in the
// signed bundle as "custom_<slug>" and usable in policies like a built-in.
// Validation is the engine's own: a definition is accepted only if
// detection.Extend builds it, so what the console saves is what the fleet
// can run.

var customSlugRE = regexp.MustCompile(`^[a-z][a-z0-9_]{1,40}$`)

// maxTrySample bounds the text "try it" scans.
const maxTrySample = 64 << 10

type customDetectorRequest struct {
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Keywords       []string `json:"keywords"`
	Pattern        string   `json:"pattern"`
	Context        []string `json:"context"`
	RequireContext bool     `json:"require_context"`
	Label          string   `json:"label"`
	// Sample is the text "try it" scans; ignored when saving.
	Sample string `json:"sample,omitempty"`
	// Create asks for a new detector only: a slug already in use is refused
	// with 409 custom_detector_exists rather than replaced (L8).
	Create bool `json:"create,omitempty"`
	// ExpectedUpdatedAt is the updated_at of the detector the editor opened.
	// When set, the save replaces it only if nobody saved it since: otherwise
	// 409 custom_detector_stale, and 404 if it was deleted. A request with
	// neither field keeps the old create-or-replace behaviour for API
	// clients.
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at,omitempty"`
}

// detector validates a request and returns the detector it describes, with
// a registry that runs it beside the built-ins.
func (req customDetectorRequest) detector(tenantID uuid.UUID) (store.CustomDetector, *detection.Registry, error) {
	c := store.CustomDetector{
		TenantID:       tenantID,
		Slug:           strings.TrimSpace(req.Slug),
		Name:           strings.TrimSpace(req.Name),
		Pattern:        strings.TrimSpace(req.Pattern),
		RequireContext: req.RequireContext,
		Label:          strings.ToUpper(strings.TrimSpace(req.Label)),
	}
	for _, k := range req.Keywords {
		if k = strings.TrimSpace(k); k != "" {
			c.Keywords = append(c.Keywords, k)
		}
	}
	for _, k := range req.Context {
		if k = strings.TrimSpace(k); k != "" {
			c.Context = append(c.Context, k)
		}
	}
	switch {
	case !customSlugRE.MatchString(c.Slug):
		return c, nil, errors.New("slug must be 2-41 lowercase letters, digits or underscores, starting with a letter")
	case c.Name == "" || len(c.Name) > 80:
		return c, nil, errors.New("name must be 1-80 characters")
	case len(req.Keywords) > 0 && len(c.Keywords) == 0:
		return c, nil, errors.New("every keyword is blank; an empty keyword would match everywhere")
	}
	reg, err := detection.Extend(detection.Extension{Patterns: []detection.PatternSpec{c.Spec()}})
	if err != nil {
		// The engine's messages are written for an operator ("regex matches
		// the empty string", "give a regex or keywords, not both"); the
		// "detection: custom_x: " prefix is not.
		msg := err.Error()
		if i := strings.Index(msg, c.DetectorID()+": "); i >= 0 {
			msg = msg[i+len(c.DetectorID())+2:]
		}
		return c, nil, errors.New(strings.TrimPrefix(msg, "detection: "))
	}
	return c, reg, nil
}

// handlePutCustomDetector creates or replaces a detector. Admin-only and
// audited: it changes what every endpoint treats as sensitive.
func (s *Server) handlePutCustomDetector(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req customDetectorRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	c, _, err := req.detector(p.TenantID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	existing, err := s.db.ListCustomDetectors(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(existing) >= detection.MaxCustomDetectors &&
		!slices.ContainsFunc(existing, func(e store.CustomDetector) bool { return e.Slug == c.Slug }) {
		writeError(w, r, http.StatusBadRequest,
			fmt.Sprintf("a workspace can define at most %d detectors", detection.MaxCustomDetectors))
		return
	}
	c.CreatedBy = &p.UserID
	var saved store.CustomDetector
	switch {
	case req.Create:
		saved, err = s.db.CreateCustomDetector(r.Context(), c)
	case req.ExpectedUpdatedAt != nil:
		saved, err = s.db.UpdateCustomDetector(r.Context(), c, *req.ExpectedUpdatedAt)
	default:
		saved, err = s.db.PutCustomDetector(r.Context(), c)
	}
	var exists *store.ErrCustomDetectorExists
	var stale *store.ErrCustomDetectorStale
	switch {
	case errors.As(err, &exists):
		writeErrorCode(w, r, http.StatusConflict, "custom_detector_exists",
			fmt.Sprintf("A detector with the id %q already exists (%q). Open it with Edit to change it, or choose another id.",
				exists.Existing.Slug, exists.Existing.Name),
			map[string]any{"existing": customDetectorJSON(exists.Existing)})
		return
	case errors.As(err, &stale):
		writeErrorCode(w, r, http.StatusConflict, "custom_detector_stale",
			fmt.Sprintf("Someone else changed %q after you opened it. Nothing was saved; the list has been reloaded, so open it again and make your change.",
				stale.Current.Name),
			map[string]any{"current": customDetectorJSON(stale.Current)})
		return
	case errors.Is(err, pgx.ErrNoRows):
		writeError(w, r, http.StatusNotFound,
			"This detector was deleted after you opened it. Nothing was saved.")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	// The keywords themselves are not in the audit detail: a list of deal
	// names is sensitive, and the audit log is read more widely than this.
	s.auditOn(r, p, "detector.put", "custom_detector", saved.Slug, map[string]any{
		"name": saved.Name, "keywords": len(saved.Keywords), "pattern": saved.Pattern != "",
		"label": saved.Label,
	})
	writeJSON(w, r, http.StatusOK, customDetectorJSON(saved))
}

// handleTryCustomDetector runs a draft detector over sample text without
// saving it, so an administrator sees what it catches before the fleet does.
func (s *Server) handleTryCustomDetector(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req customDetectorRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTrySample+16<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.Sample) > maxTrySample {
		writeError(w, r, http.StatusBadRequest, "sample text is limited to 64 KB")
		return
	}
	c, reg, err := req.detector(p.TenantID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	res := reg.Scan(req.Sample, detection.DefaultOptions())
	writeJSON(w, r, http.StatusOK, map[string]any{
		"matches": res.Count(c.DetectorID()),
		"label":   res.Label.Name,
	})
}

func (s *Server) handleListCustomDetectors(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ListCustomDetectors(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// What the devices say, not what the server checked: PUT already refuses
	// a detector this engine cannot build, so the drops that matter are the
	// ones an endpoint on another build reports in its heartbeat.
	drops, err := s.db.CustomDetectorDrops(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	byID := make(map[string]store.CustomDetectorDrop, len(drops))
	for _, d := range drops {
		byID[d.DetectorID] = d
	}
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		j := customDetectorJSON(c)
		if d, ok := byID[c.DetectorID()]; ok {
			j["rejected"] = map[string]any{
				"devices": d.Devices, "reason": d.Reason, "reported_at": d.UpdatedAt,
			}
		}
		out = append(out, j)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"detectors":        out,
		"content_features": s.contentFeatures(),
	})
}

// contentFeatures reports which content features this deployment ships to
// devices, read off the very fields the handlers and the bundle builder gate
// on. There is no single "no key encryption key" switch: without a KEK the
// server builds no bundle service (so nothing is published, custom detectors
// included) and no dataset or fingerprint service (their salts are sealed).
// The console's "Content features inactive" line is this value, so the
// warning and the behaviour cannot disagree.
func (s *Server) contentFeatures() map[string]any {
	shipping := s.bundles != nil
	return map[string]any{
		"key_encryption_key": s.sealer != nil,
		"custom_detectors":   shipping,
		"datasets":           shipping && s.datasets != nil,
		"fingerprints":       shipping && s.fingerprints != nil,
	}
}

// handleDeleteCustomDetector removes a detector, refusing while an enabled
// policy matches on it: the rule would ship and never fire.
func (s *Server) handleDeleteCustomDetector(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	slug := r.PathValue("slug")
	using, err := s.enabledPoliciesNamingDetector(r.Context(), p.TenantID, detection.CustomPrefix+slug)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(using) > 0 {
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"in use by %s; turn %s off or change %s first",
			strings.Join(using, ", "), pluralWord(len(using), "it", "them"), pluralWord(len(using), "it", "them")))
		return
	}
	if err := s.db.DeleteCustomDetector(r.Context(), p.TenantID, slug); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such detector")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "detector.delete", "custom_detector", slug, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": slug})
}

func customDetectorJSON(c store.CustomDetector) map[string]any {
	return map[string]any{
		"id": c.DetectorID(), "slug": c.Slug, "name": c.Name,
		"keywords": c.Keywords, "pattern": c.Pattern, "context": c.Context,
		"require_context": c.RequireContext, "label": c.Label,
		"created_at": c.CreatedAt, "updated_at": c.UpdatedAt,
	}
}

// enabledPoliciesNamingDetector names the enabled policies whose rule
// matches on the given detector id.
func (s *Server) enabledPoliciesNamingDetector(ctx context.Context, tenantID uuid.UUID, id string) ([]string, error) {
	enabled, err := s.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list enabled policies: %w", err)
	}
	var names []string
	for _, p := range enabled {
		var doc policy.PolicyDocument
		if err := json.Unmarshal(p.Document, &doc); err != nil {
			return nil, fmt.Errorf("policy %s: %w", p.ID, err)
		}
		var detectors, datasets, fingerprints, groups []string
		collectReferences(doc.Match, &detectors, &datasets, &fingerprints, &groups)
		if slices.Contains(detectors, id) {
			names = append(names, fmt.Sprintf("%q", p.Name))
		}
	}
	return names, nil
}

// customDetectorIDs lists the ids a tenant's policies may name beyond the
// deployment's detector set.
func (s *Server) customDetectorIDs(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	list, err := s.db.ListCustomDetectors(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list))
	for _, c := range list {
		ids = append(ids, c.DetectorID())
	}
	return ids, nil
}
