package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/agentupdate"
	"github.com/dataspace-security/dssone/internal/server/airgap"
	"github.com/dataspace-security/dssone/internal/server/licensing"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Air-gapped operation (PRD 36, P2): offline bundle export and import, the
// stale-catalogue warning, and offline licence renewal.

// handleAirgapStatus answers the console's staleness banner and lists the
// imports. Every member reads it: the banner is on every page.
func (s *Server) handleAirgapStatus(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	imports, err := s.db.ListAirgapImports(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var issued, expires *time.Time
	for _, im := range imports {
		if im.Kind == airgap.KindMonthly {
			i, e := im.IssuedAt, im.ExpiresAt
			issued, expires = &i, &e
			break
		}
	}
	// On a connected deployment the catalogue's own import time is the
	// freshness; a newer catalogue import than the last bundle wins.
	if meta, _, _, err := s.db.VulnCatalogue(r.Context(), tenantID); err == nil {
		if issued == nil || meta.ImportedAt.After(*issued) {
			t := meta.ImportedAt
			issued, expires = &t, nil
		}
	} else if !errors.Is(err, store.ErrNoVulnCatalogue) {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"freshness": airgap.Assess(time.Now(), issued, expires), "imports": imports})
}

// handleAirgapExport writes an offline bundle from this workspace's data,
// signed with the deployment's patch signing key:
// ?kind=monthly|kev_emergency, &days=<validity>, &agent=1 to include the
// current agent release.
func (s *Server) handleAirgapExport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	if s.patch == nil || s.patch.SigningKeyID() == "" {
		writeError(w, r, http.StatusServiceUnavailable, "the patch signing key is not loaded on this server")
		return
	}
	q := r.URL.Query()
	kind := q.Get("kind")
	validity := airgap.MonthlyValidity
	if kind == airgap.KindKEVEmergency {
		validity = airgap.EmergencyValidity
	} else if kind != airgap.KindMonthly {
		writeError(w, r, http.StatusBadRequest, "kind is monthly or kev_emergency")
		return
	}
	if d := q.Get("days"); d != "" {
		n, err := strconv.Atoi(d)
		if err != nil || n < 1 || n > 90 {
			writeError(w, r, http.StatusBadRequest, "days is 1 to 90")
			return
		}
		validity = time.Duration(n) * 24 * time.Hour
	}
	now := time.Now().UTC()
	ctx := r.Context()
	var srcs []airgap.Source
	add := func(name string, b []byte) {
		srcs = append(srcs, airgap.Source{Name: name, Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }})
	}
	kev, nKEV, err := s.db.AirgapKEVExport(ctx, p.TenantID, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if kev == nil {
		writeError(w, r, http.StatusConflict, "this workspace has no KEV list to export; import or fetch one first")
		return
	}
	add(airgap.SectionKEV, kev)
	summary := map[string]any{"kev": nKEV}
	if kind == airgap.KindMonthly {
		if _, payload, _, err := s.db.VulnCatalogue(ctx, p.TenantID); err == nil {
			var cat protocol.VulnCatalogue
			if json.Unmarshal(payload, &cat) == nil {
				b, _ := json.Marshal(map[string]any{"source": cat.Source, "records": cat.Records})
				add(airgap.SectionVuln, b)
				summary["vuln_records"] = len(cat.Records)
			}
		} else if !errors.Is(err, store.ErrNoVulnCatalogue) {
			s.fail(w, r, err)
			return
		}
		if b, n, err := s.db.AirgapScoresExport(ctx, p.TenantID); err != nil {
			s.fail(w, r, err)
			return
		} else if b != nil {
			add(airgap.SectionScores, b)
			summary["cve_scores"] = n
		}
		b, n, err := s.db.AirgapPatchCatalogue(ctx, p.TenantID, now.Add(-45*24*time.Hour))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		add(airgap.SectionPatch, b)
		summary["patch_packages"] = n
	}
	m := airgap.Manifest{Kind: kind, BundleID: uuid.NewString(), IssuedAt: now, ExpiresAt: now.Add(validity),
		KeyID: s.patch.SigningKeyID(), Issuer: s.environment}
	if kind == airgap.KindMonthly && q.Get("agent") == "1" {
		cat := agentupdate.NewCatalog(s.agentDistDir)
		if cat == nil {
			writeError(w, r, http.StatusConflict, "this server has no agent distribution directory to take an agent update from")
			return
		}
		rels, err := cat.Releases()
		if err != nil || len(rels) == 0 {
			writeError(w, r, http.StatusConflict, "no agent release is available to export")
			return
		}
		rel := rels[0]
		if err := rel.Verify(); err != nil {
			writeError(w, r, http.StatusConflict, err.Error())
			return
		}
		m.AgentVersion = rel.Version
		for name := range rel.Files {
			if !agentupdate.IsBinary(name) {
				// Installer packages stay online-only; the offline
				// bundle's format names plain binaries.
				continue
			}
			name := name
			srcs = append(srcs, airgap.Source{Name: "agent/" + name, Open: func() (io.ReadCloser, error) { return cat.Open(rel.Version, name) }})
		}
		summary["agent_version"] = rel.Version
	}
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="dssone-offline-%s-%s.tar"`, kind, now.Format("20060102")))
	err = airgap.Write(w, m, srcs, func(b []byte) ([]byte, error) { return s.patch.SignManifest(b) })
	if err != nil {
		// Headers are out; the truncated tar fails the import's checks.
		s.log.Error("offline bundle export failed mid-write", "err", err)
		return
	}
	s.auditOn(r, p, "airgap.exported", "airgap_bundle", m.BundleID, map[string]any{"kind": kind, "expires_at": m.ExpiresAt, "summary": summary})
}

// maxBundleBytes bounds an uploaded bundle (agent binaries for every
// platform included).
const maxBundleBytes = 3 << 30

// handleAirgapImport verifies and applies an offline bundle. The signature
// must verify under one of the workspace's active trusted patch keys.
func (s *Server) handleAirgapImport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	if s.patch == nil {
		writeError(w, r, http.StatusServiceUnavailable, "patching is not configured on this server")
		return
	}
	ctx := r.Context()
	keys, err := s.patch.ListTrustedKeys(ctx, p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	verify := func(m, sig []byte, keyID string) error {
		for _, k := range keys {
			if k.KeyID != keyID || k.Status != "active" || k.RetiredAt != nil {
				continue
			}
			pub, err := manifest.ParsePublic(k.PublicKey)
			if err != nil {
				return err
			}
			if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, m, sig) {
				return nil
			}
			return errors.New("the signature does not verify")
		}
		return fmt.Errorf("key %s is not an active trusted key in this workspace", keyID)
	}
	o, err := airgap.Open(http.MaxBytesReader(w, r.Body, maxBundleBytes), time.Now(), verify)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	defer o.Close()
	actor := "user:" + p.Email
	summary := map[string]any{}
	var sections []string
	// KEV first: the emergency bundle's whole purpose.
	if b, ok := o.Sections[airgap.SectionKEV]; ok {
		imp, err := s.patch.ImportKEVFrom(ctx, p.TenantID, actor, b, "upload", o.Manifest.Kind == airgap.KindMonthly)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "the KEV section: "+err.Error())
			return
		}
		summary["kev"] = imp
		sections = append(sections, "kev")
	}
	if b, ok := o.Sections[airgap.SectionScores]; ok {
		imp, err := s.patch.ImportCVEScores(ctx, p.TenantID, actor, b)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "the CVE score section: "+err.Error())
			return
		}
		summary["cve_scores"] = imp
		sections = append(sections, "cve_scores")
	}
	if b, ok := o.Sections[airgap.SectionVuln]; ok {
		var in vulnImport
		if err := json.Unmarshal(b, &in); err != nil {
			writeError(w, r, http.StatusBadRequest, "the vulnerability catalogue section is not readable")
			return
		}
		n, err := s.storeVulnCatalogue(ctx, p.TenantID, "offline bundle "+o.Manifest.BundleID, in.Records)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "the vulnerability catalogue section: "+err.Error())
			return
		}
		summary["vuln_records"] = n
		sections = append(sections, "vuln_catalogue")
	}
	if b, ok := o.Sections[airgap.SectionPatch]; ok {
		var list []airgap.CatalogueEntry
		if err := json.Unmarshal(b, &list); err != nil {
			writeError(w, r, http.StatusBadRequest, "the patch catalogue section is not readable")
			return
		}
		if len(list) > 200 {
			list = list[:200]
		}
		summary["patch_catalogue"] = list
		sections = append(sections, "patch_catalogue")
	}
	if o.Manifest.AgentVersion != "" {
		dir, err := o.InstallAgentRelease(s.agentDistDir)
		if err != nil {
			summary["agent_install_error"] = err.Error()
		} else {
			summary["agent_release_dir"] = dir
		}
		sections = append(sections, "agent_update")
	}
	sb, _ := json.Marshal(summary)
	imp := store.AirgapImport{ID: uuid.New(), BundleID: o.Manifest.BundleID, Kind: o.Manifest.Kind, IssuedAt: o.Manifest.IssuedAt,
		ExpiresAt: o.Manifest.ExpiresAt, KeyID: o.Manifest.KeyID, Sections: sections, AgentVersion: o.Manifest.AgentVersion,
		Summary: sb, ImportedBy: p.Email, ImportedAt: time.Now().UTC()}
	if err := s.db.RecordAirgapImport(ctx, p.TenantID, imp); errors.Is(err, store.ErrBundleImported) {
		writeError(w, r, http.StatusConflict, "this bundle was already imported")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	// Images already scanned are matched again against the new feed.
	if _, err := s.rematchImages(ctx, p.TenantID); err != nil {
		slog.Warn("offline import: image re-match failed", "err", err)
	}
	s.auditOn(r, p, "airgap.imported", "airgap_bundle", o.Manifest.BundleID, map[string]any{
		"kind": o.Manifest.Kind, "issued_at": o.Manifest.IssuedAt, "expires_at": o.Manifest.ExpiresAt,
		"key_id": o.Manifest.KeyID, "sections": sections, "agent_version": o.Manifest.AgentVersion})
	writeJSON(w, r, http.StatusOK, imp)
}

// storeVulnCatalogue validates, signs and stores a catalogue, as the
// catalogue import does.
func (s *Server) storeVulnCatalogue(ctx context.Context, tenantID uuid.UUID, source string, records []protocol.VulnRecord) (int, error) {
	if s.bundles == nil {
		return 0, errors.New("signing is not configured")
	}
	if len(records) > maxVulnRecords {
		return 0, fmt.Errorf("more than %d records", maxVulnRecords)
	}
	for i := range records {
		records[i].Product = strings.TrimSpace(records[i].Product)
		records[i].Version = strings.TrimSpace(records[i].Version)
		records[i].CVE = strings.ToUpper(strings.TrimSpace(records[i].CVE))
		records[i].Title = strings.TrimSpace(records[i].Title)
		if records[i].Product == "" || records[i].Version == "" || !vulnCVE.MatchString(records[i].CVE) {
			return 0, errors.New("each record needs a product, a version and a CVE id")
		}
	}
	at := time.Now().UTC()
	if len(source) > 200 {
		source = source[:200]
	}
	payload, err := json.Marshal(protocol.VulnCatalogue{Source: source, ImportedAt: at.Format(time.RFC3339), Records: records})
	if err != nil {
		return 0, err
	}
	sig, err := s.bundles.SignPayload(ctx, tenantID, payload)
	if err != nil {
		return 0, err
	}
	return len(records), s.db.PutVulnCatalogue(ctx, tenantID, store.VulnCatalogueMeta{Source: source, ImportedAt: at, RecordCount: len(records)}, payload, sig)
}

// handleLicenseRenewalRequest downloads the renewal request file.
func (s *Server) handleLicenseRenewalRequest(w http.ResponseWriter, r *http.Request) {
	p, ok := s.ownerOr403(w, r)
	if !ok {
		return
	}
	req, err := s.licensing.Request(r.Context())
	if errors.Is(err, licensing.ErrUnlicensed) {
		writeError(w, r, http.StatusConflict, "this deployment runs without a licence")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "license.renewal_requested", "license", req.LicenseID, nil)
	w.Header().Set("Content-Disposition", `attachment; filename="dssone-licence-renewal-request.json"`)
	writeJSON(w, r, http.StatusOK, req)
}

// handleLicenseRenewal installs a renewal file the vendor returned.
func (s *Server) handleLicenseRenewal(w http.ResponseWriter, r *http.Request) {
	p, ok := s.ownerOr403(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 20000))
	if err != nil {
		writeError(w, r, http.StatusRequestEntityTooLarge, "the licence file is too large")
		return
	}
	st, err := s.licensing.Renew(r.Context(), string(body), p.Email)
	switch {
	case errors.Is(err, licensing.ErrUnlicensed):
		writeError(w, r, http.StatusConflict, "this deployment runs without a licence")
		return
	case errors.Is(err, licensing.ErrRenewalRefused):
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), "licensing: renewal refused: "))
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "license.renewed", "license", st.ID, map[string]any{"expires_at": st.ExpiresAt, "seats_max": st.SeatsMax})
	writeJSON(w, r, http.StatusOK, st)
}

// Distribution regions (PRD P2).

func (s *Server) handleListRegions(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ListDistributionRegions(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pin, _ := s.db.DataResidency(r.Context(), tenantID)
	writeJSON(w, r, http.StatusOK, map[string]any{"regions": list, "data_residency": pin})
}

func (s *Server) handlePutRegion(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	region := r.PathValue("region")
	if !store.DataResidencyRegionPattern.MatchString(region) {
		writeError(w, r, http.StatusBadRequest, "a region is lower-case letters, digits and dashes, e.g. ap-south-1")
		return
	}
	var in struct {
		ObjectStoreURL string   `json:"object_store_url"`
		IsDefault      bool     `json:"is_default"`
		Sites          []string `json:"sites"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.ObjectStoreURL = strings.TrimRight(strings.TrimSpace(in.ObjectStoreURL), "/")
	if in.ObjectStoreURL != "" {
		if !strings.HasPrefix(in.ObjectStoreURL, "https://") || strings.ContainsAny(in.ObjectStoreURL, "?#@ ") || len(in.ObjectStoreURL) > 500 {
			writeError(w, r, http.StatusBadRequest, "object_store_url must be an https URL with no query or user info")
			return
		}
	}
	if len(in.Sites) > 500 {
		writeError(w, r, http.StatusBadRequest, "at most 500 sites")
		return
	}
	for _, site := range in.Sites {
		if strings.TrimSpace(site) == "" || len(site) > 200 {
			writeError(w, r, http.StatusBadRequest, "a site name is 1 to 200 characters")
			return
		}
	}
	if err := s.db.PutDistributionRegion(r.Context(), p.TenantID, store.DistributionRegion{Region: region,
		ObjectStoreURL: in.ObjectStoreURL, IsDefault: in.IsDefault, Sites: in.Sites}); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "distribution.region_saved", "distribution_region", region, map[string]any{
		"object_store_url": in.ObjectStoreURL, "is_default": in.IsDefault, "sites": in.Sites})
	writeJSON(w, r, http.StatusOK, map[string]any{"region": region})
}

func (s *Server) handleDeleteRegion(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	region := r.PathValue("region")
	if err := s.db.DeleteDistributionRegion(r.Context(), p.TenantID, region); errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "distribution.region_deleted", "distribution_region", region, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}
