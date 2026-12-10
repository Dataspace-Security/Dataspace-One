package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/containers"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Containers (PRD 7.17, 14): registries, image inventory, findings, SBOMs,
// signatures, base-image advice, the promotion policy and its admission
// webhook, and remediation tracking. Reading is open to every member; every
// change needs container.manage.

// outbound is the HTTP client for registries, cluster API servers and
// provider reads: the deployment's outbound reach policy, no proxy, and
// containers.RedirectPolicy for blob downloads.
func (s *Server) outbound(timeout time.Duration) *http.Client {
	if s.outboundHTTP != nil {
		return s.outboundHTTP
	}
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: containers.RedirectPolicy,
		Transport:     &http.Transport{Proxy: nil, DialContext: s.siemReach.DialContext(15 * time.Second)},
	}
}

type registryIn struct {
	Name         string   `json:"name"`
	Provider     string   `json:"provider"`
	BaseURL      string   `json:"base_url"`
	Username     string   `json:"username"`
	Secret       string   `json:"secret"`
	Repositories []string `json:"repositories"`
}

func (s *Server) handleListRegistries(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ListContainerRegistries(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"registries": list})
}

func (s *Server) handlePutRegistry(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ContainerManage)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "a key encryption key is not configured")
		return
	}
	id := uuid.New()
	creating := r.PathValue("id") == ""
	if !creating {
		var err error
		if id, err = uuid.Parse(r.PathValue("id")); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed registry id")
			return
		}
	}
	var in registryIn
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	base, err := containers.CheckBase(in.BaseURL)
	switch {
	case err != nil:
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	case in.Name == "" || len(in.Name) > 100:
		writeError(w, r, http.StatusBadRequest, "a name of up to 100 characters is required")
		return
	case !containers.ValidProvider(in.Provider):
		writeError(w, r, http.StatusBadRequest, "provider is generic, ghcr, ecr, acr or harbor")
		return
	case len(in.Username) > 200 || len(in.Secret) > 8000 || len(in.Repositories) > 200:
		writeError(w, r, http.StatusBadRequest, "a field is too long")
		return
	case creating && in.Secret == "" && in.Provider == containers.ProviderECR:
		writeError(w, r, http.StatusBadRequest, "ECR needs the AWS secret access key")
		return
	}
	for _, repo := range in.Repositories {
		if !containers.ValidRepository(repo) {
			writeError(w, r, http.StatusBadRequest, fmt.Sprintf("%q is not a repository name", repo))
			return
		}
	}
	var sealed []byte
	if in.Secret != "" {
		if sealed, err = s.sealer.Seal(r.Context(), []byte(in.Secret)); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	reg := store.ContainerRegistry{ID: id, Name: in.Name, Provider: in.Provider, BaseURL: base, Username: strings.TrimSpace(in.Username),
		Repositories: in.Repositories}
	if err := s.db.PutContainerRegistry(r.Context(), p.TenantID, reg, sealed, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "containers.registry_saved", "container_registry", id.String(), map[string]any{
		"name": in.Name, "provider": in.Provider, "base_url": base, "secret_changed": in.Secret != ""})
	writeJSON(w, r, http.StatusOK, map[string]any{"id": id})
}

func (s *Server) handleDeleteRegistry(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ContainerManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed registry id")
		return
	}
	if err := s.db.DeleteContainerRegistry(r.Context(), p.TenantID, id); errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "containers.registry_deleted", "container_registry", id.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}

// registryClient opens a registry's secret and builds its client.
func (s *Server) registryClient(ctx context.Context, tenantID, id uuid.UUID) (store.ContainerRegistry, *containers.Client, error) {
	reg, sealed, err := s.db.ContainerRegistryWithSecret(ctx, tenantID, id)
	if err != nil {
		return reg, nil, err
	}
	secret := ""
	if len(sealed) > 0 {
		if s.sealer == nil {
			return reg, nil, errors.New("a key encryption key is not configured")
		}
		b, err := s.sealer.Open(ctx, sealed)
		if err != nil {
			return reg, nil, err
		}
		secret = string(b)
	}
	return reg, &containers.Client{Base: reg.BaseURL, HTTP: s.outbound(10 * time.Minute),
		Creds: containers.Credentials{Provider: reg.Provider, Username: reg.Username, Secret: secret}}, nil
}

// intel loads the workspace's vulnerability data for matching.
func (s *Server) containerIntel(ctx context.Context, tenantID uuid.UUID) (containers.Intel, error) {
	var intel containers.Intel
	_, payload, _, err := s.db.VulnCatalogue(ctx, tenantID)
	if err != nil && !errors.Is(err, store.ErrNoVulnCatalogue) {
		return intel, err
	}
	if len(payload) > 0 {
		var cat protocol.VulnCatalogue
		if err := json.Unmarshal(payload, &cat); err != nil {
			return intel, err
		}
		intel.Records = cat.Records
	}
	intel.CVSS, intel.KEV, err = s.db.VulnScores(ctx, tenantID)
	return intel, err
}

// ImageRef is registry host + repository, the inventory's key.
func imageRef(base, repo string) string {
	return strings.TrimPrefix(base, "https://") + "/" + repo
}

type scanIn struct {
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
}

// maxScanImages bounds one scan request; more is a later request.
const maxScanImages = 25

func (s *Server) handleScanRegistry(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ContainerManage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed registry id")
		return
	}
	var in scanIn
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed request")
			return
		}
	}
	reg, client, err := s.registryClient(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	intel, err := s.containerIntel(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	keys := s.containerKeys(r.Context(), p.TenantID)
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
	defer cancel()

	type target struct{ repo, tag string }
	var targets []target
	switch {
	case in.Repository != "":
		if !containers.ValidRepository(in.Repository) || (in.Tag != "" && !containers.ValidTag(in.Tag)) {
			writeError(w, r, http.StatusBadRequest, "not a repository and tag")
			return
		}
		tags := []string{in.Tag}
		if in.Tag == "" {
			if tags, err = client.Tags(ctx, in.Repository, maxScanImages); err != nil {
				s.registryFailed(w, r, p.TenantID, id, err)
				return
			}
		}
		for _, t := range tags {
			targets = append(targets, target{in.Repository, t})
		}
	default:
		repos := reg.Repositories
		if len(repos) == 0 {
			if repos, err = client.Catalog(ctx, maxScanImages); err != nil {
				s.registryFailed(w, r, p.TenantID, id, err)
				return
			}
		}
		for _, repo := range repos {
			tags, err := client.Tags(ctx, repo, 5)
			if err != nil {
				s.registryFailed(w, r, p.TenantID, id, err)
				return
			}
			for _, t := range tags {
				targets = append(targets, target{repo, t})
			}
		}
	}
	if len(targets) > maxScanImages {
		targets = targets[:maxScanImages]
	}
	type result struct {
		Ref    string `json:"ref"`
		Tag    string `json:"tag"`
		Digest string `json:"digest,omitempty"`
		Error  string `json:"error,omitempty"`
	}
	results := []result{}
	for _, t := range targets {
		res := result{Ref: imageRef(reg.BaseURL, t.repo), Tag: t.tag}
		digest, err := s.scanOne(ctx, p.TenantID, reg, client, t.repo, t.tag, intel, keys)
		res.Digest = digest
		if err != nil {
			res.Error = err.Error()
		}
		results = append(results, res)
	}
	_ = s.db.NoteContainerRegistryRead(r.Context(), p.TenantID, id, time.Now().UTC(), "")
	s.auditOn(r, p, "containers.scanned", "container_registry", id.String(), map[string]any{"images": len(results)})
	writeJSON(w, r, http.StatusOK, map[string]any{"scanned": results})
}

func (s *Server) registryFailed(w http.ResponseWriter, r *http.Request, tenantID, id uuid.UUID, err error) {
	msg := err.Error()
	_ = s.db.NoteContainerRegistryRead(r.Context(), tenantID, id, time.Now().UTC(), msg)
	writeError(w, r, http.StatusBadGateway, msg)
}

// scanOne resolves, reads and stores one image. A scan failure is stored
// on the image row (so the inventory says "not read", not "clean").
func (s *Server) scanOne(ctx context.Context, tenantID uuid.UUID, reg store.ContainerRegistry, c *containers.Client,
	repo, tag string, intel containers.Intel, keys []string) (string, error) {
	img, err := c.Resolve(ctx, repo, tag)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	row := store.ContainerImage{Ref: imageRef(reg.BaseURL, repo), Digest: img.Digest, RegistryID: &reg.ID, Source: "registry",
		Tags: []string{tag}, Platform: img.Platform, Created: img.Created, BaseName: img.BaseName, ScannedAt: &now}
	inv, scanErr := c.ScanPackages(ctx, img)
	if scanErr != nil {
		row.ScanError = scanErr.Error()
		row.ScannedAt = nil
	} else {
		findings := containers.Match(inv.Packages, intel)
		row.OSID, row.OSVersion = inv.OS.ID, inv.OS.VersionID
		row.Packages, _ = json.Marshal(inv.Packages)
		row.Notes, _ = json.Marshal(append([]string{}, inv.Notes...))
		row.Findings, _ = json.Marshal(append([]containers.Finding{}, findings...))
		row.Summary, _ = json.Marshal(containers.Summarize(findings))
	}
	sig := c.VerifySignature(ctx, repo, img.Digest, keys)
	row.Signature, row.SignatureDetail = sig.State, sig.Detail
	if len(row.SignatureDetail) > 500 {
		row.SignatureDetail = row.SignatureDetail[:500]
	}
	if len(row.ScanError) > 500 {
		row.ScanError = row.ScanError[:500]
	}
	if err := s.db.UpsertContainerImage(ctx, tenantID, row); err != nil {
		return img.Digest, err
	}
	return img.Digest, scanErr
}

func (s *Server) containerKeys(ctx context.Context, tenantID uuid.UUID) []string {
	pol, err := s.db.ContainerPolicy(ctx, tenantID)
	if err != nil {
		return nil
	}
	return pol.PublicKeys
}

func (s *Server) handleListImages(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ListContainerImages(r.Context(), tenantID, 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	pol := s.loadContainerPolicy(r.Context(), tenantID)
	type item struct {
		store.ContainerImage
		Production bool     `json:"production_allowed"`
		Reasons    []string `json:"reasons,omitempty"`
	}
	out := make([]item, 0, len(list))
	for _, im := range list {
		ok, reasons := pol.Decide(factsOf(im))
		out = append(out, item{ContainerImage: im, Production: ok, Reasons: reasons})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"images": out, "policy": pol})
}

func factsOf(im store.ContainerImage) containers.ImageFacts {
	var sum containers.Summary
	_ = json.Unmarshal(im.Summary, &sum)
	return containers.ImageFacts{Known: true, Scanned: im.ScannedAt != nil, Signature: im.Signature, Summary: sum}
}

func (s *Server) handleImageDetail(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	im, err := s.db.ContainerImageDetail(r.Context(), tenantID, r.URL.Query().Get("ref"), r.URL.Query().Get("digest"))
	if errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	running, err := s.db.IsContainerDigestRunning(r.Context(), tenantID, im.Ref, im.Digest)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ok, reasons := s.loadContainerPolicy(r.Context(), tenantID).Decide(factsOf(im))
	writeJSON(w, r, http.StatusOK, map[string]any{"image": im, "running": running, "production_allowed": ok, "reasons": reasons})
}

// handleImageSBOM writes the image's CycloneDX SBOM.
func (s *Server) handleImageSBOM(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	im, err := s.db.ContainerImageDetail(r.Context(), p.TenantID, r.URL.Query().Get("ref"), r.URL.Query().Get("digest"))
	if errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	var inv containers.Inventory
	inv.OS = containers.OSRelease{ID: im.OSID, VersionID: im.OSVersion}
	_ = json.Unmarshal(im.Packages, &inv.Packages)
	at := time.Now()
	if im.ScannedAt != nil {
		at = *im.ScannedAt
	}
	b, err := containers.CycloneDX(im.Ref, im.Digest, inv, at)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "containers.sbom_exported", "container_image", im.Ref+"@"+im.Digest, nil)
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", `attachment; filename="sbom-`+strings.TrimPrefix(im.Digest, "sha256:")[:12]+`.cdx.json"`)
	w.Write(b)
}

// handleUploadSBOM ingests a CycloneDX or SPDX JSON document for an image
// this product cannot pull (or as the build's own SBOM): ?ref=host/repo and
// optionally &digest=sha256:...; without a digest the document's own
// SHA-256 stands in, marked as an SBOM-sourced entry.
func (s *Server) handleUploadSBOM(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ContainerManage)
	if !ok {
		return
	}
	ref, _ := containers.SplitRef(r.URL.Query().Get("ref"))
	digest := r.URL.Query().Get("digest")
	if ref == "" || (digest != "" && !containers.ValidDigest(digest)) {
		writeError(w, r, http.StatusBadRequest, "ref (registry/repository) is required, and digest must be sha256:<hex>")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, containers.MaxSBOMBytes))
	if err != nil {
		writeError(w, r, http.StatusRequestEntityTooLarge, "the SBOM is larger than 16 MB")
		return
	}
	parsed, err := containers.ParseSBOM(body)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if digest == "" {
		sum := sha256.Sum256(body)
		digest = "sha256:" + hex.EncodeToString(sum[:])
	}
	intel, err := s.containerIntel(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	findings := containers.Match(parsed.Packages, intel)
	now := time.Now().UTC()
	row := store.ContainerImage{Ref: ref, Digest: digest, Source: "sbom", SBOMFormat: parsed.Format, ScannedAt: &now}
	row.Packages, _ = json.Marshal(parsed.Packages)
	row.Notes = json.RawMessage(`["packages from an uploaded SBOM, not read from the image"]`)
	row.Findings, _ = json.Marshal(append([]containers.Finding{}, findings...))
	row.Summary, _ = json.Marshal(containers.Summarize(findings))
	if err := s.db.UpsertContainerImage(r.Context(), p.TenantID, row); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "containers.sbom_uploaded", "container_image", ref+"@"+digest, map[string]any{
		"format": parsed.Format, "packages": len(parsed.Packages), "findings": len(findings)})
	writeJSON(w, r, http.StatusOK, map[string]any{"ref": ref, "digest": digest, "format": parsed.Format,
		"packages": len(parsed.Packages), "findings": len(findings)})
}

// handleRematchImages re-matches every stored image's packages against the
// current catalogue, after a new catalogue or offline bundle import.
func (s *Server) handleRematchImages(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ContainerManage)
	if !ok {
		return
	}
	n, err := s.rematchImages(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"rematched": n})
}

func (s *Server) rematchImages(ctx context.Context, tenantID uuid.UUID) (int, error) {
	intel, err := s.containerIntel(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	list, err := s.db.ListContainerImages(ctx, tenantID, 0)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, im := range list {
		if im.ScannedAt == nil {
			continue
		}
		d, err := s.db.ContainerImageDetail(ctx, tenantID, im.Ref, im.Digest)
		if err != nil {
			return n, err
		}
		var pkgs []containers.Package
		_ = json.Unmarshal(d.Packages, &pkgs)
		f := containers.Match(pkgs, intel)
		fb, _ := json.Marshal(append([]containers.Finding{}, f...))
		sb, _ := json.Marshal(containers.Summarize(f))
		if err := s.db.UpdateContainerFindings(ctx, tenantID, im.Ref, im.Digest, fb, sb); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (s *Server) handleImageRecommendations(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ListContainerImages(r.Context(), tenantID, 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	in := make([]containers.InventoryImage, 0, len(list))
	for _, im := range list {
		var sum containers.Summary
		_ = json.Unmarshal(im.Summary, &sum)
		in = append(in, containers.InventoryImage{Ref: im.Ref, Digest: im.Digest, Tags: im.Tags, Created: im.Created,
			BaseName: im.BaseName, Summary: sum, Scanned: im.ScannedAt != nil})
	}
	recs := containers.Recommend(in)
	if recs == nil {
		recs = []containers.Recommendation{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"recommendations": recs})
}

// loadContainerPolicy is the saved policy or the default (audit only).
func (s *Server) loadContainerPolicy(ctx context.Context, tenantID uuid.UUID) containers.Policy {
	pol := containers.DefaultPolicy()
	if row, err := s.db.ContainerPolicy(ctx, tenantID); err == nil {
		_ = json.Unmarshal(row.Policy, &pol)
	}
	return pol
}

func (s *Server) handleGetContainerPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	row, err := s.db.ContainerPolicy(r.Context(), tenantID)
	if err != nil && !errors.Is(err, store.ErrContainerNotFound) {
		s.fail(w, r, err)
		return
	}
	if row.PublicKeys == nil {
		row.PublicKeys = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"policy": s.loadContainerPolicy(r.Context(), tenantID),
		"public_keys": row.PublicKeys, "webhook_configured": row.HasWebhook, "saved": err == nil})
}

func (s *Server) handlePutContainerPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ContainerManage)
	if !ok {
		return
	}
	var in struct {
		Policy     containers.Policy `json:"policy"`
		PublicKeys []string          `json:"public_keys"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := in.Policy.Validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if len(in.PublicKeys) > 20 {
		writeError(w, r, http.StatusBadRequest, "at most 20 signing keys")
		return
	}
	for _, k := range in.PublicKeys {
		if _, _, err := containers.ParsePublicKey(k); err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
	}
	if in.Policy.ExemptNamespaces == nil {
		in.Policy.ExemptNamespaces = []string{}
	}
	b, _ := json.Marshal(in.Policy)
	if err := s.db.PutContainerPolicy(r.Context(), p.TenantID, b, in.PublicKeys, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "containers.policy_saved", "container_policy", p.TenantID.String(), map[string]any{
		"mode": in.Policy.Mode, "require_signature": in.Policy.RequireSignature, "block_severity": in.Policy.BlockSeverity,
		"block_kev": in.Policy.BlockKEV, "allow_unscanned": in.Policy.AllowUnscanned, "keys": len(in.PublicKeys)})
	writeJSON(w, r, http.StatusOK, map[string]any{"policy": in.Policy})
}

// AdmissionPath is the admission webhook's path prefix; the secret follows.
const AdmissionPath = "/api/admission/v1/"

// handleNewWebhookToken mints the admission webhook's secret and returns
// the URL once. Minting a new one stops the old URL working.
func (s *Server) handleNewWebhookToken(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.ContainerManage)
	if !ok {
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.fail(w, r, err)
		return
	}
	token := hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	def, _ := json.Marshal(containers.DefaultPolicy())
	if err := s.db.SetContainerWebhookToken(r.Context(), p.TenantID, sum[:], def, p.UserID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "containers.webhook_token_issued", "container_policy", p.TenantID.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"path": AdmissionPath + token,
		"note": "Shown once. Put the console's address before this path in a ValidatingWebhookConfiguration's clientConfig.url; failurePolicy Ignore while in audit mode."})
}

// handleAdmission answers a Kubernetes ValidatingAdmissionWebhook call.
// Authenticated by the secret in the path (an API server sends no session);
// the workspace is the one whose secret it is.
func (s *Server) handleAdmission(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if len(token) != 64 {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	sum := sha256.Sum256([]byte(token))
	tenantID, err := s.db.TenantForContainerWebhook(r.Context(), sum[:])
	if errors.Is(err, store.ErrContainerNotFound) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 3<<20))
	if err != nil {
		writeError(w, r, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	pol := s.loadContainerPolicy(r.Context(), tenantID)
	ctx := r.Context()
	out, err := pol.Review(body, func(ref, td string) containers.ImageFacts {
		im, err := s.db.ContainerImageByRef(ctx, tenantID, ref, td)
		if err != nil {
			return containers.ImageFacts{}
		}
		return factsOf(im)
	})
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if !out.Response.Allowed {
		s.log.Info("admission refused", "tenant", tenantID, "message", out.Response.Status.Message)
	}
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handleListContainerRemediations(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	list, err := s.db.ListContainerRemediations(r.Context(), tenantID, r.URL.Query().Get("open") == "1")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"remediations": list,
		"note": "A running container is never patched in place: rebuild the image, roll it out, and the item closes when the new digest is seen running without the finding."})
}

// trackRemediation compares what runs in every connected cluster with the
// image findings and opens or resolves "rebuild needed" items.
func (s *Server) trackRemediation(ctx context.Context, tenantID uuid.UUID) (int, int, error) {
	running, err := s.db.RunningContainerDigests(ctx, tenantID)
	if err != nil {
		return 0, 0, err
	}
	sets, err := s.db.ContainerFindingSets(ctx, tenantID)
	if err != nil {
		return 0, 0, err
	}
	open, err := s.db.ListContainerRemediations(ctx, tenantID, true)
	if err != nil {
		return 0, 0, err
	}
	var rs []containers.Running
	for _, r := range running {
		rs = append(rs, containers.Running{Ref: r.Ref, Digest: r.Digest})
	}
	var os []containers.OpenRemediation
	for _, o := range open {
		os = append(os, containers.OpenRemediation{Ref: o.Ref, CVE: o.CVE, OpenedDigest: o.OpenedDigest})
	}
	ch := containers.TrackRemediation(rs, os, func(ref, digest string) (map[string]bool, bool) {
		set, ok := sets[ref+"@"+digest]
		return set, ok
	})
	var opens []store.RemediationOpen
	for _, o := range ch.Open {
		opens = append(opens, store.RemediationOpen{Ref: o.Ref, CVE: o.CVE, Digest: o.OpenedDigest})
	}
	return s.db.ApplyContainerRemediations(ctx, tenantID, opens, ch.Resolved, time.Now().UTC())
}
