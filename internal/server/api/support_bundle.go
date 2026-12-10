package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/dataspace-security/dssone/internal/server/flags"
	"github.com/dataspace-security/dssone/internal/server/jobs"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/supportbundle"
)

// Consented support bundles (PRD 36, 46).
//
// An owner asks for a bundle, chooses its sections and agrees to the consent
// statement; the request is recorded (support_bundles, the audit log) and a
// background job builds the redacted archive, so a slow section never holds
// the request open. The owner downloads it from the console and sends it to
// support themselves -- nothing here sends anything anywhere. `dssonectl
// support-bundle` drives the same endpoints with an API key.
//
// Owners only: a bundle reads deployment-level facts (on a private
// deployment, its configuration and logs), which is more than an admin's
// role otherwise reaches.

const jobKindSupportBundle = "support_bundle.build"

type supportBundleRequest struct {
	Sections []string `json:"sections"`
	Consent  bool     `json:"consent"`
	Reason   string   `json:"reason"`
}

func (s *Server) supportBundleRoutes() {
	s.mux.Handle("GET /api/v1/support-bundles/sections", s.authenticated(s.flagged(flags.SupportBundles, s.handleSupportBundleSections)))
	s.mux.Handle("GET /api/v1/support-bundles", s.authenticated(s.flagged(flags.SupportBundles, s.handleListSupportBundles)))
	s.mux.Handle("POST /api/v1/support-bundles", s.authenticated(s.flagged(flags.SupportBundles, s.handleCreateSupportBundle)))
	s.mux.Handle("GET /api/v1/support-bundles/{id}", s.authenticated(s.flagged(flags.SupportBundles, s.handleGetSupportBundle)))
	s.mux.Handle("GET /api/v1/support-bundles/{id}/download", s.authenticated(s.flagged(flags.SupportBundles, s.handleDownloadSupportBundle)))
}

// availableSections are the sections this deployment can produce.
func (s *Server) availableSections() []supportbundle.SectionInfo {
	out := []supportbundle.SectionInfo{}
	for _, sec := range supportbundle.Sections() {
		if sec.PrivateOnly && !s.singleTenant {
			continue
		}
		out = append(out, sec)
	}
	return out
}

func (s *Server) handleSupportBundleSections(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRole(w, r, "owner"); !ok {
		return
	}
	note := ""
	if !s.singleTenant {
		note = "Configuration and logs are not offered on the shared service: they describe the whole service, not only your workspace."
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"sections": s.availableSections(), "consent_text": supportbundle.ConsentText, "note": note,
	})
}

func (s *Server) handleCreateSupportBundle(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	var body supportBundleRequest
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if !body.Consent {
		writeErrorCode(w, r, http.StatusBadRequest, "consent_required",
			"A support bundle is produced only with your consent: confirm the statement to continue.", nil)
		return
	}
	allowed := map[string]bool{}
	for _, sec := range s.availableSections() {
		allowed[sec.Name] = true
	}
	seen := map[string]bool{}
	sections := []string{}
	for _, name := range body.Sections {
		name = strings.TrimSpace(name)
		if !allowed[name] {
			writeError(w, r, http.StatusBadRequest, fmt.Sprintf("section %q is not available on this deployment", name))
			return
		}
		if !seen[name] {
			seen[name] = true
			sections = append(sections, name)
		}
	}
	if len(sections) == 0 {
		writeError(w, r, http.StatusBadRequest, "choose at least one section")
		return
	}
	sort.Strings(sections)

	ctx := r.Context()
	b, err := s.db.CreateSupportBundle(ctx, p.TenantID, sections, p.UserID, p.Email, supportbundle.ConsentText, body.Reason)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	jobID, err := s.jobs.Enqueue(ctx, store.NewJob{TenantID: p.TenantID, Kind: jobKindSupportBundle,
		Priority: store.JobPriorityUrgent, Payload: map[string]string{"bundle_id": b.ID.String()}, MaxAttempts: 3})
	if err != nil {
		_ = s.db.FailSupportBundle(ctx, p.TenantID, b.ID, "could not queue the build")
		s.fail(w, r, err)
		return
	}
	_ = s.db.SetSupportBundleJob(ctx, p.TenantID, b.ID, jobID)
	s.auditOn(r, p, "support_bundle.consent", "support_bundle", b.ID.String(), map[string]any{
		"sections": sections, "consent_text": supportbundle.ConsentText, "reason": body.Reason,
	})
	writeJSON(w, r, http.StatusAccepted, b)
}

func (s *Server) handleListSupportBundles(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	list, err := s.db.ListSupportBundles(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"bundles": list})
}

func (s *Server) handleGetSupportBundle(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "support bundle not found")
		return
	}
	b, err := s.db.GetSupportBundle(r.Context(), p.TenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "support bundle not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, b)
}

func (s *Server) handleDownloadSupportBundle(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "support bundle not found")
		return
	}
	b, archive, err := s.db.SupportBundleArchive(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrSupportBundleNotReady) {
		writeError(w, r, http.StatusConflict, "this support bundle is not ready, failed, or has expired")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "support_bundle.download", "support_bundle", b.ID.String(), map[string]any{
		"sha256": b.SHA256, "size_bytes": b.SizeBytes,
	})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="dssone-support-%s.zip"`, b.CreatedAt.UTC().Format("20060102-150405")))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-SHA256", b.SHA256)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}

// registerJobHandlers wires the job kinds this server builds.
func (s *Server) registerJobHandlers() {
	s.jobs.Handle(jobKindSupportBundle, s.buildSupportBundleJob)
}

// Jobs is the background job runner, for the caller to Run.
func (s *Server) Jobs() *jobs.Runner { return s.jobs }

func (s *Server) buildSupportBundleJob(ctx context.Context, job store.Job) (any, error) {
	var payload struct {
		BundleID string `json:"bundle_id"`
	}
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return nil, fmt.Errorf("%w: payload: %v", jobs.ErrPermanent, err)
	}
	id, err := uuid.Parse(payload.BundleID)
	if err != nil {
		return nil, fmt.Errorf("%w: bundle id: %v", jobs.ErrPermanent, err)
	}
	b, err := s.db.GetSupportBundle(ctx, job.TenantID, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: bundle %s no longer exists", jobs.ErrPermanent, id)
	}
	if err != nil {
		return nil, err
	}
	in := s.collectSupportBundle(ctx, job.TenantID, b.Sections)
	res, err := supportbundle.Build(in)
	if err != nil {
		_ = s.db.FailSupportBundle(ctx, job.TenantID, id, err.Error())
		return nil, fmt.Errorf("%w: %v", jobs.ErrPermanent, err)
	}
	if err := s.db.FinishSupportBundle(ctx, job.TenantID, id, res.Archive, res.SHA256, res.Redactions); err != nil {
		// On the last attempt, say so on the bundle rather than leaving the
		// owner watching "being prepared" for a job that is now dead.
		if job.Attempts >= job.MaxAttempts {
			_ = s.db.FailSupportBundle(context.WithoutCancel(ctx), job.TenantID, id, "could not store the bundle: "+err.Error())
		}
		return nil, err
	}
	return map[string]any{"bundle_id": id, "size_bytes": len(res.Archive), "redactions": res.Redactions}, nil
}

// collectSupportBundle gathers each consented section. A section that cannot
// be read is written as unavailable with the reason, rather than failing the
// whole bundle: a support bundle is most needed when something is broken.
func (s *Server) collectSupportBundle(ctx context.Context, tenantID uuid.UUID, sections []string) supportbundle.Input {
	in := supportbundle.Input{GeneratedAt: time.Now(), Tenant: tenantID.String(), Sections: sections}
	want := map[string]bool{}
	for _, sec := range sections {
		want[sec] = true
	}
	unavailable := func(err error) any { return map[string]any{"available": false, "error": err.Error()} }

	if want[supportbundle.SectionVersions] {
		v := map[string]any{
			"server_version": s.version, "server_commit": s.commit, "go": runtime.Version(),
			"os": runtime.GOOS, "arch": runtime.GOARCH, "single_tenant": s.singleTenant,
			"latest_migration_in_binary": store.LatestMigration(),
		}
		if agents, err := s.db.AgentVersionsByRing(ctx, tenantID); err == nil {
			v["agent_versions_by_ring"] = agents
		} else {
			v["agent_versions_by_ring"] = unavailable(err)
		}
		in.Versions = v
	}
	if want[supportbundle.SectionHealth] {
		h := map[string]any{}
		if err := s.db.AppPool().Ping(ctx); err != nil {
			h["database"] = "unreachable: " + err.Error()
		} else {
			h["database"] = "ok"
		}
		if st, err := s.licensing.State(ctx); err == nil {
			h["licence"] = st
		}
		h["feature_flags"] = s.flags.For(ctx, tenantID)
		if s.singleTenant {
			// The breakers name hosts. On a private deployment every host is
			// this customer's; on the shared service they are other tenants'.
			h["circuit_breakers"] = s.breakers.Snapshot()
		} else {
			open := 0
			for _, b := range s.breakers.Snapshot() {
				if b.State != "closed" {
					open++
				}
			}
			h["circuit_breakers_open_service_wide"] = open
		}
		in.Health = h
	}
	if want[supportbundle.SectionMigrations] {
		if plan, err := s.db.MigrationStatus(ctx); err == nil {
			in.Migrations = plan
		} else {
			in.Migrations = unavailable(err)
		}
	}
	if want[supportbundle.SectionQueues] {
		q := map[string]any{}
		if stats, err := s.db.JobQueueStatsFor(ctx, tenantID); err == nil {
			q["workspace"] = stats
		} else {
			q["workspace"] = unavailable(err)
		}
		if s.singleTenant {
			if stats, err := s.db.JobQueueStats(ctx); err == nil {
				q["deployment_jobs"] = stats
			}
			if stats, err := s.db.PatchQueueStats(ctx, time.Now()); err == nil {
				q["deployment_patch"] = stats
			}
		}
		in.Queues = q
	}
	if want[supportbundle.SectionConfig] && s.singleTenant {
		in.Config = serverConfigForBundle()
	}
	if want[supportbundle.SectionLogs] && s.singleTenant {
		in.Logs = s.logRing.Lines()
		if s.logRing == nil {
			in.Notes = append(in.Notes, "This server was started without the recent-log buffer; logs.jsonl is empty.")
		}
	}
	if !s.singleTenant {
		in.Notes = append(in.Notes, "Configuration and logs are not included on the shared service.")
	}
	return in
}

// serverConfigForBundle is the process's own settings: DLP_* and the few
// other variables the server reads, and its command line. Values are
// redacted by name and by shape in supportbundle.Build.
func serverConfigForBundle() map[string]string {
	out := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.HasPrefix(k, "DLP_") || strings.HasPrefix(k, "DSSONE_") || strings.HasPrefix(k, "BLOB_") ||
			k == "AWS_REGION" || strings.HasPrefix(k, "AWS_ACCESS") || strings.HasPrefix(k, "AWS_SECRET") {
			out[k] = v
		}
	}
	out["argv"] = strings.Join(supportbundle.RedactArgs(os.Args), " ")
	return out
}
