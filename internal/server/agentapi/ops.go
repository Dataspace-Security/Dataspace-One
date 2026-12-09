package agentapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// IT operations on the agent listener (Phase 8):
//
//	GET  protocol.OpsPath              the device's signed ops document
//	POST protocol.OpsIsolationPath     what the device did about an isolation
//	PUT  protocol.RetrievalUploadPath  a retrieved file's bytes
//	POST protocol.FIMReportPath        the quiet-FIM roll-up
//
// The device is always the one on the certificate. A report about another
// device's isolation or retrieval changes nothing, because every write is
// scoped to (tenant, device, id).

// retrievalUploadPrefix is how limitBody recognises an upload, whose cap is
// the retrieval's own rather than the listener's 64 KB.
const retrievalUploadPrefix = "/api/agent/v1/retrievals/"

// maxRetrievalUpload is the hard ceiling on any upload, whatever a tenant set.
const maxRetrievalUpload = itops.MaxRetrievalMB << 20

// retrievalReadWindow is how long one upload may take to arrive. The
// listener's ReadTimeout is sized for JSON; a 100 MB file over a slow link
// needs longer, and only this route gets it.
const retrievalReadWindow = 30 * time.Minute

// maxFIMGroups bounds one report.
const maxFIMGroups = 2000

// SetITOps wires the IT-operations routes. Set once at startup; until then
// they answer 503.
func (s *Server) SetITOps(svc *itops.Service) { s.itops = svc }

func (s *Server) handleOps(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if !s.itops.Ready() {
		writeError(w, http.StatusServiceUnavailable, "IT operations are not configured on this server")
		return
	}
	doc, err := s.itops.Document(r.Context(), device.TenantID, device.DeviceID)
	if err != nil {
		s.log.Error("ops document", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleIsolationReport(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.itops == nil {
		writeError(w, http.StatusServiceUnavailable, "IT operations are not configured on this server")
		return
	}
	var rep protocol.IsolationReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	id, err := uuid.Parse(rep.IsolationID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed isolation_id")
		return
	}
	switch rep.State {
	case protocol.IsolationStateApplied, protocol.IsolationStateFailed,
		protocol.IsolationStateReleased, protocol.IsolationStateExpired:
	default:
		writeError(w, http.StatusBadRequest, "unknown isolation state")
		return
	}
	// An unknown scope is dropped rather than refused: the report is still
	// what the device did, and the console shows the scope as not reported.
	if !protocol.ValidIsolationScope(rep.ControlPathScope) {
		rep.ControlPathScope = ""
	}
	at := rep.At.UTC()
	if at.IsZero() || at.After(time.Now().Add(time.Hour)) {
		at = time.Now().UTC()
	}
	iso, changed, err := s.db.RecordIsolationReport(r.Context(), device.TenantID, device.DeviceID, store.IsolationReportInput{
		IsolationID: id, State: rep.State, Method: rep.Method, At: at,
		Backend: clipString(rep.Backend, 40), Error: clipString(rep.Error, 1000),
		ControlPathScope: rep.ControlPathScope,
	})
	if errors.Is(err, store.ErrNotIsolated) {
		// Not this device's isolation, or long gone. Acknowledged, so the
		// agent stops resending it; nothing was changed.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		s.log.Error("isolation report", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if changed {
		s.isolationReported(r.Context(), device, iso, rep)
	}
	w.WriteHeader(http.StatusNoContent)
}

// isolationReported audits and announces a change the device made or saw.
func (s *Server) isolationReported(ctx context.Context, device tenancy.Device, iso store.DeviceIsolation, rep protocol.IsolationReport) {
	host := s.hostname(ctx, device)
	action, title, body := "", "", ""
	switch rep.State {
	case protocol.IsolationStateApplied:
		action = "device.isolation.applied"
		title = host + " is isolated"
		body = fmt.Sprintf("%s applied the isolation (%s) and stays cut off until %s.", host, iso.Backend,
			iso.ExpiresAt.Format(time.RFC1123))
		switch iso.ControlPathScope {
		case protocol.IsolationScopeRoot:
			body += " Any program running as root on it can still reach the control plane and its proxy."
		case protocol.IsolationScopeAccount:
			body += " Any program running as the agent's account on it can still reach the control plane and its proxy."
		case protocol.IsolationScopeAll:
			body += " Every program on it can still reach the control plane and its proxy: its firewall cannot limit them to the agent."
		}
	case protocol.IsolationStateFailed:
		action = "device.isolation.failed"
		title = host + " could not be isolated"
		body = fmt.Sprintf("%s could not apply the isolation: %s", host, iso.LastError)
	case protocol.IsolationStateReleased:
		action = "device.isolation.released"
		title = host + " is back on the network"
		if iso.ReleaseMethod == protocol.IsolationReleaseOfflineCode {
			body = host + " was released on the device with an offline release code."
		} else {
			body = host + " lifted its isolation (" + iso.ReleaseMethod + ")."
		}
	case protocol.IsolationStateExpired:
		action = "device.isolation.expired"
		title = host + " is back on the network"
		body = host + "'s isolation reached its end time."
	}
	detail, _ := json.Marshal(map[string]any{
		"isolation": iso.ID.String(), "hostname": host, "method": rep.Method,
		"backend": iso.Backend, "error": iso.LastError, "control_path_scope": iso.ControlPathScope,
	})
	if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID: device.TenantID, ActorEmail: "device:" + host, Action: action,
		TargetType: "device", TargetID: device.DeviceID.String(), Detail: detail,
	}); err != nil {
		s.log.Warn("audit isolation report", "err", err, "device_id", device.DeviceID)
	}
	s.itops.Notify(ctx, device.TenantID, notify.DeviceIsolated, notify.Payload{Title: title, Body: body, Link: "/devices"})
}

func (s *Server) hostname(ctx context.Context, device tenancy.Device) string {
	d, err := s.db.DeviceByID(ctx, device.TenantID, device.DeviceID)
	if err != nil || d.Hostname == "" {
		return device.DeviceID.String()
	}
	return d.Hostname
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Server) handleRetrievalUpload(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if !s.itops.Ready() {
		writeError(w, http.StatusServiceUnavailable, "IT operations are not configured on this server")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed retrieval id")
		return
	}
	want := strings.ToLower(strings.TrimSpace(r.Header.Get(protocol.RetrievalSHA256Header)))
	if !sha256Hex.MatchString(want) {
		writeError(w, http.StatusBadRequest, "the upload needs its SHA-256 in "+protocol.RetrievalSHA256Header)
		return
	}
	ret, err := s.db.PendingRetrievalFor(r.Context(), device.TenantID, device.DeviceID, id)
	if errors.Is(err, store.ErrRetrievalNotFound) {
		writeError(w, http.StatusNotFound, "no retrieval is waiting for that file")
		return
	}
	if err != nil {
		s.log.Error("pending retrieval", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if on, err := s.retrievalOn(r.Context(), device.TenantID); err != nil || !on {
		writeError(w, http.StatusForbidden, "file retrieval is switched off for this workspace")
		return
	}
	if r.ContentLength > ret.MaxBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "the file is larger than this workspace's limit")
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(retrievalReadWindow))
	body, err := io.ReadAll(io.LimitReader(r.Body, ret.MaxBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "the upload did not arrive whole")
		return
	}
	if int64(len(body)) > ret.MaxBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "the file is larger than this workspace's limit")
		return
	}
	sum := sha256.Sum256(body)
	got := hex.EncodeToString(sum[:])
	if got != want {
		writeError(w, http.StatusBadRequest, "the upload does not match its SHA-256")
		return
	}
	sealed, err := s.itops.Seal(r.Context(), body)
	if err != nil {
		s.log.Error("seal retrieved file", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	done, err := s.db.CompleteRetrieval(r.Context(), device.TenantID, device.DeviceID, id, int64(len(body)), got, sealed)
	if errors.Is(err, store.ErrRetrievalNotFound) {
		writeError(w, http.StatusNotFound, "no retrieval is waiting for that file")
		return
	}
	if errors.Is(err, store.ErrQuota) {
		// The workspace's storage quota (0534). 413 so the agent stops
		// retrying a file that will not fit; the analyst sees the
		// retrieval stay requested until it expires.
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if err != nil {
		s.log.Error("store retrieved file", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	host := s.hostname(r.Context(), device)
	detail, _ := json.Marshal(map[string]any{
		"retrieval": done.ID.String(), "incident": done.IncidentID.String(), "path": done.Path,
		"size": len(body), "sha256": got,
	})
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: device.TenantID, ActorEmail: "device:" + host, Action: "file.retrieve.uploaded",
		TargetType: "retrieval", TargetID: done.ID.String(), Detail: detail,
	}); err != nil {
		s.log.Warn("audit retrieval upload", "err", err, "device_id", device.DeviceID)
	}
	if err := s.db.AddSystemIncidentNote(r.Context(), device.TenantID, done.IncidentID, "device:"+host,
		fmt.Sprintf("Received the original file %s (%d bytes, SHA-256 %s).", done.Path, len(body), got)); err != nil {
		s.log.Warn("incident note for a retrieval", "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) retrievalOn(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	c, err := s.db.GetTenantCapability(ctx, tenantID, protocol.CapabilityFileRetrieval)
	return c.Enabled, err
}

// retrievalCommandFailed records a retrieve_file command the device answered
// with an error -- a file too big, gone, or not a regular file -- on the
// retrieval it was for. Called from handleCommandResult; best effort.
func (s *Server) retrievalCommandFailed(ctx context.Context, device tenancy.Device, commandID uuid.UUID, reason string) {
	if s.itops == nil {
		return
	}
	ret, ok, err := s.db.FailRetrievalByCommand(ctx, device.TenantID, device.DeviceID, commandID, reason)
	if err != nil {
		s.log.Warn("record failed retrieval", "err", err, "device_id", device.DeviceID)
		return
	}
	if !ok {
		return
	}
	if err := s.db.AddSystemIncidentNote(ctx, device.TenantID, ret.IncidentID, "device:"+s.hostname(ctx, device),
		fmt.Sprintf("Could not retrieve %s: %s", ret.Path, clipString(reason, 500))); err != nil {
		s.log.Warn("incident note for a failed retrieval", "err", err)
	}
}

// retrievalCommandAnswered keeps what the device says about telling the person
// at it, on the retrieval its command was for. A command that is not a
// retrieval's matches nothing and is left alone. Best effort.
func (s *Server) retrievalCommandAnswered(ctx context.Context, device tenancy.Device, commandID uuid.UUID, result json.RawMessage) {
	if s.itops == nil || len(result) == 0 {
		return
	}
	var res protocol.RetrieveFileResult
	if err := json.Unmarshal(result, &res); err != nil {
		return
	}
	if _, err := s.db.RecordRetrievalNotified(ctx, device.TenantID, device.DeviceID, commandID, res.Notified, res.NotifyReason); err != nil {
		s.log.Warn("record retrieval notified", "err", err, "device_id", device.DeviceID)
	}
}

var fimDay = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func (s *Server) handleFIMReport(w http.ResponseWriter, r *http.Request) {
	device, err := tenancy.DeviceFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "client certificate required")
		return
	}
	if s.itops == nil {
		writeError(w, http.StatusServiceUnavailable, "IT operations are not configured on this server")
		return
	}
	var rep protocol.FIMReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request")
		return
	}
	if len(rep.Groups) > maxFIMGroups {
		writeError(w, http.StatusBadRequest, "too many groups in one report")
		return
	}
	c, err := s.db.GetTenantCapability(r.Context(), device.TenantID, protocol.CapabilityFIM)
	if err != nil {
		s.log.Error("fim capability", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !c.Enabled {
		// Switched off since the device last looked: take nothing, and say
		// it was taken so the device does not retry.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	groups := make([]store.FIMGroup, 0, len(rep.Groups))
	for _, g := range rep.Groups {
		ng, err := validFIMGroup(g)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		groups = append(groups, ng)
	}
	fresh, err := s.db.UpsertFIMGroups(r.Context(), device.TenantID, device.DeviceID, groups)
	if err != nil {
		s.log.Error("fim report", "err", err, "device_id", device.DeviceID)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if len(fresh) > 0 {
		host := s.hostname(r.Context(), device)
		for _, day := range fresh {
			n := 0
			for _, g := range groups {
				if g.Day == day && g.Count > g.SuppressedCount {
					n++
				}
			}
			s.itops.Notify(r.Context(), device.TenantID, notify.FIMChanges, notify.Payload{
				Title: "Watched files changed on " + host,
				Body:  fmt.Sprintf("%d watched file(s) changed on %s on %s. See Devices, File integrity.", n, host, day),
				Link:  "/fim",
			})
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func validFIMGroup(g protocol.FIMGroup) (store.FIMGroup, error) {
	if !fimDay.MatchString(g.Day) {
		return store.FIMGroup{}, errors.New("a group's day must be YYYY-MM-DD")
	}
	day, err := time.Parse("2006-01-02", g.Day)
	if err != nil || day.After(time.Now().UTC().Add(48*time.Hour)) {
		return store.FIMGroup{}, errors.New("a group's day is not a real recent day")
	}
	if g.Path == "" || len(g.Path) > 4096 || strings.ContainsRune(g.Path, 0) {
		return store.FIMGroup{}, errors.New("a group's path is missing or too long")
	}
	switch g.Kind {
	case protocol.FIMChanged, protocol.FIMCreated, protocol.FIMDeleted, protocol.FIMPermissions:
	default:
		return store.FIMGroup{}, errors.New("unknown change kind")
	}
	if g.Count < 1 || g.SuppressedCount < 0 || g.SuppressedCount > g.Count {
		return store.FIMGroup{}, errors.New("a group's counts are inconsistent")
	}
	switch g.Suppressed {
	case "", protocol.FIMSuppressedPackageManager, protocol.FIMSuppressedAgentUpdate:
	default:
		return store.FIMGroup{}, errors.New("unknown suppression reason")
	}
	category := clipString(strings.TrimSpace(g.Category), 40)
	if category == "" {
		category = "custom"
	}
	first, last := g.FirstAt.UTC(), g.LastAt.UTC()
	if first.IsZero() {
		first = day
	}
	if last.Before(first) {
		last = first
	}
	out := store.FIMGroup{
		Day: g.Day, Path: g.Path, Kind: g.Kind, Category: category, Count: g.Count,
		SuppressedCount: g.SuppressedCount, Suppressed: g.Suppressed, FirstAt: first, LastAt: last,
	}
	fimDetail(&out, g)
	return out, nil
}

var (
	fimHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fimMode = regexp.MustCompile(`^[0-7]{3,4}$`)
)

// fimDetail copies the change detail a newer agent sends, keeping only what
// has the documented shape: a malformed hash or mode is dropped rather than
// stored, and the sensitive-data counts are bounded.
func fimDetail(out *store.FIMGroup, g protocol.FIMGroup) {
	hash := func(s string) string {
		s = strings.ToLower(s)
		if fimHash.MatchString(s) {
			return s
		}
		return ""
	}
	mode := func(s string) string {
		if fimMode.MatchString(s) {
			return s
		}
		return ""
	}
	out.SHA256Before, out.SHA256After = hash(g.SHA256Before), hash(g.SHA256After)
	out.ModeBefore, out.ModeAfter = mode(g.ModeBefore), mode(g.ModeAfter)
	out.Owner = clipString(strings.TrimSpace(g.Owner), 128)
	var ms []protocol.MatchSummary
	for _, m := range g.Matches {
		if len(ms) == 20 {
			break
		}
		d := clipString(strings.TrimSpace(m.Detector), 64)
		if d == "" || m.Count <= 0 {
			continue
		}
		ms = append(ms, protocol.MatchSummary{Detector: d, Count: m.Count, Confidence: m.Confidence})
	}
	if len(ms) > 0 {
		if raw, err := json.Marshal(ms); err == nil {
			out.Matches = raw
		}
	}
}

// clipString cuts s to at most n bytes on a rune boundary.
func clipString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}
