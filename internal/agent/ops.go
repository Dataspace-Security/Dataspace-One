package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/isolation"
	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/agent/quietfim"
	"github.com/dataspace-security/dssone/internal/agent/selfupdate"
	"github.com/dataspace-security/dssone/internal/agent/service"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/extract"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// IT operations (Phase 8): the ops document, network isolation, file
// retrieval for an incident and quiet file-integrity monitoring.
//
// Each of these is switched on per tenant by an owner, and the device holds
// the switches in the signed ops document (internal/agent/isolation): a
// command for a capability the document says is off is refused here,
// whatever the command says. The document is polled every
// DefaultOpsInterval (opsIsolatedInterval while isolated, so a release lands
// quickly) and also arrives inside the isolate and release commands.

// DefaultOpsInterval is how often the device fetches its ops document.
const DefaultOpsInterval = 5 * time.Minute

// opsIsolatedInterval is the poll while isolated.
const opsIsolatedInterval = time.Minute

// newOps builds the isolation manager and the quiet FIM monitor. Called from
// New once a exists, since both report through its client.
func (a *Agent) newOps(exe string) {
	a.ops = isolation.Open(isolation.Options{
		Dir:       a.cfg.DataDir,
		DeviceID:  a.id.DeviceID,
		Pinned:    a.id.BundleSigningKey,
		ServerURL: a.cfg.ServerURL,
		Proxy:     a.cfg.Proxy,
		// When no explicit proxy is set the control plane rides the
		// environment and system proxies; those must stay reachable too.
		EffectiveProxy: func() string {
			if a.cfg.Proxy != "" {
				return ""
			}
			if p := client.EffectiveProxy(a.cfg.ServerURL); p != nil {
				return p.String()
			}
			return ""
		},
		Report: func(ctx context.Context, r protocol.IsolationReport) error {
			return a.api().ReportIsolation(ctx, r)
		},
		Notify: a.tellUser,
		Log:    a.log,
	})
	agentMarkers := []string{filepath.Join(selfupdate.Dir(a.cfg.DataDir), "state.json")}
	if exe != "" {
		agentMarkers = append(agentMarkers, exe)
	}
	a.quietFIM = quietfim.New(quietfim.Options{
		DataDir: a.cfg.DataDir,
		Settings: func() (bool, []string) {
			s := a.ops.Settings()
			return s.Capabilities.FIM && s.FIM.Enabled, s.FIM.ExtraPaths
		},
		Post: func(ctx context.Context, r protocol.FIMReport) error {
			return a.api().PostFIM(ctx, r)
		},
		// A server older than the permissions kind refuses a report with
		// one in it; the monitor then sends it without them.
		Refused: client.IsBadRequest,
		// The administrator's options per path; only in force while FIM is.
		Watches: func() []protocol.FIMWatch {
			return a.ops.Settings().FIM.Watches
		},
		Scan:         a.scanForFIM,
		AgentFiles:   agentServiceFiles(),
		AgentMarkers: agentMarkers,
		Log:          a.log,
	})
}

// fimScanBytes bounds the read of one changed file scanned for FIM.
const fimScanBytes = 8 << 20

// scanForFIM counts sensitive data in a changed watched file, with the same
// detectors the decision loop runs. Only the counts leave the device; the
// file itself, and what matched in it, stay here.
//
// It runs under the FIM monitor's lock, on a path in a watched directory
// whoever the watch is about can write to: only a regular file is opened, a
// symlink is not followed, and a FIFO swapped in is refused without waiting
// for a writer (quietfim.OpenRegular), so nothing placed there can stall
// every later check and report.
func (a *Agent) scanForFIM(path string) []protocol.MatchSummary {
	f, err := quietfim.OpenRegular(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, fimScanBytes))
	if err != nil || len(raw) == 0 {
		return nil
	}
	opts := detection.DefaultOptions()
	opts.MaxBytes = fimScanBytes
	content := string(raw)
	if x, ok := extract.Text(raw, fimScanBytes); ok {
		opts.Container, content = content, x.Text
	}
	reg := a.loop.Detectors()
	if reg == nil {
		return nil
	}
	found := reg.Scan(content, opts)
	out := make([]protocol.MatchSummary, 0, len(found.Counts))
	for detector, count := range found.Counts {
		if count > 0 {
			out = append(out, protocol.MatchSummary{Detector: detector, Count: count, Confidence: found.Confidence[detector]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// agentServiceFiles are the agent's own service definitions.
func agentServiceFiles() []string {
	switch runtime.GOOS {
	case "linux":
		return []string{"/etc/systemd/system/" + service.UnitName + ".service"}
	case "darwin":
		return []string{"/Library/LaunchDaemons/" + service.Label + ".plist"}
	}
	return nil
}

// showNotice puts a notice on the device's screen and says why it could not;
// a variable so a test can stand in for each outcome.
var showNotice = patchengine.ShowNotice

// notifyUser shows a notice to the person at the device and returns why it
// was not shown (empty when the OS accepted it for the console session).
// Only Windows has a desktop notifier; elsewhere the notice goes to the log
// (isolation also writes its status file) and the answer is no_notifier.
func (a *Agent) notifyUser(title, message string) patchengine.NoticeReason {
	a.log.Info("user notice", "title", title, "message", message)
	r := showNotice(context.Background(), title, message)
	if r != patchengine.NoticeShown {
		a.log.Debug("notice not shown", "reason", string(r))
	}
	return r
}

// recordNotice puts the outcome of the notice on the retrieval's answer.
func recordNotice(res *protocol.RetrieveFileResult, reason patchengine.NoticeReason) {
	res.Notified = reason == patchengine.NoticeShown
	res.NotifyReason = string(reason)
}

// tellUser is notifyUser for callers that do not need the outcome.
func (a *Agent) tellUser(title, message string) { a.notifyUser(title, message) }

// opsLoop keeps the ops document current until ctx ends.
func (a *Agent) opsLoop(ctx context.Context) {
	for {
		err := a.refreshOps(ctx)
		if errors.Is(err, client.ErrUnauthorized) {
			if !a.waitAfterRejection(ctx) {
				return
			}
			continue
		}
		wait := DefaultOpsInterval
		if _, _, isolated := a.ops.Isolated(); isolated {
			wait = opsIsolatedInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (a *Agent) refreshOps(ctx context.Context) error {
	signed, err := a.api().Ops(ctx)
	switch {
	case errors.Is(err, client.ErrUnauthorized):
		return err
	case errors.Is(err, client.ErrOpsUnavailable):
		return nil
	case err != nil:
		a.log.Debug("ops fetch failed", "err", err)
		return nil
	}
	if _, err := a.ops.Apply(ctx, signed); err != nil && !errors.Is(err, isolation.ErrStale) {
		a.log.Warn("ops document not fully applied", "err", err)
	}
	return nil
}

// answerIsolation applies the signed ops document an isolate or release
// command carries. The command has no authority of its own: the document is
// verified exactly as a polled one is.
func (a *Agent) answerIsolation(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	var signed protocol.SignedOpsSettings
	if err := json.Unmarshal(payload, &signed); err != nil {
		return protocol.CommandResult{Error: "malformed isolation payload"}
	}
	res, err := a.ops.Apply(ctx, signed)
	if err != nil && !errors.Is(err, isolation.ErrStale) {
		return protocol.CommandResult{Error: err.Error()}
	}
	body, err := json.Marshal(res)
	if err != nil {
		return protocol.CommandResult{Error: "could not encode isolation result"}
	}
	return protocol.CommandResult{Result: body}
}

// maxRetrievalBytes is the most the device sends whatever a command asks.
const maxRetrievalBytes = 512 << 20

// answerRetrieveFile uploads one file an incident named. The command carries
// no authority of its own: the one path it may read arrives sealed in a
// retrieval grant signed under the key the agent pinned at enrolment, and
// key material the agent holds (the mTLS device key, the offline-code key)
// is denied outright, whatever the grant says.
func (a *Agent) answerRetrieveFile(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	var p protocol.RetrieveFilePayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed retrieve_file payload"}
	}
	settings := a.ops.Settings()
	if !settings.Capabilities.FileRetrieval {
		return protocol.CommandResult{Error: "file retrieval is switched off for this organisation"}
	}
	// The grant is the only path the agent will read: a retrieval without one
	// that verifies under the pinned key is refused, whatever the command says.
	allow, why, err := a.authorizeRetrieval(p)
	if err != nil {
		return protocol.CommandResult{Error: why}
	}
	res, err := retrieveFile(ctx, p, allow, func(ctx context.Context, body io.Reader, size int64, sum string) error {
		return a.api().UploadRetrieval(ctx, p.RetrievalID, body, size, sum)
	})
	if err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}
	if p.NotifyUser {
		org := p.OrgName
		if org == "" {
			org = settings.OrgName
		}
		if org == "" {
			org = "Your organisation"
		}
		// Notified is what happened, not what was asked: true only when the
		// OS took the notice for the console session. It says a notice
		// appeared, never that anyone read it.
		reason := a.notifyUser("A copy of a file was taken",
			fmt.Sprintf("%s took a copy of %s for a security review.", org, filepath.Base(p.Path)))
		recordNotice(&res, reason)
	}
	a.log.Info("file retrieved for an incident", "retrieval_id", p.RetrievalID, "size", res.Size)
	body, err := json.Marshal(res)
	if err != nil {
		return protocol.CommandResult{Error: "could not encode retrieval result"}
	}
	return protocol.CommandResult{Result: body}
}

// authorizeRetrieval verifies the retrieval grant and returns the one path
// it allows, refused when the grant is missing, does not verify, names
// another device or retrieval, or reaches for key material the agent holds.
// Returns the allow-set to pass to retrieveFile and a human refusal when the
// retrieval must not run.
func (a *Agent) authorizeRetrieval(p protocol.RetrieveFilePayload) ([]string, string, error) {
	if p.Grant == nil {
		return nil, "the retrieval has no sealed grant, so it is refused", errors.New("no retrieval grant")
	}
	g, err := p.Grant.Open(ed25519.PublicKey(a.id.BundleSigningKey), a.id.DeviceID, p.RetrievalID)
	if err != nil {
		return nil, "the retrieval grant does not verify under the pinned key", err
	}
	if len(g.Allowed) == 0 {
		return nil, "the retrieval grant allows no path", errors.New("the grant names no path")
	}
	// The device key and the offline-code key must never be exfiltrated,
	// even under a valid grant. The agent refuses the whole retrieval when
	// its path, or a grant entry, is one of those.
	secret := isRetrievalDenied(a.cfg.DataDir, append([]string{p.Path}, g.Allowed...))
	if secret != "" {
		return nil, "the retrieval names key material the agent will not read: " + secret, errors.New("refused")
	}
	return g.Allowed, "", nil
}

// isRetrievalDenied reports the first path that is the agent's own key
// material -- the mTLS device key and certificate, the spool key, or the
// offline-code key -- and why. "" when none is.
func isRetrievalDenied(dataDir string, paths []string) string {
	// The agent's identity: the device key and its certificate. The offline-
	// code key sits in exceptions.json beside the exceptions store, and the
	// spool key guards the event spool.
	denied := map[string]string{
		filepath.Join(dataDir, "identity.json"):       "the device key and certificate",
		filepath.Join(dataDir, "spool.key"):           "the spool encryption key",
		filepath.Join(dataDir, "exceptions.json"):     "the offline-code key and exceptions",
		filepath.Join(dataDir, "exceptions.json.tmp"): "the offline-code key and exceptions",
		filepath.Join(dataDir, "config.json"):         "the agent configuration",
		filepath.Join(dataDir, "config.json.tmp"):     "the agent configuration",
	}
	for _, p := range paths {
		// Refuse the path itself and anything beneath the agent's data
		// directory: the whole tree is key material and agent state, not
		// incident evidence.
		clean := filepath.Clean(p)
		if clean == dataDir || strings.HasPrefix(clean, dataDir+string(filepath.Separator)) {
			if m, ok := denied[clean]; ok {
				return m
			}
			return "the agent's own data directory"
		}
		if m, ok := denied[p]; ok {
			return m
		}
	}
	return ""
}

// retrievalAllowed reports whether path is one of allow: the path the
// command asks for, cleaned the way the grant names it. An allow-set that is
// nil or empty allows nothing -- the caller's refusal already covers it, but
// this is the last gate before a read.
func retrievalAllowed(path string, allow []string) bool {
	clean := filepath.Clean(path)
	for _, a := range allow {
		if filepath.Clean(a) == clean {
			return true
		}
	}
	return false
}

// uploadFunc sends the file's bytes.
type uploadFunc func(ctx context.Context, body io.Reader, size int64, sum string) error

// retrieveFile checks, hashes and uploads one file against allow, the
// retrieval grant's bounded list of paths. The file is hashed in a first
// pass and sent in a second; a file that changes in between is refused
// rather than sent with a hash that does not match it. A path that is not
// in allow, or that is key material the agent holds, is refused before it
// is read.
func retrieveFile(ctx context.Context, p protocol.RetrieveFilePayload, allow []string, upload uploadFunc) (protocol.RetrieveFileResult, error) {
	if p.RetrievalID == "" || p.Path == "" {
		return protocol.RetrieveFileResult{}, errors.New("retrieval_id and path are required")
	}
	if !retrievalAllowed(p.Path, allow) {
		return protocol.RetrieveFileResult{}, errors.New("the path is not in this retrieval's grant")
	}
	limit := p.MaxBytes
	if limit <= 0 || limit > maxRetrievalBytes {
		limit = maxRetrievalBytes
	}
	fi, err := os.Lstat(p.Path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return protocol.RetrieveFileResult{}, errors.New("the file is no longer on this device")
	case err != nil:
		return protocol.RetrieveFileResult{}, fmt.Errorf("cannot read the file: %w", err)
	case fi.Mode()&os.ModeSymlink != 0:
		return protocol.RetrieveFileResult{}, errors.New("the path is a symbolic link; only a regular file is retrieved")
	case !fi.Mode().IsRegular():
		return protocol.RetrieveFileResult{}, errors.New("the path is not a regular file")
	case fi.Size() > limit:
		return protocol.RetrieveFileResult{}, fmt.Errorf("the file is %d bytes, over the %d-byte limit", fi.Size(), limit)
	}

	f, err := os.Open(p.Path)
	if err != nil {
		return protocol.RetrieveFileResult{}, fmt.Errorf("cannot open the file: %w", err)
	}
	defer f.Close()
	// The opened file must be the one checked: not swapped for a link or a
	// bigger file between Lstat and Open.
	ofi, err := f.Stat()
	if err != nil || !os.SameFile(fi, ofi) || !ofi.Mode().IsRegular() {
		return protocol.RetrieveFileResult{}, errors.New("the file changed while it was being read")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil {
		return protocol.RetrieveFileResult{}, fmt.Errorf("cannot read the file: %w", err)
	}
	if n > limit {
		return protocol.RetrieveFileResult{}, fmt.Errorf("the file grew past the %d-byte limit while it was read", limit)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return protocol.RetrieveFileResult{}, err
	}
	if err := upload(ctx, io.LimitReader(f, n), n, sum); err != nil {
		return protocol.RetrieveFileResult{}, err
	}
	return protocol.RetrieveFileResult{Size: n, SHA256: sum}, nil
}

// releaseIsolationCode tries a code typed into the browser block panel as an
// isolation release. handled is false when the device is not isolated, so
// the code goes on to be tried as an exception code.
func (a *Agent) releaseIsolationCode(code string) (msg string, ok, handled bool) {
	if a.ops == nil {
		return "", false, false
	}
	if _, _, isolated := a.ops.Isolated(); !isolated {
		return "", false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := a.ops.ReleaseWithCode(ctx, code)
	if errors.Is(err, exceptioncode.ErrInvalid) {
		// Not a release code for this isolation; perhaps an exception code.
		return "", false, false
	}
	return isolation.ReleaseMessage(err), err == nil, true
}
