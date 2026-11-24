package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/isolation"
	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/agent/quietfim"
	"github.com/dataspace-security/dssone/internal/agent/selfupdate"
	"github.com/dataspace-security/dssone/internal/agent/service"
	"github.com/dataspace-security/dssone/internal/exceptioncode"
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
		AgentFiles:   agentServiceFiles(),
		AgentMarkers: agentMarkers,
		Log:          a.log,
	})
}

// agentServiceFiles are the agent's own service definitions.
func agentServiceFiles() []string {
	switch runtime.GOOS {
	case "linux":
		return []string{"/etc/systemd/system/" + service.Name + ".service"}
	case "darwin":
		return []string{"/Library/LaunchDaemons/" + service.Label + ".plist"}
	}
	return nil
}

// tellUser shows a notice to the person at the device. Windows has a
// message box for it; elsewhere the agent has no user-facing surface, and
// the notice goes to the log (isolation also writes its status file).
func (a *Agent) tellUser(title, message string) {
	a.log.Info("user notice", "title", title, "message", message)
	if runtime.GOOS != "windows" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	if _, err := patchengine.NewPrompter().Ask(ctx, patchengine.Prompt{Title: title, Message: message}); err != nil {
		a.log.Debug("could not show the notice", "err", err)
	}
}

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

// answerRetrieveFile uploads one file an incident named, refusing anything
// that is not a regular file within the size the server will take.
func (a *Agent) answerRetrieveFile(ctx context.Context, payload json.RawMessage) protocol.CommandResult {
	var p protocol.RetrieveFilePayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed retrieve_file payload"}
	}
	settings := a.ops.Settings()
	if !settings.Capabilities.FileRetrieval {
		return protocol.CommandResult{Error: "file retrieval is switched off for this organisation"}
	}
	res, err := retrieveFile(ctx, p, func(ctx context.Context, body io.Reader, size int64, sum string) error {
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
		go a.tellUser("A copy of a file was taken",
			fmt.Sprintf("%s took a copy of %s for a security review.", org, filepath.Base(p.Path)))
		res.Notified = true
	}
	a.log.Info("file retrieved for an incident", "retrieval_id", p.RetrievalID, "size", res.Size)
	body, err := json.Marshal(res)
	if err != nil {
		return protocol.CommandResult{Error: "could not encode retrieval result"}
	}
	return protocol.CommandResult{Result: body}
}

// uploadFunc sends the file's bytes.
type uploadFunc func(ctx context.Context, body io.Reader, size int64, sum string) error

// retrieveFile checks, hashes and uploads one file. The file is hashed in a
// first pass and sent in a second; a file that changes in between is
// refused rather than sent with a hash that does not match it.
func retrieveFile(ctx context.Context, p protocol.RetrieveFilePayload, upload uploadFunc) (protocol.RetrieveFileResult, error) {
	if p.RetrievalID == "" || p.Path == "" {
		return protocol.RetrieveFileResult{}, errors.New("retrieval_id and path are required")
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
