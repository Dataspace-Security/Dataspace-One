package isolation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
)

// A release from the command line reaches the running agent through two
// files in its data directory, which only an administrator can write: the
// request (the code typed) and the result. The agent checks the code itself,
// exactly as it checks one typed into the browser block panel, so writing a
// request proves nothing on its own.

// ReleaseRequest is what `dssone-agent isolation release` leaves for the agent.
type ReleaseRequest struct {
	Code string    `json:"code"`
	At   time.Time `json:"at"`
}

// ReleaseResult is the agent's answer.
type ReleaseResult struct {
	OK      bool      `json:"ok"`
	Message string    `json:"message"`
	At      time.Time `json:"at"`
}

// serveReleaseRequest answers a pending request, if there is one.
func (m *Manager) serveReleaseRequest(ctx context.Context) {
	if m.opt.Dir == "" {
		return
	}
	path := filepath.Join(m.opt.Dir, ReleaseRequestFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	_ = os.Remove(path)
	var req ReleaseRequest
	res := ReleaseResult{At: m.opt.Now()}
	if err := json.Unmarshal(raw, &req); err != nil {
		res.Message = "the release request could not be read"
	} else if err := m.ReleaseWithCode(ctx, req.Code); err != nil {
		res.Message = ReleaseMessage(err)
	} else {
		res.OK, res.Message = true, ReleaseMessage(nil)
	}
	data, _ := json.Marshal(res)
	_ = writeReplace(filepath.Join(m.opt.Dir, ReleaseResultFile), data)
}

// writeReplace writes data to path so that a reader polling for path sees
// either nothing or the whole file, never a half-written one. The request
// and the result are each written by one process while the other polls for
// them; a plain WriteFile could be read part-way through, which turned a good
// code into "the release request could not be read" and deleted the request.
// The temporary file sits in the same directory, so the rename stays on one
// filesystem and replaces path in one step (on Windows too).
func writeReplace(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".release-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// ReleaseMessage is what a person is told about a release code.
func ReleaseMessage(err error) string {
	switch {
	case err == nil:
		return "Released: network access is restored."
	case errors.Is(err, ErrNotIsolated):
		return "This computer is not isolated."
	case errors.Is(err, exceptioncode.ErrMalformed):
		return "That does not look like a release code. It is twelve letters and numbers, like ABCD-EFGH-JKMN."
	case errors.Is(err, exceptioncode.ErrExpired):
		return "That release code has expired. Ask your helpdesk for a new one."
	case errors.Is(err, exceptioncode.ErrTooLong):
		return "That code cannot be checked: this computer's clock may be wrong."
	case errors.Is(err, ErrTooManyTries):
		return "Too many codes that did not work. Wait a few minutes and try again."
	case errors.Is(err, ErrNoKey):
		return "This computer cannot check release codes; it has not received what it needs from your organisation."
	case errors.Is(err, exceptioncode.ErrInvalid):
		return "That code is not valid for this computer's isolation. Check it with your helpdesk."
	}
	return "The release could not be completed: " + err.Error()
}

// RequestRelease is the command line's half: leave the request and wait up
// to wait for the running agent's answer. answered is false (with a nil
// error) when no agent picked it up in time.
func RequestRelease(dir, code string, wait time.Duration) (res ReleaseResult, answered bool, err error) {
	resPath := filepath.Join(dir, ReleaseResultFile)
	_ = os.Remove(resPath)
	data, _ := json.Marshal(ReleaseRequest{Code: code, At: time.Now()})
	reqPath := filepath.Join(dir, ReleaseRequestFile)
	if err := writeReplace(reqPath, data); err != nil {
		return ReleaseResult{}, false, err
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(resPath); err == nil {
			_ = os.Remove(resPath)
			if err := json.Unmarshal(raw, &res); err != nil {
				return ReleaseResult{}, false, err
			}
			return res, true, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	// Nobody picked it up; do not leave it for an agent that starts later.
	_ = os.Remove(reqPath)
	return ReleaseResult{}, false, nil
}

// Status is what the state file says, for `dssone-agent isolation status`.
type Status struct {
	Isolated    bool
	IsolationID string
	Until       time.Time
	AppliedAt   time.Time
	Backend     string
	// Scope is who besides the agent can reach the control plane and its
	// proxy (a protocol.IsolationScope value; ScopeWords says it).
	Scope   string
	OrgName string
	// Verified says the ops document in the file checks out.
	Verified bool
	// Pending is how many reports are waiting to reach the control plane.
	Pending int
}

// ReadStatus reads the state file without touching anything.
func ReadStatus(dir string, pinned []byte, deviceID string) (Status, error) {
	raw, err := os.ReadFile(filepath.Join(dir, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return Status{}, nil
	}
	if err != nil {
		return Status{}, err
	}
	var p persisted
	if err := json.Unmarshal(raw, &p); err != nil {
		return Status{}, err
	}
	st := Status{Pending: len(p.Pending)}
	if p.Signed != nil {
		if doc, err := p.Signed.Open(pinned, deviceID); err == nil {
			st.Verified = true
			st.OrgName = doc.OrgName
		}
	}
	if p.Applied != nil {
		st.Isolated, st.IsolationID = true, p.Applied.ID
		st.Until, st.AppliedAt, st.Backend = p.Applied.Until, p.Applied.AppliedAt, p.Applied.Backend
		st.Scope = p.Applied.Scope
	}
	return st, nil
}
