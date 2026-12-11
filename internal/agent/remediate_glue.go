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
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/quarantine"
	"github.com/dataspace-security/dssone/internal/agent/usernote"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Discovery remediation (PRD 39): the agent's side of the remediate command.
//
// Each action changes or removes a person's file, so nothing here runs
// without a grant that verifies under the key pinned at enrolment, names this
// device and has not expired (protocol.SignedRemediationGrant.Open). A delete
// additionally needs the id of the change approval that allowed it inside the
// signed grant; Open refuses one without, whatever else is true.

// MovedNoteSuffix is the note left where a moved file was.
const MovedNoteSuffix = ".moved.txt"

// remediationVault is the part of the quarantine vault remediation uses, so
// tests can give it a fake.
type remediationVault interface {
	QuarantineNoted(path, policyID string, note func(quarantine.Entry) string) (quarantine.Entry, error)
	Release(id string) (quarantine.Entry, error)
}

// remediator performs verified grants. Its parts are fields so a test can
// run it with fakes and a temporary directory.
type remediator struct {
	pinned   ed25519.PublicKey
	deviceID string
	now      func() time.Time
	// encrypt encrypts a file in place and returns the encrypted copy's path.
	encrypt func(path string) (string, error)
	// vault is nil when this agent has no quarantine vault.
	vault remediationVault
}

func (a *Agent) remediator() *remediator {
	r := &remediator{
		pinned:   ed25519.PublicKey(a.id.BundleSigningKey),
		deviceID: a.id.DeviceID,
		now:      time.Now,
		encrypt:  a.encryptInPlace,
	}
	if a.vault != nil {
		r.vault = a.vault
	}
	return r
}

// answerRemediate is the command handler.
func (a *Agent) answerRemediate(_ context.Context, payload json.RawMessage) protocol.CommandResult {
	return a.remediator().answer(payload)
}

func (r *remediator) answer(payload json.RawMessage) protocol.CommandResult {
	var p protocol.RemediatePayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return protocol.CommandResult{Error: "malformed remediate payload"}
	}
	g, err := p.Grant.Open(r.pinned, r.deviceID, r.now())
	switch {
	case errors.Is(err, protocol.ErrRemediationNoApproval):
		return protocol.CommandResult{Error: "refused: a delete needs the approval of a second person, and this command carries none"}
	case errors.Is(err, protocol.ErrRemediationExpired):
		return protocol.CommandResult{Error: "refused: the remediation grant has expired"}
	case err != nil:
		return protocol.CommandResult{Error: "the remediation grant does not verify under the pinned key"}
	}
	res, err := r.perform(g)
	if err != nil {
		return protocol.CommandResult{Error: err.Error()}
	}
	res.ActionID, res.Action = g.ActionID, g.Action
	out, err := json.Marshal(res)
	if err != nil {
		return protocol.CommandResult{Error: "could not encode the remediation result"}
	}
	return protocol.CommandResult{Result: out}
}

// perform runs a verified grant.
func (r *remediator) perform(g protocol.RemediationGrant) (protocol.RemediateResult, error) {
	switch g.Action {
	case protocol.RemediateEncrypt:
		if _, err := regularFile(g.Path); err != nil {
			return protocol.RemediateResult{}, err
		}
		out, err := r.encrypt(g.Path)
		if err != nil {
			return protocol.RemediateResult{}, err
		}
		return protocol.RemediateResult{Path: out}, nil

	case protocol.RemediateMove:
		return moveToSecure(g.Path, g.DestDir)

	case protocol.RemediateRestoreMove:
		return restoreMoved(g.Path, g.RestoreTo, g.DestDir)

	case protocol.RemediateQuarantine:
		if r.vault == nil {
			return protocol.RemediateResult{}, errors.New("this agent has no quarantine vault")
		}
		if _, err := regularFile(g.Path); err != nil {
			return protocol.RemediateResult{}, err
		}
		e, err := r.vault.QuarantineNoted(g.Path, "", func(e quarantine.Entry) string { return quarantineNote(e, "") })
		if err != nil {
			return protocol.RemediateResult{}, err
		}
		return protocol.RemediateResult{QuarantineID: e.ID, SHA256: e.SHA256}, nil

	case protocol.RemediateRestoreQuarantine:
		if r.vault == nil {
			return protocol.RemediateResult{}, errors.New("this agent has no quarantine vault")
		}
		e, err := r.vault.Release(g.QuarantineID)
		if errors.Is(err, os.ErrNotExist) {
			return protocol.RemediateResult{}, errors.New("no such quarantined file on this device")
		}
		if err != nil {
			return protocol.RemediateResult{}, err
		}
		return protocol.RemediateResult{Path: e.OriginalPath, SHA256: e.SHA256}, nil

	case protocol.RemediateDelete:
		// Open already refused a delete without an approval; checked again
		// here so no future caller of perform can skip it.
		if strings.TrimSpace(g.ApprovalID) == "" {
			return protocol.RemediateResult{}, protocol.ErrRemediationNoApproval
		}
		if _, err := regularFile(g.Path); err != nil {
			return protocol.RemediateResult{}, err
		}
		sum, err := fileSHA256(g.Path)
		if err != nil {
			return protocol.RemediateResult{}, err
		}
		if err := os.Remove(g.Path); err != nil {
			return protocol.RemediateResult{}, err
		}
		return protocol.RemediateResult{SHA256: sum}, nil
	}
	return protocol.RemediateResult{}, fmt.Errorf("unsupported remediation action %q", g.Action)
}

// regularFile refuses anything but a regular file at an absolute path: a
// symlink is not followed (the grant names a path, not whatever it points to).
func regularFile(p string) (os.FileInfo, error) {
	if !filepath.IsAbs(p) {
		return nil, errors.New("the path is not absolute on this device")
	}
	fi, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("the file is no longer there")
		}
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("the path is not a regular file")
	}
	return fi, nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- a path named in a verified grant
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// within reports whether p is dir or inside it, after cleaning both.
func within(dir, p string) bool {
	dir, p = filepath.Clean(dir), filepath.Clean(p)
	if dir == p {
		return true
	}
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func movedNote(ref string) string {
	return "This file was moved to a secure location by your organisation's data protection team, " +
		"because it holds sensitive data.\n\nReference: " + ref +
		"\n\nAsk your IT or security team if you need it back; it can be restored for a limited time.\n"
}

// moveToSecure moves a file into destDir (created owner-only if missing),
// keeping its name and adding " (2)", " (3)" ... on a clash, and leaves a note
// where it was. Across volumes it copies, syncs and only then removes the
// original.
func moveToSecure(src, destDir string) (protocol.RemediateResult, error) {
	fi, err := regularFile(src)
	if err != nil {
		return protocol.RemediateResult{}, err
	}
	if !filepath.IsAbs(destDir) {
		return protocol.RemediateResult{}, errors.New("the secure folder is not an absolute path on this device")
	}
	if within(destDir, src) {
		return protocol.RemediateResult{}, errors.New("the file is already in the secure folder")
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return protocol.RemediateResult{}, fmt.Errorf("could not create the secure folder: %w", err)
	}
	base := filepath.Base(src)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	target := filepath.Join(destDir, base)
	for i := 2; ; i++ {
		if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
			break
		}
		if i > 999 {
			return protocol.RemediateResult{}, errors.New("too many files of this name in the secure folder")
		}
		target = filepath.Join(destDir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
	}
	sum, err := fileSHA256(src)
	if err != nil {
		return protocol.RemediateResult{}, err
	}
	if err := moveFile(src, target, fi.Mode().Perm()); err != nil {
		return protocol.RemediateResult{}, err
	}
	_, _ = usernote.Write(src+MovedNoteSuffix, []byte(movedNote(sum[:12])), fi) // never through a planted symlink; owned by the file's owner
	return protocol.RemediateResult{Path: target, SHA256: sum}, nil
}

// restoreMoved puts a moved file back. It moves nothing that is not inside
// the secure folder and never overwrites a file now at the original path.
func restoreMoved(from, to, destDir string) (protocol.RemediateResult, error) {
	if !filepath.IsAbs(to) || !filepath.IsAbs(destDir) {
		return protocol.RemediateResult{}, errors.New("the paths are not absolute on this device")
	}
	if !within(destDir, from) || filepath.Clean(destDir) == filepath.Clean(from) {
		return protocol.RemediateResult{}, errors.New("refused: the file to restore is not in the secure folder")
	}
	fi, err := regularFile(from)
	if err != nil {
		return protocol.RemediateResult{}, err
	}
	if _, err := os.Lstat(to); err == nil {
		return protocol.RemediateResult{}, errors.New("a file now exists at the original path; it was not overwritten")
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil { // #nosec G301 -- recreating the user's own folder
		return protocol.RemediateResult{}, err
	}
	sum, err := fileSHA256(from)
	if err != nil {
		return protocol.RemediateResult{}, err
	}
	if err := moveFile(from, to, fi.Mode().Perm()); err != nil {
		return protocol.RemediateResult{}, err
	}
	if nfi, err := os.Lstat(to + MovedNoteSuffix); err == nil && nfi.Mode().IsRegular() {
		_ = os.Remove(to + MovedNoteSuffix)
	}
	return protocol.RemediateResult{Path: to, SHA256: sum}, nil
}

// moveFile renames, or copies across volumes: the copy is written to a
// temporary name, synced and renamed into place before the source is removed,
// so a failure leaves the original where it was.
func moveFile(src, dst string, perm os.FileMode) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src) // #nosec G304 -- a path named in a verified grant
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm|0o200) // #nosec G304 -- inside the secure folder or the file's own folder
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	in.Close()
	if err := os.Remove(src); err != nil {
		_ = os.Remove(dst)
		return fmt.Errorf("could not remove the original: %w", err)
	}
	return nil
}
