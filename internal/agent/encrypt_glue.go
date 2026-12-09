package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/filecrypt"
	"github.com/dataspace-security/dssone/internal/policy"
)

// shouldEncrypt is a result whose file the agent encrypts where it is: an
// encrypt verdict that enforcement applied, on a local regular file, with a
// workspace key in hand. Without a key the operation is still stopped (the
// verdict blocks) and the event says why the file was not encrypted.
func (a *Agent) shouldEncrypt(result decision.Result) bool {
	if result.Verdict != policy.Encrypt || !result.Applied {
		return false
	}
	// A print job's path is its document name (see shouldQuarantine): the
	// job is cancelled, the printed-from file left alone.
	if result.Event.Channel == "print" {
		return false
	}
	p := result.Event.Object.Path
	if p == "" || !filepath.IsAbs(p) || filepath.Ext(p) == filecrypt.Extension {
		return false
	}
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

// encryptAndRecord encrypts the file in place, then spools the event naming
// the encrypted file, or why it could not be made. Off the decision path.
func (a *Agent) encryptAndRecord(result decision.Result, what string) {
	out, err := a.encryptInPlace(result.Event.Object.Path)
	if err == nil {
		result.Event.Verdict.EncryptedAs = out
		a.log.Info("encrypted a file", "path", out)
	} else {
		result.Event.Verdict.EncryptError = err.Error()
		a.log.Warn("could not encrypt a file; it was still stopped", "path", result.Event.Object.Path, "err", err)
	}
	if err := a.spool.Append(result.Event); err != nil {
		a.dropped.Add(1)
		a.log.Warn("could not spool an event", "kind", what, "err", err)
	}
}

// encryptInPlace writes "<path>.dssenc" beside the file, with its mode, and
// removes the original only once the encrypted copy is safely written.
func (a *Agent) encryptInPlace(path string) (string, error) {
	key, ok := a.fileKeys.Current()
	if !ok {
		return "", errors.New("this device has no workspace file key yet")
	}
	src, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return "", err
	}
	out := path + filecrypt.Extension
	for i := 2; ; i++ {
		if _, err := os.Lstat(out); errors.Is(err, os.ErrNotExist) {
			break
		}
		if i > 99 {
			return "", errors.New("too many encrypted copies already beside this file")
		}
		out = fmt.Sprintf("%s (%d)%s", path, i, filecrypt.Extension)
	}
	tmp := out + ".part"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fi.Mode().Perm()|0o200)
	if err != nil {
		return "", err
	}
	err = filecrypt.Encrypt(dst, src, key, filecrypt.Header{Name: filepath.Base(path)})
	if err == nil {
		err = dst.Sync()
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, out)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	src.Close()
	if err := os.Remove(path); err != nil {
		_ = os.Remove(out)
		return "", fmt.Errorf("could not remove the original: %w", err)
	}
	return out, nil
}
