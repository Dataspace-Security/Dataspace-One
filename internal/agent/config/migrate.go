package config

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Moving the agent's state out of the legacy folders.
//
// Agents released before the DSSONE name kept their state in
// C:\ProgramData\Dataspace\DLP, /Library/Application Support/Dataspace/DLP or
// /var/lib/dataspace-dlp (and, installed for one user, %LOCALAPPDATA%\Dataspace\DLP
// or ~/.config/dataspace-dlp). That state is the device's identity: an
// upgrade that left it behind would make the machine enrol again as a second
// device. So the first start of an upgraded agent moves it, once, and from
// then on nothing reads the legacy folder.
//
// A rename where it can (the same volume, which is every ordinary install):
// atomic, and the folder keeps its ACL or owner and mode because it is the
// same folder. Across volumes, a copy into a temporary folder beside the
// destination, checked file by file against the original, renamed into place,
// and only then the legacy folder removed -- so an interrupted copy leaves the
// legacy folder whole and the next start tries again.

// Migration is one legacy folder the agent tried to move.
type Migration struct {
	From, To string
	// Method is "rename" or "copy" when the folder moved.
	Method string
	// Err is why it did not. The legacy folder is then untouched.
	Err error
}

// ErrBothFolders means the legacy and the DSSONE folder both hold state. The
// legacy one is left alone: which identity is the right one is a person's
// call, not the agent's.
var ErrBothFolders = errors.New("the new folder already holds state, so the legacy folder was left where it is")

// MigrateDataDirs moves the legacy system and per-user folders to their
// DSSONE names, where the legacy one exists and the new one does not or is
// empty. It returns what it found to do, moved or not; nothing when there was
// no legacy folder. A process without the rights (a person's `status`) gets a
// permission error back and changes nothing.
func MigrateDataDirs() []Migration {
	var out []Migration
	for _, p := range [][2]string{
		{LegacySystemDataDir(), systemDataDir()},
		{LegacyUserDataDir(), userDataDir()},
	} {
		if m, ok := migrateDir(p[0], p[1]); ok {
			out = append(out, m)
		}
	}
	return out
}

// PendingMigration reports, for an agent about to use dir, that its identity
// is still in the legacy folder: the move failed or has not run with the
// rights it needs. Using dir then would enrol the machine as a new device, or
// run an agent with no identity, so the caller stops and says why.
func PendingMigration(dir string) error {
	clean := filepath.Clean(dir)
	for _, p := range [][2]string{
		{LegacySystemDataDir(), systemDataDir()},
		{LegacyUserDataDir(), userDataDir()},
	} {
		if p[0] == "" || p[1] == "" || filepath.Clean(p[1]) != clean {
			continue
		}
		if EnrolledIn(p[0]) && !EnrolledIn(p[1]) {
			return fmt.Errorf("this device's identity is still in %s, the folder used before the rename, "+
				"and could not be moved to %s; stop the previous agent service and run this again as an administrator", p[0], p[1])
		}
	}
	return nil
}

// migrateDir moves legacy to dir. ok is false when there was nothing to do.
func migrateDir(legacy, dir string) (m Migration, ok bool) {
	m = Migration{From: legacy, To: dir}
	if legacy == "" || dir == "" || filepath.Clean(legacy) == filepath.Clean(dir) {
		return m, false
	}
	fi, err := os.Lstat(legacy)
	if err != nil || !fi.IsDir() {
		return m, false
	}
	if empty, err := isEmptyDir(dir); err == nil && !empty {
		if EnrolledIn(dir) || !EnrolledIn(legacy) {
			m.Err = ErrBothFolders
			return m, true
		}
		// A DSSONE folder with no identity in it, while the legacy one has
		// the device's: something else made it (a standard user can create
		// folders in ProgramData). Set it aside rather than merge into it or
		// let it keep the agent from starting; the legacy folder, with its
		// own ACL, takes the name.
		aside := fmt.Sprintf("%s.replaced-%d", dir, time.Now().Unix())
		if err := os.Rename(dir, aside); err != nil {
			m.Err = fmt.Errorf("set aside %s: %w", dir, err)
			return m, true
		}
	} else if err == nil {
		// An empty DSSONE folder (an installer created it, or a start that
		// found nothing): the legacy state takes its place.
		if err := os.Remove(dir); err != nil {
			m.Err = err
			return m, true
		}
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil { // #nosec G301 -- the parent (ProgramData, Application Support, /var/lib, the profile)
		m.Err = err
		return m, true
	}
	if err := os.Rename(legacy, dir); err == nil {
		m.Method = "rename"
		removeEmptyParent(legacy)
		return m, true
	} else if !crossDevice(err) {
		// In use (Windows refuses to rename a folder with open files), or
		// no rights. Copying would not help either, and a copy of files an
		// agent is writing could be inconsistent.
		m.Err = err
		return m, true
	}
	if err := copyVerified(legacy, dir); err != nil {
		m.Err = err
		return m, true
	}
	if err := os.RemoveAll(legacy); err != nil {
		// The copy is complete and in place; the legacy folder is never
		// read again, so this is worth reporting but not undoing.
		m.Method = "copy"
		m.Err = fmt.Errorf("moved, but the legacy folder could not be removed: %w", err)
		return m, true
	}
	m.Method = "copy"
	removeEmptyParent(legacy)
	return m, true
}

// isEmptyDir reports whether dir is a folder with nothing in it. An error
// (it does not exist) means there is nothing in the way.
func isEmptyDir(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	return len(entries) == 0, nil
}

// removeEmptyParent removes the "Dataspace" folder that held DLP, when the
// move left it empty. Nothing else of ours lives there.
func removeEmptyParent(legacy string) {
	parent := filepath.Dir(filepath.Clean(legacy))
	if filepath.Base(parent) == "Dataspace" {
		_ = os.Remove(parent) // only succeeds when empty
	}
}

// copyVerified copies legacy into dir through a temporary folder beside dir,
// keeping each entry's permissions (copyMeta), checks every regular file's
// contents against the original, and renames the copy into place.
func copyVerified(legacy, dir string) error {
	tmp := dir + ".migrating"
	_ = os.RemoveAll(tmp) // a copy an earlier, interrupted start left
	err := filepath.WalkDir(legacy, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(legacy, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(tmp, rel)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			if err := os.Mkdir(dst, 0o700); err != nil {
				return err
			}
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(target, dst)
		case info.Mode().IsRegular():
			if err := copyFile(path, dst); err != nil {
				return err
			}
		default:
			// A socket or pipe a running agent made: recreated at start.
			return nil
		}
		return copyMeta(path, dst, info)
	})
	if err == nil {
		err = os.Rename(tmp, dir)
	}
	if err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("copy %s to %s: %w", legacy, dir, err)
	}
	return nil
}

// copyFile copies one file and checks the copy reads back the same.
func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- a file in the agent's own legacy folder
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- inside the temporary copy
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	want := h.Sum(nil)
	got, err := fileSum(dst)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("%s: the copy does not match the original", src)
	}
	return nil
}

func fileSum(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- inside the temporary copy
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
