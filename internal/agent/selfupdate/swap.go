package selfupdate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Paths are the files beside the executable an update uses.
type Paths struct {
	// Exe is the running binary, the path the service manager starts.
	Exe string
}

// Staged is where the new binary waits beside the executable before the
// swap: same directory, so the swap is a rename on one filesystem. On
// Windows the name keeps .exe last, because a program is only run from a
// name that ends in an executable extension.
func (p Paths) Staged() string {
	if ext := filepath.Ext(p.Exe); strings.EqualFold(ext, ".exe") {
		return strings.TrimSuffix(p.Exe, ext) + ".new" + ext
	}
	return p.Exe + ".new"
}

// Previous is the binary that ran before the last swap.
func (p Paths) Previous() string { return p.Exe + ".prev" }

// Failed is a binary that did not stay up, kept for whoever investigates.
func (p Paths) Failed() string { return p.Exe + ".failed" }

// InPlace checks what every update and rollback rests on: the new binary is
// staged, and the old one kept, beside Exe under another name, and is then
// renamed onto Exe, so the service manager keeps starting the agent from that
// one path. Windows isolation identifies the agent to the Windows Filtering
// Platform by that path (isolation.AgentImage): an update that ran the agent
// from anywhere else would leave the updated agent outside the permit, cut
// off from its own control plane while the device is isolated.
func (p Paths) InPlace() error {
	if p.Exe == "" {
		return errors.New("selfupdate: the agent's executable is unknown")
	}
	dir := filepath.Dir(p.Exe)
	for _, side := range []string{p.Staged(), p.Previous(), p.Failed()} {
		if filepath.Dir(side) != dir || side == p.Exe {
			return fmt.Errorf("selfupdate: %s is not beside %s; the agent must be updated in place", side, p.Exe)
		}
	}
	return nil
}

// renamePath is os.Rename, replaced in tests that need the second rename to fail.
var renamePath = os.Rename

// Install puts staged at exe, keeping what was there as prev.
//
// renameAside is the Windows way: a running executable can be renamed but
// not replaced, so it is moved to prev and staged moved into its place, and
// moved back if the second rename fails. Elsewhere exe is first linked (or
// copied) to prev and then replaced by one atomic rename, so there is no
// moment at which the service manager would find nothing at exe.
func Install(exe, staged, prev string, renameAside bool) error {
	if _, err := os.Stat(staged); err != nil {
		return fmt.Errorf("selfupdate: staged binary: %w", err)
	}
	if err := os.Remove(prev); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("selfupdate: clear the previous binary: %w", err)
	}
	if renameAside {
		if err := renamePath(exe, prev); err != nil {
			return fmt.Errorf("selfupdate: move the running binary aside: %w", err)
		}
		if err := renamePath(staged, exe); err != nil {
			if back := renamePath(prev, exe); back != nil {
				return fmt.Errorf("selfupdate: install the new binary: %v; and putting the old one back failed: %w", err, back)
			}
			return fmt.Errorf("selfupdate: install the new binary: %w", err)
		}
		syncDir(filepath.Dir(exe))
		return nil
	}
	if err := linkOrCopy(exe, prev); err != nil {
		return fmt.Errorf("selfupdate: keep the running binary: %w", err)
	}
	if err := renamePath(staged, exe); err != nil {
		return fmt.Errorf("selfupdate: install the new binary: %w", err)
	}
	syncDir(filepath.Dir(exe))
	return nil
}

// Restore puts prev back at exe, keeping the binary it replaces as failed.
func Restore(exe, prev, failed string, renameAside bool) error {
	if _, err := os.Stat(prev); err != nil {
		return fmt.Errorf("selfupdate: no previous binary to restore: %w", err)
	}
	_ = os.Remove(failed)
	if renameAside {
		if err := renamePath(exe, failed); err != nil {
			return fmt.Errorf("selfupdate: move the failing binary aside: %w", err)
		}
		if err := renamePath(prev, exe); err != nil {
			if back := renamePath(failed, exe); back != nil {
				return fmt.Errorf("selfupdate: restore the previous binary: %v; and putting the other back failed: %w", err, back)
			}
			return fmt.Errorf("selfupdate: restore the previous binary: %w", err)
		}
		syncDir(filepath.Dir(exe))
		return nil
	}
	// Best effort: the failing binary is evidence, not something the
	// restore depends on.
	_ = linkOrCopy(exe, failed)
	if err := renamePath(prev, exe); err != nil {
		return fmt.Errorf("selfupdate: restore the previous binary: %w", err)
	}
	syncDir(filepath.Dir(exe))
	return nil
}

// linkOrCopy makes dst the same bytes as src: a hard link where the
// filesystem has them, a synced copy where it does not.
func linkOrCopy(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	return copyFile(src, dst)
}

// copyFile copies src to dst with src's mode and syncs it.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, info.Mode().Perm()|0o700)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	return out.Close()
}
