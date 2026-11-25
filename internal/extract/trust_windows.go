//go:build windows

package extract

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// TrustedTesseract reports whether the tesseract binary at path may be
// exec'd by the agent, and why not when it may not.
//
// The agent runs as SYSTEM, so a binary a local user planted or replaced
// would run as SYSTEM on the next OCR. It is trusted only when it is a
// regular file (not a junction or symbolic link a local user can repoint) in
// a directory whose whole chain up to the root is owned by the system --
// SYSTEM or Administrators, the way a Program Files tree is -- not by an
// ordinary user. A directory a local user owns (their profile, a home-brew
// install) is refuseable by that user, so the binary under it is refused too.
//
// The same rule as the patch state directory (internal/agent/patch): a
// trusted location's owner is SYSTEM or Administrators, and a folder somebody
// else created first is refused.
//
// Not verified on Windows: compiles and vets, never executed. See docs/AGENT.md.
func TrustedTesseract(path string) (bool, string) {
	fi, err := os.Lstat(path)
	if err != nil {
		return false, fmt.Sprintf("cannot stat %s", path)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, "a junction or symbolic link, not a trusted binary"
	}
	if !fi.Mode().IsRegular() {
		return false, "not a regular file"
	}
	// Every directory from the binary's folder up to the root must be owned
	// by the system; one a local user owns is the seam where they could
	// replace the binary.
	dir := filepath.Dir(path)
	for {
		owner, err := dirOwner(dir)
		if err != nil {
			return false, fmt.Sprintf("cannot read the owner of %s: %v", dir, err)
		}
		if !systemOwner(owner) {
			return false, fmt.Sprintf("%s is owned by %s, not the system; a local account can replace the binary",
				dir, sidName(owner))
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return true, ""
}

// dirOwner is the SID that owns dir, as the security descriptor says it.
func dirOwner(dir string) (*windows.SID, error) {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, errors.New("the security descriptor names no owner")
	}
	return owner, nil
}

// systemOwner is a location ordinary users cannot rearrange: the system's own
// SID, or the Administrators group that owns Program Files and the OS tree.
func systemOwner(owner *windows.SID) bool {
	return owner != nil && (owner.IsWellKnown(windows.WinLocalSystemSid) ||
		owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		owner.IsWellKnown(windows.WinLocalServiceSid) ||
		owner.IsWellKnown(windows.WinNetworkServiceSid))
}

func sidName(s *windows.SID) string {
	if s == nil {
		return "nobody"
	}
	if acct, dom, _, err := s.LookupAccount(""); err == nil {
		if dom != "" {
			return dom + `\` + acct
		}
		return acct
	}
	return s.String()
}
