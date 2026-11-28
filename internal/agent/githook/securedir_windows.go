//go:build windows

package githook

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// SecureHooksDir prepares the hooks directory. A plain 0755 directory is
// meaningless on Windows -- it has no DACL, and under %ProgramData% any local
// user (and a pre-boot squatter) can create it first and plant files. The
// hook scripts run on every git commit and push on the machine, so a
// directory a standard user could write to is code execution for that user,
// including the previous-hooks-path marker the hooks chain through.
//
// Instead the directory gets a protected DACL (SYSTEM and Administrators
// full control, inherited by everything inside, and the account installing
// when it is not SYSTEM itself), and an existing directory whose owner is
// not trusted is refused outright, the same defence as the patch state
// directory (internal/agent/patch).
func SecureHooksDir(dir string) error {
	created := false
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("githook: create %s: %w", dir, err)
		}
		created = true
	} else if err != nil {
		return fmt.Errorf("githook: %s: %w", dir, err)
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		return fmt.Errorf("githook: %s: %w", dir, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("githook: refusing %s: it is a junction or symbolic link; remove it and run the installer again", dir)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("githook: refusing %s: it is not a directory; remove it and run the installer again", dir)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("githook: %s: read the owner: %w", dir, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("githook: %s: read the owner: %w", dir, err)
	}
	self, err := processUserSID()
	if err != nil {
		return err
	}
	if !trustedOwner(owner, self) {
		return fmt.Errorf("githook: refusing %s: owned by %s, not SYSTEM or Administrators (someone else created it first); "+
			"move it aside and run the installer again", dir, sidName(owner))
	}
	return lockHooksDir(dir, self, created || owner.Equals(self))
}

// trustedOwner: SYSTEM, Administrators, or the account doing the installing
// (an administrator's elevated run, a test, a developer).
func trustedOwner(owner, self *windows.SID) bool {
	return owner != nil && (owner.IsWellKnown(windows.WinLocalSystemSid) ||
		owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || (self != nil && owner.Equals(self)))
}

func processUserSID() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("githook: current process user: %w", err)
	}
	return u.User.Sid.Copy()
}

func sidName(s *windows.SID) string {
	if s == nil {
		return "unknown"
	}
	if acct, dom, _, err := s.LookupAccount(""); err == nil {
		if dom != "" {
			return dom + `\` + acct + " (" + s.String() + ")"
		}
		return acct + " (" + s.String() + ")"
	}
	return s.String()
}

// lockHooksDir applies a protected DACL: SYSTEM, Administrators and the
// installing account full control; Everyone read and execute only, so a
// standard user's git can still run the hooks but cannot plant or alter
// them; no write, no delete, no DACL edit for anyone else. The protected
// flag means the DACL cannot be widened by an owner without taking it back
// first. With takeOwner, an elevated caller also hands ownership to
// Administrators so the SYSTEM service accepts a folder an administrator
// created; that is best effort.
func lockHooksDir(dir string, self *windows.SID, takeOwner bool) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	world, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return err
	}
	sids := []*windows.SID{system, admins}
	if !self.Equals(system) {
		sids = append(sids, self)
	}
	var ea []windows.EXPLICIT_ACCESS
	for _, s := range sids {
		ea = append(ea, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.SET_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(s),
			},
		})
	}
	ea = append(ea, windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE,
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(world),
		},
	})
	acl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		return fmt.Errorf("githook: build the ACL for %s: %w", dir, err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		return fmt.Errorf("githook: apply the ACL to %s: %w", dir, err)
	}
	if takeOwner {
		_ = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
	}
	return nil
}
