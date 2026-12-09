//go:build windows

package fileowner

import (
	"golang.org/x/sys/windows"
)

func lookup(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return ""
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return ""
	}
	sid := owner.String()
	return cached("sid:"+sid, func() string {
		account, domain, _, err := owner.LookupAccount("")
		switch {
		case err != nil || account == "":
			// An account the machine cannot name (a deleted user, a domain
			// it cannot reach) is still an owner: keep its SID.
			return sid
		case domain == "":
			return account
		default:
			return domain + `\` + account
		}
	})
}
