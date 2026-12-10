//go:build windows

package appcontrol

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// ListProcesses walks a Toolhelp snapshot and opens each process with the
// least access that reads its image path and token.
func ListProcesses() ([]Proc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	if err := windows.Process32First(snap, &e); err != nil {
		return nil, err
	}
	var out []Proc
	for {
		p := Proc{PID: int32(e.ProcessID), PPID: int32(e.ParentProcessID)}
		if e.ProcessID != 0 {
			describe(&p)
		}
		out = append(out, p)
		if err := windows.Process32Next(snap, &e); err != nil {
			break
		}
	}
	return out, nil
}

// serviceSIDs are the accounts whose elevation is not a person's.
var serviceSIDs = map[string]bool{"S-1-5-18": true, "S-1-5-19": true, "S-1-5-20": true}

func describe(p *Proc) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(p.PID))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
		p.Exe = windows.UTF16ToString(buf[:n])
	}
	var times [4]windows.Filetime
	if windows.GetProcessTimes(h, &times[0], &times[1], &times[2], &times[3]) == nil {
		p.Start = times[0].Nanoseconds()
	}
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return
	}
	defer tok.Close()
	if tu, err := tok.GetTokenUser(); err == nil {
		sid := tu.User.Sid.String()
		p.Root = serviceSIDs[sid]
		if acct, dom, _, err := tu.User.Sid.LookupAccount(""); err == nil {
			p.User = dom + `\` + acct
		} else {
			p.User = sid
		}
		p.Elevated = !p.Root && tok.IsElevated()
	}
}
