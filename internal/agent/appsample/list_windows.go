//go:build windows

package appsample

import (
	"context"
	"errors"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Platform is the Windows lister: the system handle table
// (NtQuerySystemInformation, SystemExtendedHandleInformation), read by the
// agent service as SYSTEM, narrowed to the watched processes, each file
// handle duplicated into the agent and named with GetFinalPathNameByHandle.
// User mode, no driver, nothing installed.
//
// Two precautions keep it from hanging, which is the known failure of this
// technique: only handles opened with read-data access are looked at, and a
// handle is named only once GetFileType says it is a disk file (naming a
// synchronous pipe handle can block forever).
//
// Not verified on Windows: this compiles and vets for windows/amd64 on every
// change; the logic around it is tested with a fake lister.
func Platform() Lister { return &handleLister{} }

type handleLister struct {
	buf []byte
	// fileType is the object type index the handle table gives files on
	// this boot, learned from the first disk-file handle; 0 until then.
	fileType uint16
}

// handleEntry mirrors SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX.
type handleEntry struct {
	Object                uintptr
	UniqueProcessID       uintptr
	HandleValue           uintptr
	GrantedAccess         uint32
	CreatorBackTraceIndex uint16
	ObjectTypeIndex       uint16
	HandleAttributes      uint32
	Reserved              uint32
}

const (
	fileReadData = 0x0001
	maxHandleBuf = 256 << 20
)

// hangingAccess are the access masks synchronous named pipes are opened
// with; a handle with one of them is skipped before anything is asked.
var hangingAccess = map[uint32]bool{0x0012019f: true, 0x001a019f: true, 0x00120189: true, 0x00100000: true, 0x0016019f: true}

func (l *handleLister) OpenFiles(ctx context.Context, want func(string, bool) bool) ([]OpenFile, error) {
	procs, err := watchedProcesses(want)
	if err != nil {
		return nil, err
	}
	if len(procs) == 0 {
		return nil, nil // nothing watched is running: the handle table is not read
	}
	entries, err := l.handles()
	if err != nil {
		return nil, err
	}
	self := windows.CurrentProcess()
	open := map[uint32]windows.Handle{}
	defer func() {
		for _, h := range open {
			windows.CloseHandle(h)
		}
	}()
	var out []OpenFile
	for i := range entries {
		if ctx.Err() != nil {
			break
		}
		e := &entries[i]
		p, ok := procs[uint32(e.UniqueProcessID)]
		if !ok || e.GrantedAccess&fileReadData == 0 || hangingAccess[e.GrantedAccess] {
			continue
		}
		if l.fileType != 0 && e.ObjectTypeIndex != l.fileType {
			continue
		}
		ph, ok := open[p.pid]
		if !ok {
			ph, err = windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, p.pid)
			if err != nil {
				delete(procs, p.pid) // protected or gone: skip its handles
				continue
			}
			open[p.pid] = ph
		}
		var dup windows.Handle
		if windows.DuplicateHandle(ph, windows.Handle(e.HandleValue), self, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS) != nil {
			continue
		}
		path, isFile := diskPath(dup)
		windows.CloseHandle(dup)
		if !isFile {
			continue
		}
		if l.fileType == 0 {
			l.fileType = e.ObjectTypeIndex
		}
		out = append(out, OpenFile{PID: int(p.pid), Exe: p.exe, User: p.user, Path: path, Remote: p.remote})
	}
	return out, nil
}

// diskPath names a duplicated handle when it is a file on a disk.
func diskPath(h windows.Handle) (string, bool) {
	t, err := windows.GetFileType(h)
	if err != nil || t != windows.FILE_TYPE_DISK {
		return "", false
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || int(n) > len(buf) {
		return "", false
	}
	p := windows.UTF16ToString(buf[:n])
	switch {
	case strings.HasPrefix(p, `\\?\UNC\`):
		p = `\\` + p[len(`\\?\UNC\`):]
	case strings.HasPrefix(p, `\\?\`):
		p = p[len(`\\?\`):]
	}
	return p, true
}

func (l *handleLister) handles() ([]handleEntry, error) {
	if l.buf == nil {
		l.buf = make([]byte, 4<<20)
	}
	for {
		var need uint32
		err := windows.NtQuerySystemInformation(windows.SystemExtendedHandleInformation,
			unsafe.Pointer(&l.buf[0]), uint32(len(l.buf)), &need)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) || len(l.buf) >= maxHandleBuf {
			return nil, err
		}
		next := len(l.buf) * 2
		if int(need) > next {
			next = int(need) + 1<<20
		}
		l.buf = make([]byte, next)
	}
	n := *(*uintptr)(unsafe.Pointer(&l.buf[0]))
	head := 2 * unsafe.Sizeof(uintptr(0))
	size := unsafe.Sizeof(handleEntry{})
	if uintptr(len(l.buf)) < head || n > (uintptr(len(l.buf))-head)/size {
		return nil, errors.New("appsample: handle table larger than its buffer")
	}
	return unsafe.Slice((*handleEntry)(unsafe.Pointer(&l.buf[head])), n), nil
}

type proc struct {
	pid    uint32
	exe    string
	user   string
	remote bool
}

// watchedProcesses lists the running processes want asks for, with their
// full image path, account and whether they run in a Remote Desktop
// session.
func watchedProcesses(want func(string, bool) bool) (map[uint32]proc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	out := map[uint32]proc{}
	remote := map[uint32]bool{}
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		name := windows.UTF16ToString(pe.ExeFile[:])
		var sess uint32
		_ = windows.ProcessIdToSessionId(pe.ProcessID, &sess)
		r, known := remote[sess]
		if !known {
			r = isRemoteSession(sess)
			remote[sess] = r
		}
		if !want(name, r) {
			continue
		}
		p := proc{pid: pe.ProcessID, exe: name, remote: r}
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pe.ProcessID); err == nil {
			buf := make([]uint16, windows.MAX_LONG_PATH)
			n := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
				p.exe = windows.UTF16ToString(buf[:n])
			}
			p.user = processUser(h)
			windows.CloseHandle(h)
		}
		out[pe.ProcessID] = p
	}
	return out, nil
}

func processUser(h windows.Handle) string {
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	acct, dom, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return u.User.Sid.String()
	}
	if dom != "" {
		return dom + `\` + acct
	}
	return acct
}

var (
	wtsapi32                        = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformationW = wtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory               = wtsapi32.NewProc("WTSFreeMemory")
)

const wtsClientProtocolType = 16

// isRemoteSession reports whether a session is a Remote Desktop one
// (WTSClientProtocolType 2).
func isRemoteSession(session uint32) bool {
	if procWTSQuerySessionInformationW.Find() != nil {
		return false
	}
	var buf *uint16
	var n uint32
	r, _, _ := procWTSQuerySessionInformationW.Call(0, uintptr(session), wtsClientProtocolType,
		uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return false
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	if n < 2 {
		return false
	}
	return *(*uint16)(unsafe.Pointer(buf)) == 2
}
