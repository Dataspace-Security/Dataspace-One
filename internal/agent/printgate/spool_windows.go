//go:build windows

package printgate

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/dataspace-security/dssone/internal/agent/sysroot"
)

var (
	winspool = windows.NewLazySystemDLL("winspool.drv")

	procEnumPrinters = winspool.NewProc("EnumPrintersW")
	procOpenPrinter  = winspool.NewProc("OpenPrinterW")
	procClosePrinter = winspool.NewProc("ClosePrinter")
	procEnumJobs     = winspool.NewProc("EnumJobsW")
	procSetJob       = winspool.NewProc("SetJobW")
	procFindFirst    = winspool.NewProc("FindFirstPrinterChangeNotification")
	procFindNext     = winspool.NewProc("FindNextPrinterChangeNotification")
	procFindClose    = winspool.NewProc("FindClosePrinterChangeNotification")
)

const (
	printerEnumLocal       = 0x2
	printerEnumConnections = 0x4
	printerAllAccess       = 0x000F000C
	printerChangeAddJob    = 0x00000100

	jobControlPause  = 1
	jobControlResume = 2
	jobControlCancel = 3

	jobStatusPaused   = 0x0001
	jobStatusDeleting = 0x0004
	jobStatusPrinted  = 0x0080
	jobStatusDeleted  = 0x0100

	maxJobs = 256
)

// printerInfo2 mirrors PRINTER_INFO_2W.
type printerInfo2 struct {
	ServerName, PrinterName, ShareName, PortName, DriverName, Comment, Location           *uint16
	DevMode                                                                               uintptr
	SepFile, PrintProcessor, Datatype, Parameters                                         *uint16
	SecurityDescriptor                                                                    uintptr
	Attributes, Priority, DefaultPriority, StartTime, UntilTime, Status, Jobs, AveragePPM uint32
}

// jobInfo2 mirrors JOB_INFO_2W.
type jobInfo2 struct {
	JobID                                                    uint32
	PrinterName, MachineName, UserName, Document, NotifyName *uint16
	Datatype, PrintProcessor, Parameters, DriverName         *uint16
	DevMode                                                  unsafe.Pointer
	Status                                                   *uint16
	SecurityDescriptor                                       uintptr
	StatusCode, Priority, Position, StartTime, UntilTime     uint32
	TotalPages, Size                                         uint32
	Submitted                                                windows.Systemtime
	Time, PagesPrinted                                       uint32
}

type printerDefaults struct {
	Datatype      *uint16
	DevMode       uintptr
	DesiredAccess uint32
}

// dmCopiesOffset is DEVMODEW.dmCopies: 32 UTF-16 name characters, four
// WORDs, a DWORD, then orientation, paper size, length, width and scale.
const dmCopiesOffset = 64 + 2*4 + 4 + 2*5

// Spooler is the Windows print spooler.
//
// Not verified on Windows: this compiles and vets for windows/amd64 on every
// change; the gate's logic is tested with a fake spooler.
type winSpooler struct {
	spoolDir string
	mu       sync.Mutex
	paused   map[string]bool // jobs this agent paused
	notify   windows.Handle  // the change notification, 0 when unavailable
	server   windows.Handle
}

// Platform is the Windows spooler.
func Platform(string) (Spooler, error) {
	s := &winSpooler{spoolDir: spoolDirectory(), paused: map[string]bool{}}
	// One notification on the local print server covers every queue.
	var h windows.Handle
	if r, _, _ := procOpenPrinter.Call(0, uintptr(unsafe.Pointer(&h)), 0); r != 0 {
		s.server = h
		n, _, _ := procFindFirst.Call(uintptr(h), printerChangeAddJob, 0, 0)
		if windows.Handle(n) != windows.InvalidHandle && n != 0 {
			s.notify = windows.Handle(n)
		}
	}
	return s, nil
}

func spoolDirectory() string {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Print\Printers`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		if v, _, err := k.GetStringValue("DefaultSpoolDirectory"); err == nil && v != "" {
			return v
		}
	}
	return filepath.Join(sysroot.Path(), `System32\spool\PRINTERS`)
}

func openPrinter(name string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	defs := printerDefaults{DesiredAccess: printerAllAccess}
	var h windows.Handle
	r, _, err := procOpenPrinter.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&defs)))
	if r == 0 {
		return 0, err
	}
	return h, nil
}

type winPrinter struct {
	name    string
	virtual bool
}

func enumPrinters() ([]winPrinter, error) {
	flags := uintptr(printerEnumLocal | printerEnumConnections)
	var need, n uint32
	procEnumPrinters.Call(flags, 0, 2, 0, 0, uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n)))
	if need == 0 {
		return nil, nil
	}
	buf := make([]byte, need)
	r, _, err := procEnumPrinters.Call(flags, 0, 2, uintptr(unsafe.Pointer(&buf[0])), uintptr(need),
		uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return nil, err
	}
	infos := unsafe.Slice((*printerInfo2)(unsafe.Pointer(&buf[0])), n)
	out := make([]winPrinter, 0, n)
	for i := range infos {
		if infos[i].PrinterName == nil {
			continue
		}
		out = append(out, winPrinter{
			name:    windows.UTF16PtrToString(infos[i].PrinterName),
			virtual: VirtualWindows(str(infos[i].PortName), str(infos[i].DriverName)),
		})
	}
	return out, nil
}

// systemTime is a SYSTEMTIME (UTC, as the spooler reports it).
func systemTime(t windows.Systemtime) time.Time {
	return time.Date(int(t.Year), time.Month(t.Month), int(t.Day), int(t.Hour), int(t.Minute),
		int(t.Second), int(t.Milliseconds)*int(time.Millisecond), time.UTC)
}

func str(p *uint16) string {
	if p == nil {
		return ""
	}
	return windows.UTF16PtrToString(p)
}

func (s *winSpooler) Pending(context.Context) ([]Job, error) {
	printers, err := enumPrinters()
	if err != nil {
		return nil, err
	}
	var jobs []Job
	for _, p := range printers {
		h, err := openPrinter(p.name)
		if err != nil {
			continue
		}
		jobs = append(jobs, s.jobsOf(h, p)...)
		procClosePrinter.Call(uintptr(h))
	}
	return jobs, nil
}

func (s *winSpooler) jobsOf(h windows.Handle, p winPrinter) []Job {
	var need, n uint32
	procEnumJobs.Call(uintptr(h), 0, maxJobs, 2, 0, 0, uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n)))
	if need == 0 {
		return nil
	}
	buf := make([]byte, need)
	if r, _, _ := procEnumJobs.Call(uintptr(h), 0, maxJobs, 2, uintptr(unsafe.Pointer(&buf[0])), uintptr(need),
		uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n))); r == 0 {
		return nil
	}
	infos := unsafe.Slice((*jobInfo2)(unsafe.Pointer(&buf[0])), n)
	var out []Job
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range infos {
		ji := &infos[i]
		if ji.StatusCode&(jobStatusDeleting|jobStatusDeleted|jobStatusPrinted) != 0 {
			continue
		}
		j := Job{
			ID: strconv.FormatUint(uint64(ji.JobID), 10), Queue: p.name,
			Document: str(ji.Document), User: str(ji.UserName), Format: str(ji.Datatype),
			Virtual: p.virtual, Submitted: systemTime(ji.Submitted),
			SpoolPath: filepath.Join(s.spoolDir, fmt.Sprintf("%05d.SPL", ji.JobID)),
		}
		paused := ji.StatusCode&jobStatusPaused != 0
		if paused && !s.paused[j.Key()] {
			continue // paused by someone else: theirs to resume
		}
		j.Held = paused
		pages := int(ji.TotalPages)
		if ji.DevMode != nil && pages > 0 {
			if copies := *(*int16)(unsafe.Add(ji.DevMode, dmCopiesOffset)); copies > 1 {
				pages *= int(copies)
			}
		}
		j.Pages = pages
		out = append(out, j)
	}
	return out
}

func (s *winSpooler) control(j Job, cmd uint32) error {
	id, err := strconv.ParseUint(j.ID, 10, 32)
	if err != nil {
		return err
	}
	h, err := openPrinter(j.Queue)
	if err != nil {
		return err
	}
	defer procClosePrinter.Call(uintptr(h))
	if r, _, err := procSetJob.Call(uintptr(h), uintptr(id), 0, 0, uintptr(cmd)); r == 0 {
		return err
	}
	return nil
}

func (s *winSpooler) Hold(_ context.Context, j Job) error {
	if err := s.control(j, jobControlPause); err != nil {
		return err
	}
	s.mu.Lock()
	s.paused[j.Key()] = true
	s.mu.Unlock()
	return nil
}

func (s *winSpooler) Release(_ context.Context, j Job) error {
	s.mu.Lock()
	delete(s.paused, j.Key())
	s.mu.Unlock()
	return s.control(j, jobControlResume)
}

func (s *winSpooler) Cancel(_ context.Context, j Job) error {
	s.mu.Lock()
	delete(s.paused, j.Key())
	s.mu.Unlock()
	return s.control(j, jobControlCancel)
}

// Wait returns as soon as the spooler reports a job added, or after d.
func (s *winSpooler) Wait(ctx context.Context, d time.Duration) {
	if s.notify == 0 {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
		return
	}
	ev, _ := windows.WaitForSingleObject(s.notify, uint32(d/time.Millisecond))
	if ev == windows.WAIT_OBJECT_0 {
		var change uint32
		procFindNext.Call(uintptr(s.notify), uintptr(unsafe.Pointer(&change)), 0, 0)
	}
}

// Close drops the notification. Jobs this agent paused and never decided
// stay paused: printing fails closed.
func (s *winSpooler) Close() error {
	if s.notify != 0 {
		procFindClose.Call(uintptr(s.notify))
		s.notify = 0
	}
	if s.server != 0 {
		procClosePrinter.Call(uintptr(s.server))
		s.server = 0
	}
	return nil
}
