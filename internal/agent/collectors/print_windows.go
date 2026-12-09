//go:build windows

package collectors

import (
	"context"
	"time"
	"unsafe"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"golang.org/x/sys/windows"
)

var (
	winspool = windows.NewLazySystemDLL("winspool.drv")

	procEnumPrinters = winspool.NewProc("EnumPrintersW")
	procOpenPrinter  = winspool.NewProc("OpenPrinterW")
	procClosePrinter = winspool.NewProc("ClosePrinter")
	procEnumJobs     = winspool.NewProc("EnumJobsW")
)

const (
	printerEnumLocal       = 0x00000002
	printerEnumConnections = 0x00000004

	printPollInterval = 2 * time.Second
	// maxJobsPerPoll bounds a single enumeration. A print server with a
	// thousand queued jobs must not make the agent allocate proportionally.
	maxJobsPerPoll = 128
)

// printerInfo1 mirrors PRINTER_INFO_1W, the smallest level EnumPrinters
// supports. We only need the name; everything else comes from the job.
type printerInfo1 struct {
	Flags       uint32
	Description *uint16
	Name        *uint16
	Comment     *uint16
}

// jobInfo1 mirrors JOB_INFO_1W.
type jobInfo1 struct {
	JobID        uint32
	PrinterName  *uint16
	MachineName  *uint16
	UserName     *uint16
	Document     *uint16
	DataType     *uint16
	Status       *uint16
	StatusCode   uint32
	Priority     uint32
	Position     uint32
	TotalPages   uint32
	PagesPrinted uint32
	Submitted    windows.Systemtime
}

// PrintCollector reports documents sent to a printer.
//
// Printing is the analogue hole with a paper trail: the file never leaves the
// machine over the network, so nothing but an endpoint agent can see it. What
// is observable is the job's document name, who printed it and the page count.
// The page is stamped only when a print-path plugin ACKs through
// internal/agent/printstamp; otherwise PrintStamped stays false.
type PrintCollector struct {
	actor  func() collector.Actor
	seen   map[uint32]time.Time
	wait   *stampWait[printJob]
	stamps interface {
		Took(printer, document, user string, at time.Time) bool
	}
}

func NewPrintCollector(actor func() collector.Actor) *PrintCollector {
	if actor == nil {
		actor = func() collector.Actor { return collector.Actor{} }
	}
	return &PrintCollector{actor: actor, seen: map[uint32]time.Time{}, wait: newStampWait[printJob](printStampGrace)}
}

// SetStampCache wires the printstamp ACK cache. Nil keeps every job unstamped.
func (c *PrintCollector) SetStampCache(stamps interface {
	Took(printer, document, user string, at time.Time) bool
}) {
	c.stamps = stamps
}

func (c *PrintCollector) Name() string { return "print" }

func (c *PrintCollector) Run(ctx context.Context, out chan<- collector.Observation) error {
	ticker := time.NewTicker(printPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		if PrintGateOwnsJobs.Load() {
			continue // the print gate decides and reports every job
		}

		printers, err := enumeratePrinters()
		if err != nil {
			continue
		}

		seenThisPoll := map[uint32]bool{}
		for _, name := range printers {
			jobs, err := enumerateJobs(name)
			if err != nil {
				continue
			}

			for _, job := range jobs {
				// Jobs stay in the queue while printing, so the same id is seen
				// on consecutive polls. Report each one once.
				if _, already := c.seen[job.id]; already {
					continue
				}
				seenThisPoll[job.id] = true
				stamped := c.tookStamp(job)
				// R3: with a stamp plugin wired, hold the job for its ACK
				// instead of reporting it unstamped on first sight.
				if c.stamps != nil && !c.wait.observe(job.id, job, stamped, time.Now()) {
					continue
				}
				c.seen[job.id] = time.Now()
				if !c.emit(ctx, out, job, stamped) {
					return nil
				}
			}
		}
		// Held jobs that left the queue: report them now, checking the stamp
		// one last time.
		for _, job := range c.wait.gone(seenThisPoll) {
			c.seen[job.id] = time.Now()
			if !c.emit(ctx, out, job, c.tookStamp(job)) {
				return nil
			}
		}

		c.forgetOldJobs()
	}
}

func (c *PrintCollector) jobUser(job printJob) string {
	return firstNonEmpty(job.user, c.actor().User)
}

func (c *PrintCollector) tookStamp(job printJob) bool {
	return c.stamps != nil && c.stamps.Took(job.printer, job.document, c.jobUser(job), time.Now())
}

func (c *PrintCollector) emit(ctx context.Context, out chan<- collector.Observation, job printJob, stamped bool) bool {
	return collector.Emit(ctx, out, collector.Observation{
		Channel:   collector.ChannelPrint,
		Operation: collector.OpPrint,
		Actor: collector.Actor{
			User:    c.jobUser(job),
			Process: "spoolsv.exe",
		},
		Object: collector.Object{Path: job.document},
		Destination: collector.Destination{
			Kind: "printer",
			Path: job.printer,
		},
		PrintStamped: stamped,
	})
}

// forgetOldJobs bounds the deduplication set. Job ids are recycled by the
// spooler, so entries cannot be kept forever -- a recycled id would be silently
// suppressed.
func (c *PrintCollector) forgetOldJobs() {
	cutoff := time.Now().Add(-time.Hour)
	for id, at := range c.seen {
		if at.Before(cutoff) {
			delete(c.seen, id)
		}
	}
}

func enumeratePrinters() ([]string, error) {
	flags := uintptr(printerEnumLocal | printerEnumConnections)

	// Two-call pattern: ask for the size, then fill a buffer of that size.
	var needed, returned uint32
	procEnumPrinters.Call(flags, 0, 1, 0, 0, uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if needed == 0 {
		return nil, nil
	}

	buffer := make([]byte, needed)
	ret, _, err := procEnumPrinters.Call(
		flags, 0, 1,
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(needed),
		uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)),
	)
	if ret == 0 {
		return nil, err
	}

	infos := unsafe.Slice((*printerInfo1)(unsafe.Pointer(&buffer[0])), returned)
	out := make([]string, 0, returned)
	for i := range infos {
		if infos[i].Name != nil {
			out = append(out, windows.UTF16PtrToString(infos[i].Name))
		}
	}
	return out, nil
}

type printJob struct {
	id       uint32
	printer  string
	document string
	user     string
	pages    uint32
}

func enumerateJobs(printerName string) ([]printJob, error) {
	namePtr, err := windows.UTF16PtrFromString(printerName)
	if err != nil {
		return nil, err
	}

	var handle windows.Handle
	ret, _, err := procOpenPrinter.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&handle)),
		0,
	)
	if ret == 0 {
		return nil, err
	}
	defer procClosePrinter.Call(uintptr(handle))

	var needed, returned uint32
	procEnumJobs.Call(uintptr(handle), 0, maxJobsPerPoll, 1, 0, 0,
		uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if needed == 0 {
		return nil, nil
	}

	buffer := make([]byte, needed)
	ret, _, err = procEnumJobs.Call(
		uintptr(handle), 0, maxJobsPerPoll, 1,
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(needed),
		uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)),
	)
	if ret == 0 {
		return nil, err
	}

	jobs := unsafe.Slice((*jobInfo1)(unsafe.Pointer(&buffer[0])), returned)
	out := make([]printJob, 0, returned)
	for i := range jobs {
		out = append(out, printJob{
			id:       jobs[i].JobID,
			printer:  windows.UTF16PtrToString(jobs[i].PrinterName),
			document: windows.UTF16PtrToString(jobs[i].Document),
			user:     windows.UTF16PtrToString(jobs[i].UserName),
			pages:    jobs[i].TotalPages,
		})
	}
	return out, nil
}
