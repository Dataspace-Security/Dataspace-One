// Package printgate holds print jobs in the queue until the agent has
// decided them (PRD 2.4), on every system, in user mode.
//
// # How a job is held
//
//   - Windows: the spooler tells the agent a job was added
//     (FindFirstPrinterChangeNotification), and the agent pauses it
//     (SetJob JOB_CONTROL_PAUSE) while it reads the spool file and decides;
//     then it resumes or cancels it. No print driver or port monitor is
//     installed.
//   - Linux and macOS: CUPS. While a print policy is active the agent sets
//     each queue's default hold to "indefinite" (lpadmin), so a new job waits
//     in the queue as "held"; the agent reads the job's spool file, decides,
//     and releases it (IPP Release-Job) or cancels it (Cancel-Job) over the
//     local cupsd socket. The queue defaults are put back when the policy
//     goes.
//
// # What is decided
//
// The job's document name, its pages (the spooler's count, or counted from
// a PDF or PostScript spool file), the person's pages today on this device,
// whether the queue writes a file (print to PDF or XPS), and the spool
// file's content where it can be read: PDF, PostScript, XPS and plain text
// as they are, a Windows EMF spool file as the text its drawing records
// carry. A policy can block a printer (or allow only some), cap pages per
// job or per day, ask for approval (the job stays held until an approver
// answers, and is cancelled when they refuse or nobody answers in time),
// and ask for a watermark.
//
// # What it cannot do, plainly
//
//   - A job printed with an explicit "print now" hold (lp -H immediate) is
//     not held by the CUPS default; it is decided as it prints and
//     cancelled if a policy blocks it, which may be after some pages came
//     out. On Windows, a job that is spooled and printed before the pause
//     lands is likewise decided after the fact.
//   - A job the agent paused or held stays held if the agent stops before
//     deciding it: printing fails closed, and the person or an
//     administrator can release it.
//   - The watermark is drawn only on CUPS PostScript and plain-text jobs.
//     A PDF job is not stamped; Windows stamping needs the print-path
//     plugin (internal/agent/printstamp), which is not built. Events say
//     print_stamped only when a line was drawn.
//   - macOS "Save as PDF" in the print dialog is not a queue: it never
//     reaches CUPS, so only the file it writes is seen (by the file
//     watcher, where one runs).
package printgate

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// ErrNoSpooler: nothing on this machine queues print jobs (no cupsd).
var ErrNoSpooler = errors.New("printgate: no print spooler on this machine")

// Job is one print job.
type Job struct {
	// ID is the spooler's job id, as text.
	ID       string
	Queue    string
	Document string
	User     string
	// Pages is pages times copies; 0 until counted.
	Pages     int
	Submitted time.Time
	// SpoolPath is the job's spool file, readable by the agent; empty when
	// the spooler does not say.
	SpoolPath string
	// Format is the document format as the spooler names it
	// ("application/pdf", "NT EMF 1.008", "RAW", ...).
	Format string
	// Virtual is a queue that writes a file (print to PDF or XPS).
	Virtual bool
	// Held is true when the job is held or paused now -- by the agent or
	// the queue default -- and false when it may be printing.
	Held bool
}

// Key identifies a job across samples.
func (j Job) Key() string { return j.Queue + "\x00" + j.ID }

// Spooler is the system's print queue.
type Spooler interface {
	// Pending lists jobs not yet finished.
	Pending(ctx context.Context) ([]Job, error)
	Hold(ctx context.Context, j Job) error
	Release(ctx context.Context, j Job) error
	Cancel(ctx context.Context, j Job) error
	// Wait returns when a job may have been added, or after at most d.
	Wait(ctx context.Context, d time.Duration)
	// Close undoes what the spooler set up (CUPS: the queue hold
	// defaults).
	Close() error
}

// Decision is what the agent made of a job.
type Decision int

const (
	// Print releases the job.
	Print Decision = iota
	// Stop cancels it.
	Stop
	// Ask keeps it held until an approver answers.
	Ask
)

// Verdict is the agent's answer about one job.
type Verdict struct {
	Decision Decision
	// Watermark asks for the job's pages to be stamped with Line, while the
	// job is held and before it is released.
	Watermark bool
	Line      string
	// Record is called once the gate knows whether the watermark was drawn
	// (false when none was asked for), so the event the agent records says
	// what happened to the page. Nil records nothing.
	Record func(stamped bool)
}

// Approval is the state of an approval request.
type Approval int

const (
	Pending Approval = iota
	Approved
	Denied
)

// Hooks are the agent's side of the gate.
type Hooks struct {
	// Decide classifies and decides a job (and records it). pagesToday is
	// the person's printed pages today, this job included.
	Decide func(ctx context.Context, j Job, content []byte, pagesToday int) (Verdict, error)
	// Ask files or polls the approval request for a held job.
	Ask func(j Job) Approval
	// Settled records how a held job ended: released after approval,
	// cancelled after a refusal or a timeout.
	Settled func(j Job, approval Approval, timedOut bool)
	// Printed is told a job was released: a virtual queue's file is looked
	// for from here.
	Printed func(j Job)
}

// Gate holds and decides jobs.
type Gate struct {
	Spooler Spooler
	Hooks   Hooks
	Ledger  *Ledger
	Log     *slog.Logger
	// MaxContent bounds how much of a spool file is read (default 16 MB).
	MaxContent int64
	// ApprovalTimeout is how long a job waits for an approver before it is
	// cancelled (default 1 hour). Poll is the wait between samples
	// (default 1 s).
	ApprovalTimeout time.Duration
	Poll            time.Duration
	// ReadSpool reads a spool file; a seam for tests (default os.ReadFile
	// bounded by MaxContent).
	ReadSpool func(path string, max int64) ([]byte, error)
	Now       func() time.Time

	mu      sync.Mutex
	decided map[string]time.Time // job key -> when it was settled
	waiting map[string]waitEntry // job key -> the held job waiting for an approver
}

type waitEntry struct {
	since time.Time
	pages int
}

// Run decides jobs until ctx ends, then calls Spooler.Close.
func (g *Gate) Run(ctx context.Context) error {
	defer func() {
		if err := g.Spooler.Close(); err != nil && g.Log != nil {
			g.Log.Warn("print gate: could not restore the print queues", "err", err)
		}
	}()
	poll := g.Poll
	if poll == 0 {
		poll = time.Second
	}
	failures := 0
	for ctx.Err() == nil {
		if err := g.Once(ctx); err != nil {
			failures++
			if g.Log != nil && (failures == 1 || failures%100 == 0) {
				g.Log.Warn("print gate: could not read the print queue", "err", err, "failures", failures)
			}
		}
		g.Spooler.Wait(ctx, poll)
	}
	return nil
}

func (g *Gate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Once takes one look at the queue and settles what it can.
func (g *Gate) Once(ctx context.Context) error {
	jobs, err := g.Spooler.Pending(ctx)
	if err != nil {
		return err
	}
	g.mu.Lock()
	if g.decided == nil {
		g.decided = map[string]time.Time{}
		g.waiting = map[string]waitEntry{}
	}
	// A settled job id is forgotten once it has been out of the queue a
	// while: spoolers reuse ids.
	present := map[string]bool{}
	for _, j := range jobs {
		present[j.Key()] = true
	}
	for k, at := range g.decided {
		if !present[k] && g.now().Sub(at) > 10*time.Minute {
			delete(g.decided, k)
		}
	}
	for k := range g.waiting {
		if !present[k] {
			delete(g.waiting, k) // cancelled or released by someone else
		}
	}
	g.mu.Unlock()

	var errs []error
	for _, j := range jobs {
		if ctx.Err() != nil {
			break
		}
		if err := g.job(ctx, j); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (g *Gate) job(ctx context.Context, j Job) error {
	g.mu.Lock()
	_, done := g.decided[j.Key()]
	w, asking := g.waiting[j.Key()]
	g.mu.Unlock()
	if done {
		return nil
	}
	if asking {
		if j.Pages == 0 {
			j.Pages = w.pages
		}
		return g.awaitApproval(ctx, j, w.since)
	}
	// Hold it first, then look: a job that is printing already is decided
	// all the same, and cancelled if a policy says so.
	if !j.Held {
		if err := g.Spooler.Hold(ctx, j); err == nil {
			j.Held = true
		}
	}
	content := g.content(j)
	if j.Pages == 0 && content != nil {
		j.Pages = CountPages(content)
	}
	today := j.Pages
	if g.Ledger != nil {
		today += g.Ledger.Today(j.User, g.now())
	}
	v, err := g.Hooks.Decide(ctx, j, SpoolText(content), today)
	if err != nil {
		// DLP fails open: a job that cannot be decided prints, and the
		// failure is the agent's to report.
		v = Verdict{Decision: Print}
	}
	stamped := v.Watermark && v.Decision != Stop && j.Held && j.SpoolPath != "" &&
		StampSpoolFile(j.SpoolPath, j.Format, v.Line) == nil
	if v.Record != nil {
		v.Record(stamped)
	}
	switch v.Decision {
	case Stop:
		g.settle(j)
		return g.Spooler.Cancel(ctx, j)
	case Ask:
		if !j.Held {
			// It is printing; there is nothing to hold for an approver.
			// Cancel, as the policy wants it stopped until approved.
			g.settle(j)
			return g.Spooler.Cancel(ctx, j)
		}
		g.mu.Lock()
		g.waiting[j.Key()] = waitEntry{since: g.now(), pages: j.Pages}
		g.mu.Unlock()
		return g.awaitApproval(ctx, j, g.now())
	}
	return g.release(ctx, j)
}

func (g *Gate) release(ctx context.Context, j Job) error {
	g.settle(j)
	if g.Ledger != nil {
		g.Ledger.Add(j.User, j.Pages, g.now())
	}
	var err error
	if j.Held {
		err = g.Spooler.Release(ctx, j)
	}
	if g.Hooks.Printed != nil {
		g.Hooks.Printed(j)
	}
	return err
}

func (g *Gate) awaitApproval(ctx context.Context, j Job, since time.Time) error {
	timeout := g.ApprovalTimeout
	if timeout == 0 {
		timeout = time.Hour
	}
	a := Pending
	if g.Hooks.Ask != nil {
		a = g.Hooks.Ask(j)
	}
	timedOut := a == Pending && g.now().Sub(since) > timeout
	if a == Pending && !timedOut {
		return nil
	}
	g.mu.Lock()
	delete(g.waiting, j.Key())
	g.mu.Unlock()
	if g.Hooks.Settled != nil {
		g.Hooks.Settled(j, a, timedOut)
	}
	if a == Approved {
		return g.release(ctx, j)
	}
	g.settle(j)
	return g.Spooler.Cancel(ctx, j)
}

func (g *Gate) settle(j Job) {
	g.mu.Lock()
	g.decided[j.Key()] = g.now()
	g.mu.Unlock()
}

func (g *Gate) content(j Job) []byte {
	if j.SpoolPath == "" {
		return nil
	}
	max := g.MaxContent
	if max == 0 {
		max = 16 << 20
	}
	read := g.ReadSpool
	if read == nil {
		read = readBounded
	}
	b, err := read(j.SpoolPath, max)
	if err != nil {
		return nil
	}
	return b
}

// QueueName is the last path segment of a CUPS printer URI
// ("ipp://localhost/printers/HP-1" is "HP-1").
func QueueName(uri string) string {
	uri = strings.TrimRight(uri, "/")
	if i := strings.LastIndex(uri, "/"); i >= 0 {
		return uri[i+1:]
	}
	return uri
}
