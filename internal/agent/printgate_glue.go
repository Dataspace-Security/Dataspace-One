package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/agent/printgate"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// printGateLoop runs the print gate while a policy names the print channel,
// like screenCaptureLoop. Before the first start it puts back any CUPS queue
// hold a previous run left behind (an agent that was killed while a policy
// held jobs), so a machine whose policy went away while the agent was down
// prints again.
func (a *Agent) printGateLoop(ctx context.Context) {
	restoreLeftoverHolds(a.cfg.DataDir, a)
	a.whileNamed(ctx, "print gate", func() bool { return a.cache.Bundle().Names(policy.Print) },
		func(ctx context.Context) error { return startPrintGate(ctx, a) })
}

// startPrintGate is a seam for tests.
var startPrintGate = func(ctx context.Context, a *Agent) error { return a.runPrintGate(ctx) }

// printSpooler is a seam for tests: the platform's spooler.
var printSpooler = printgate.Platform

func restoreLeftoverHolds(dataDir string, a *Agent) {
	if _, err := os.Stat(filepath.Join(dataDir, "print-holds.json")); err != nil {
		return
	}
	sp, err := printSpooler(dataDir)
	if err != nil {
		return
	}
	if err := sp.Close(); err != nil {
		a.log.Warn("could not put back the print queue holds a previous run set", "err", err)
	}
}

// whileNamed runs run while want says a policy names its channel, stops it
// when none does, and retries a failed start after appGateRetry. A run that
// reports verdict.ErrNoShim (nothing to run on this system) is not retried.
func (a *Agent) whileNamed(ctx context.Context, what string, want func() bool, run func(context.Context) error) {
	const check = 30 * time.Second
	var stop context.CancelFunc
	var failedAt atomic.Int64
	done := make(chan struct{})
	close(done)
	for {
		on := want()
		running := stop != nil
		select {
		case <-done:
			running, stop = false, nil
		default:
		}
		switch {
		case on && !running && time.Since(time.Unix(failedAt.Load(), 0)) > appGateRetry:
			rctx, cancel := context.WithCancel(ctx)
			stop = cancel
			done = make(chan struct{})
			finished := done
			go func() {
				defer close(finished)
				if err := run(rctx); err != nil && rctx.Err() == nil {
					if errors.Is(err, verdict.ErrNoShim) {
						a.log.Info(what + " not available on this machine")
						failedAt.Store(time.Now().Add(100 * 365 * 24 * time.Hour).Unix())
						return
					}
					failedAt.Store(time.Now().Unix())
					a.log.Warn(what+" unavailable", "err", err, "retry_in", appGateRetry)
				}
			}()
		case !on && running:
			stop()
			stop = nil
			a.log.Info(what + " lifted: no policy names its channel")
		}
		select {
		case <-ctx.Done():
			if stop != nil {
				stop()
				<-done
			}
			return
		case <-time.After(check):
		}
	}
}

func (a *Agent) runPrintGate(ctx context.Context) error {
	sp, err := printSpooler(a.cfg.DataDir)
	if errors.Is(err, printgate.ErrNoSpooler) {
		return verdict.ErrNoShim
	}
	if err != nil {
		return err
	}
	collectors.PrintGateOwnsJobs.Store(true)
	defer collectors.PrintGateOwnsJobs.Store(false)
	a.log.Info("print gate active: print jobs are held until decided")
	g := &printgate.Gate{
		Spooler: sp,
		Ledger:  printgate.OpenLedger(filepath.Join(a.cfg.DataDir, "print-ledger.json")),
		Log:     a.log,
		Hooks:   a.newPrintHooks().hooks(),
	}
	return g.Run(ctx)
}

// printHooks is the agent's side of the gate: decide and record each job,
// ask for approval, and record how a held job ended.
type printHooks struct {
	a *Agent

	mu      sync.Mutex
	pending map[string]protocol.Event // job key -> the event recorded when it was held for approval
}

func (a *Agent) newPrintHooks() *printHooks {
	return &printHooks{a: a, pending: map[string]protocol.Event{}}
}

func (h *printHooks) hooks() printgate.Hooks {
	return printgate.Hooks{Decide: h.decide, Ask: h.ask, Settled: h.settled, Printed: h.printed}
}

func spoolerProcess() string {
	if runtime.GOOS == "windows" {
		return "spoolsv.exe"
	}
	return "cupsd"
}

// printObservation is the observation for a held job.
func printObservation(j printgate.Job, content []byte, pagesToday int, fallbackUser string) collector.Observation {
	u := j.User
	if u == "" {
		u = fallbackUser
	}
	return collector.Observation{
		Channel:     collector.ChannelPrint,
		Operation:   collector.OpPrint,
		OccurredAt:  time.Now().UTC(),
		Source:      "printgate",
		Actor:       collector.Actor{User: u, Process: spoolerProcess()},
		Object:      collector.Object{Path: j.Document, Size: int64(len(content))},
		Destination: collector.Destination{Kind: "printer", Path: j.Queue},
		Inline:      content,
		Print: &collector.PrintJob{Printer: j.Queue, Virtual: j.Virtual,
			Pages: j.Pages, PagesToday: pagesToday},
	}
}

func (h *printHooks) decide(_ context.Context, j printgate.Job, content []byte, pagesToday int) (printgate.Verdict, error) {
	a := h.a
	obs := printObservation(j, content, pagesToday, a.user)
	started := time.Now()
	result, err := a.loop.Evaluate(obs)
	a.decideTimes.add(time.Since(started))
	if err != nil {
		a.evalFailed(obs, err)
		return printgate.Verdict{}, err
	}
	v := printgate.Verdict{Decision: printgate.Print}
	switch {
	case result.Applied && result.Verdict.Blocks():
		v.Decision = printgate.Stop
	case result.Applied && result.Verdict.RequiresApproval():
		v.Decision = printgate.Ask
	}
	a.loop.Settle(result, v.Decision != printgate.Print)
	if result.Watermark {
		host, _ := os.Hostname()
		v.Watermark, v.Line = true, printgate.MarkLine(obs.Actor.User, host, time.Now())
	}
	v.Record = func(stamped bool) {
		result.Event.PrintStamped = result.Event.PrintStamped || stamped
		if v.Decision == printgate.Ask {
			h.mu.Lock()
			h.pending[j.Key()] = result.Event
			h.mu.Unlock()
		}
		a.record(result, "print")
	}
	return v, nil
}

// approvalKey identifies one held job for the approval queue.
func approvalKey(j printgate.Job) string {
	s := sha256.Sum256([]byte(strings.Join([]string{"print", j.User, j.Queue, j.ID, j.Document}, "\x00")))
	return hex.EncodeToString(s[:])
}

func (h *printHooks) ask(j printgate.Job) printgate.Approval {
	h.mu.Lock()
	ev := h.pending[j.Key()]
	h.mu.Unlock()
	pages := ""
	if j.Pages > 0 {
		pages = fmt.Sprintf(", %d pages", j.Pages)
	}
	status, _ := h.a.browser.AskApproval(browser.ApprovalFiling{
		DedupeKey: approvalKey(j),
		Channel:   collector.ChannelPrint,
		ActorUser: j.User,
		Message:   fmt.Sprintf("Print %q on %s%s -- held in the queue until approved", j.Document, j.Queue, pages),
		EventID:   ev.EventID,
		Operation: collector.OpPrint,
	})
	switch status {
	case "approved":
		return printgate.Approved
	case "denied":
		return printgate.Denied
	}
	return printgate.Pending
}

// settled records how a job held for approval ended: one more event for the
// same action (the correlation id is kept), saying whether it printed.
// A request nobody answered in time ends like a refusal.
func (h *printHooks) settled(j printgate.Job, a printgate.Approval, _ bool) {
	h.mu.Lock()
	ev, ok := h.pending[j.Key()]
	delete(h.pending, j.Key())
	h.mu.Unlock()
	if !ok {
		return
	}
	if id, err := uuid.NewV7(); err == nil {
		ev.EventID = id.String()
	}
	ev.OccurredAt = time.Now().UTC()
	ev.Verdict.Approved = a == printgate.Approved
	ev.Verdict.Enforced = a != printgate.Approved
	if err := h.a.spool.Append(ev); err != nil {
		h.a.dropped.Add(1)
		h.a.log.Warn("could not spool an event", "kind", "print", "err", err)
	}
}

// printed looks for the file a virtual queue wrote and decides it as a file
// created on the device (PRD 37: print to PDF is file creation): a policy on
// the file channel classifies it, and a quarantine verdict moves it into the
// vault.
func (h *printHooks) printed(j printgate.Job) {
	if !j.Virtual {
		return
	}
	go h.a.findPrintOutput(j, printOutputDirs(j.User), 2*time.Minute)
}

var printOutputExts = []string{".pdf", ".xps", ".oxps", ".ps"}

func (a *Agent) findPrintOutput(j printgate.Job, dirs []string, within time.Duration) {
	since := time.Now().Add(-5 * time.Second)
	if !j.Submitted.IsZero() && j.Submitted.Before(since) {
		since = j.Submitted.Add(-5 * time.Second)
	}
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if p := printgate.FindOutput(dirs, since, printOutputExts); p != "" {
			fi, err := os.Stat(p)
			if err != nil {
				return
			}
			a.handle(collector.Observation{
				Channel:     collector.ChannelFile,
				Operation:   collector.OpCreate,
				OccurredAt:  time.Now().UTC(),
				Source:      "printgate",
				Actor:       collector.Actor{User: j.User, Process: "print to file (" + j.Queue + ")"},
				Object:      collector.Object{Path: p, Size: fi.Size()},
				Destination: collector.Destination{Kind: "internal", Path: j.Queue},
			})
			return
		}
		time.Sleep(5 * time.Second)
	}
}

// printOutputDirs are where a print-to-file queue's output is looked for:
// the person's home and its usual folders, and CUPS-PDF's ~/PDF.
func printOutputDirs(account string) []string {
	name := account
	if i := strings.LastIndexAny(name, `\`); i >= 0 {
		name = name[i+1:]
	}
	if i := strings.Index(name, "@"); i > 0 {
		name = name[:i]
	}
	home := ""
	if u, err := user.Lookup(name); err == nil {
		home = u.HomeDir
	}
	if home == "" {
		switch runtime.GOOS {
		case "windows":
			home = filepath.Join(os.Getenv("SystemDrive")+`\`, "Users", name)
		case "darwin":
			home = filepath.Join("/Users", name)
		default:
			home = filepath.Join("/home", name)
		}
	}
	return []string{home, filepath.Join(home, "Desktop"), filepath.Join(home, "Documents"),
		filepath.Join(home, "Downloads"), filepath.Join(home, "PDF")}
}
