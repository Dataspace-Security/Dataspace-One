package printgate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CUPS job states (RFC 8011).
const (
	jobPending    = 3
	jobHeld       = 4
	jobProcessing = 5
	jobStopped    = 6
)

// CUPS is the Linux and macOS spooler: the local cupsd over IPP, and
// lpadmin for the queue hold defaults.
type CUPS struct {
	ipp *ippClient
	// SpoolDir is where cupsd keeps job files (d<id>-001).
	SpoolDir string
	// StatePath remembers which queues the agent set to hold, so a crash
	// does not leave them holding after the policy is gone: the next start
	// puts them back.
	StatePath string
	// Lpadmin runs lpadmin; a seam for tests.
	Lpadmin func(ctx context.Context, args ...string) error

	mu       sync.Mutex
	printers map[string]cupsPrinter
	listedAt time.Time
	held     map[string]bool // queues whose default hold the agent set
}

type cupsPrinter struct {
	name    string
	virtual bool
	hold    string // the queue's own job-hold-until-default
}

// NewCUPS is the CUPS spooler for this machine.
func NewCUPS(socket, spoolDir, statePath string) *CUPS {
	c := &CUPS{ipp: newIPPClient(socket), SpoolDir: spoolDir, StatePath: statePath}
	c.Lpadmin = func(ctx context.Context, args ...string) error {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(cctx, lpadminPath(), args...).CombinedOutput() // #nosec G204 -- fixed program; queue names come from cupsd
		if err != nil {
			return fmt.Errorf("lpadmin %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	return c
}

func lpadminPath() string {
	for _, p := range []string{"/usr/sbin/lpadmin", "/usr/bin/lpadmin"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "lpadmin"
}

// refresh lists the queues, at most once a minute, and makes every queue
// hold new jobs by default.
func (c *CUPS) refresh(ctx context.Context) error {
	c.mu.Lock()
	fresh := time.Since(c.listedAt) < time.Minute && c.printers != nil
	c.mu.Unlock()
	if fresh {
		return nil
	}
	groups, err := c.ipp.do(ctx, "", opCUPSGetPrinters, []ippAttr{
		{tagKeyword, "requested-attributes", []any{"printer-name", "device-uri", "printer-make-and-model", "job-hold-until-default"}},
	})
	if errors.Is(err, errIPPNotFound) {
		groups, err = nil, nil // no printer is set up on this machine
	}
	if err != nil {
		return err
	}
	printers := map[string]cupsPrinter{}
	for _, g := range groups {
		if g.tag != tagPrinter {
			continue
		}
		name := g.str("printer-name")
		if name == "" {
			continue
		}
		printers[name] = cupsPrinter{
			name:    name,
			virtual: VirtualCUPS(g.str("device-uri"), g.str("printer-make-and-model")),
			hold:    g.str("job-hold-until-default"),
		}
	}
	c.mu.Lock()
	c.printers, c.listedAt = printers, time.Now()
	if c.held == nil {
		c.held = c.loadState()
	}
	var toHold []string
	for name, p := range printers {
		if !c.held[name] && p.hold != "indefinite" {
			toHold = append(toHold, name)
		}
	}
	c.mu.Unlock()
	var errs []error
	for _, name := range toHold {
		if err := c.Lpadmin(ctx, "-p", name, "-o", "job-hold-until-default=indefinite"); err != nil {
			errs = append(errs, err)
			continue
		}
		c.mu.Lock()
		c.held[name] = true
		c.saveState()
		c.mu.Unlock()
	}
	return errors.Join(errs...)
}

// Pending lists the jobs not yet completed.
func (c *CUPS) Pending(ctx context.Context) ([]Job, error) {
	if err := c.refresh(ctx); err != nil && c.printers == nil {
		return nil, err
	}
	c.mu.Lock()
	none := c.printers != nil && len(c.printers) == 0
	c.mu.Unlock()
	if none {
		return nil, nil // no printer, so no job to decide
	}
	groups, err := c.ipp.do(ctx, "", opGetJobs, []ippAttr{
		{tagURI, "printer-uri", []any{"ipp://localhost/"}},
		{tagKeyword, "which-jobs", []any{"not-completed"}},
		{tagKeyword, "requested-attributes", []any{"job-id", "job-name", "job-originating-user-name",
			"job-printer-uri", "job-state", "job-impressions", "copies", "document-format-supplied",
			"document-format", "time-at-creation"}},
	})
	if errors.Is(err, errIPPNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	printers := c.printers
	c.mu.Unlock()
	var jobs []Job
	for _, g := range groups {
		if g.tag != tagJob {
			continue
		}
		id := g.num("job-id")
		state := g.num("job-state")
		if id <= 0 || (state != jobPending && state != jobHeld && state != jobProcessing && state != jobStopped) {
			continue
		}
		queue := QueueName(g.str("job-printer-uri"))
		pages := g.num("job-impressions")
		if copies := g.num("copies"); copies > 1 && pages > 0 {
			pages *= copies
		}
		format := g.str("document-format-supplied")
		if format == "" {
			format = g.str("document-format")
		}
		j := Job{
			ID: strconv.Itoa(id), Queue: queue, Document: g.str("job-name"),
			User: g.str("job-originating-user-name"), Pages: pages, Format: format,
			Virtual: printers[queue].virtual, Held: state == jobHeld,
		}
		if t := g.num("time-at-creation"); t > 0 {
			j.Submitted = time.Unix(int64(t), 0)
		}
		if c.SpoolDir != "" {
			j.SpoolPath = filepath.Join(c.SpoolDir, fmt.Sprintf("d%05d-001", id))
		}
		jobs = append(jobs, j)
	}
	return jobs, nil
}

func jobID(j Job) (int, error) { return strconv.Atoi(j.ID) }

// Hold holds one job (one that was not held by the queue default).
func (c *CUPS) Hold(ctx context.Context, j Job) error {
	id, err := jobID(j)
	if err != nil {
		return err
	}
	return c.ipp.jobOp(ctx, opHoldJob, id)
}

// Release lets a held job print.
func (c *CUPS) Release(ctx context.Context, j Job) error {
	id, err := jobID(j)
	if err != nil {
		return err
	}
	return c.ipp.jobOp(ctx, opReleaseJob, id)
}

// Cancel cancels a job.
func (c *CUPS) Cancel(ctx context.Context, j Job) error {
	id, err := jobID(j)
	if err != nil {
		return err
	}
	return c.ipp.jobOp(ctx, opCancelJob, id)
}

// Wait polls: held jobs wait for the agent, so a second's delay costs
// nothing.
func (c *CUPS) Wait(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// Close puts back every queue default the agent set: with no print policy,
// jobs print straight away again. Jobs still held stay held -- they were
// never decided -- until someone releases them.
func (c *CUPS) Close() error {
	c.mu.Lock()
	held := c.held
	if held == nil {
		held = c.loadState()
	}
	c.mu.Unlock()
	var errs []error
	for name := range held {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := c.Lpadmin(ctx, "-p", name, "-o", "job-hold-until-default=no-hold")
		cancel()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		c.mu.Lock()
		delete(held, name)
		c.held = held
		c.saveState()
		c.mu.Unlock()
	}
	return errors.Join(errs...)
}

// Restore puts back the queue defaults a previous run left set (it ended
// without Close). Called at agent start, before any policy is known.
func (c *CUPS) Restore() error { return c.Close() }

func (c *CUPS) loadState() map[string]bool {
	m := map[string]bool{}
	if c.StatePath == "" {
		return m
	}
	b, err := os.ReadFile(c.StatePath)
	if err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// saveState is called with c.mu held.
func (c *CUPS) saveState() {
	if c.StatePath == "" {
		return
	}
	b, err := json.Marshal(c.held)
	if err != nil {
		return
	}
	tmp := c.StatePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, c.StatePath)
	}
}
