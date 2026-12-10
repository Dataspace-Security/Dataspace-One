package infrapatch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Timeouts after which a step that is still waiting fails.
const (
	// verifyTimeout: a server must report the target version within this
	// long of its patch step (it reports at its next inventory, and a
	// microcode update loads only after a restart).
	verifyTimeout = 24 * time.Hour
	// upgradeTimeout: a network device must come back on the new version.
	upgradeTimeout = 6 * time.Hour
	// taskTimeout: a vLCM remediation or a VM migration.
	taskTimeout = 24 * time.Hour
	// probeAttempts: an HTTP probe is tried on this many advances.
	probeAttempts = 3
	// maxStepsPerAdvance bounds one advance.
	maxStepsPerAdvance = 64
)

// advance is one Advance's working state: the change, the transaction,
// and the audit rows written at its end (after any script run or backup,
// whose own audit rows must not wait on this transaction's).
type advance struct {
	s        *Service
	tx       pgx.Tx
	tenantID uuid.UUID
	c        *Change
	audits   []pendingAudit
	targets  map[uuid.UUID]Target
	now      time.Time
}

type pendingAudit struct {
	action string
	detail map[string]any
}

func (a *advance) audit(action string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["title"] = a.c.Title
	a.audits = append(a.audits, pendingAudit{action: action, detail: detail})
}

// Advance moves an approved change on as far as it can now: it starts the
// next step when the maintenance window is open, polls a running one, and
// stops at a step waiting for a device, a vendor or an operator. Safe to
// call from several replicas: a change being advanced elsewhere is skipped.
func (s *Service) Advance(ctx context.Context, tenantID, id uuid.UUID) (Change, error) {
	var out Change
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		c, err := scanChange(tx.QueryRow(ctx, `select `+changeCols+` from infra_changes where id = $1 for update skip locked`, id))
		if noRows(err) {
			out, err = getChangeTx(ctx, tx, id, false)
			return err
		}
		if err != nil {
			return err
		}
		if !c.Active() {
			out, err = getChangeTx(ctx, tx, id, false)
			return err
		}
		win, err := loadWindow(ctx, tx, c.WindowID)
		if err != nil {
			return err
		}
		adv := &advance{s: s, tx: tx, tenantID: tenantID, c: &c, targets: map[uuid.UUID]Target{}}
		status := StatusRunning
		if c.Status == StatusApproved {
			adv.audit("infra.change_started", map[string]any{"window": win.Name})
		}
	loop:
		for n := 0; n < maxStepsPerAdvance && c.CurrentStep < len(c.Plan); n++ {
			st := &c.Plan[c.CurrentStep]
			adv.now = s.now()
			switch st.State {
			case StatePending:
				if !win.InWindow(adv.now) {
					status = StatusWaiting
					st.Message = "Waiting for the maintenance window " + win.Name
					if at, _, ok := win.NextOpen(adv.now); ok {
						st.Message += "; it next opens at " + at.UTC().Format(time.RFC3339)
					}
					break loop
				}
				t := adv.now
				st.StartedAt, st.Message = &t, ""
				adv.audit("infra.change_step_started", map[string]any{"step": st.Title, "kind": st.Kind, "op": st.Op, "host": st.Host})
				adv.run(ctx, st, true)
			case StateRunning:
				adv.run(ctx, st, false)
			}
			switch st.State {
			case StateOK:
				t := adv.now
				st.FinishedAt = &t
				adv.audit("infra.change_step_ok", map[string]any{"step": st.Title, "message": st.Message})
				c.CurrentStep++
				continue
			case StateFailed:
				t := adv.now
				st.FinishedAt = &t
				status = StatusFailed
				c.Error = clean(st.Title+": "+st.Message+". "+recoveryHint(c), 1000)
				adv.audit("infra.change_step_failed", map[string]any{"step": st.Title, "message": st.Message, "recovery": c.Recovery.Method})
				break loop
			case StateOperator:
				status = StatusWaiting
				break loop
			default:
				break loop
			}
		}
		if status != StatusFailed && c.CurrentStep >= len(c.Plan) {
			status = StatusSucceeded
			adv.audit("infra.change_succeeded", map[string]any{"steps": len(c.Plan)})
		}
		if err := saveChangeTx(ctx, tx, &c, status, s.now()); err != nil {
			return err
		}
		for _, p := range adv.audits {
			if err := s.audit(ctx, tx, tenantID, SystemActor, p.action, "infra_change", id.String(), p.detail); err != nil {
				return err
			}
		}
		out, err = getChangeTx(ctx, tx, id, false)
		return err
	})
	return out, err
}

func (a *advance) fail(st *Step, format string, args ...any) {
	st.State, st.Message = StateFailed, clean(fmt.Sprintf(format, args...), 500)
}

func (a *advance) ok(st *Step, msg string) {
	st.State, st.Message = StateOK, clean(msg, 500)
}

func (a *advance) running(st *Step, msg string) {
	st.State, st.Message = StateRunning, clean(msg, 500)
}

func (a *advance) elapsed(st *Step) time.Duration {
	if st.StartedAt == nil {
		return 0
	}
	return a.now.Sub(*st.StartedAt)
}

// run starts (start) or polls one step and leaves its new state on st.
func (a *advance) run(ctx context.Context, st *Step, start bool) {
	switch st.Kind {
	case StepGate, StepManual:
		st.State = StateOperator
		if st.Message == "" {
			st.Message = "Waiting for an operator to continue"
		}
	case StepScript:
		a.runScript(ctx, st, start)
	case StepVerify:
		a.runVerify(ctx, st)
	case StepProbe:
		a.runProbe(ctx, st)
	case StepNet:
		a.runNetwork(ctx, st, start)
	case StepVLCM:
		a.runVLCM(ctx, st, start)
	case StepPVE:
		a.runProxmox(ctx, st, start)
	default:
		a.fail(st, "unknown step kind %q", st.Kind)
	}
}

func (a *advance) runScript(ctx context.Context, st *Step, start bool) {
	s := a.s
	if s.hosts == nil {
		a.fail(st, "the script library is not available")
		return
	}
	if st.DeviceID == nil || st.Script == nil {
		a.fail(st, "the step names no device or script")
		return
	}
	if start {
		approver := Actor{Email: a.c.ApprovedBy}
		if a.c.ApprovedByID != nil {
			approver.UserID = *a.c.ApprovedByID
		}
		runID, err := s.hosts.StartScript(ctx, a.tenantID, HostStep{
			ScriptID: st.Script.ID, Version: st.Script.Version, Digest: st.Script.Digest, DeviceID: *st.DeviceID,
			Reason:    clean("Infrastructure change: "+a.c.Title+" ("+st.Op+")", 500),
			Requester: Actor{UserID: a.c.RequestedByID, Email: a.c.RequestedBy}, Approver: approver, ChangeID: a.c.ID,
		})
		if err != nil {
			a.fail(st, "could not start %s: %v", st.Script.Name, err)
			return
		}
		st.RunID = &runID
		a.running(st, "Sent "+st.Script.Name+" to "+st.Host)
		return
	}
	done, ok, detail, err := s.hosts.ScriptOutcome(ctx, a.tenantID, *st.RunID, *st.DeviceID)
	switch {
	case err != nil:
		st.Message = "Could not read the result yet: " + clean(err.Error(), 200)
	case !done:
	case ok:
		a.ok(st, st.Script.Name+" succeeded on "+st.Host+" "+detail)
	default:
		a.fail(st, "%s failed on %s: %s", st.Script.Name, st.Host, detail)
	}
}

// runVerify reads the server's last inventory: done when it reports the
// product at the target version or later.
func (a *advance) runVerify(ctx context.Context, st *Step) {
	if st.DeviceID == nil {
		a.fail(st, "the step names no server")
		return
	}
	eps, err := loadEndpoints(ctx, a.tx, st.DeviceID.String())
	if err != nil {
		a.fail(st, "reading inventory: %v", err)
		return
	}
	have := ""
	reboot := false
	for _, e := range eps {
		for _, as := range assetsFromEndpoint(e) {
			if as.Product == st.Arg && (have == "" || CompareVersions(as.Version, have) < 0) {
				// Several instances: the lowest must reach the target.
				have, reboot = as.Version, as.RebootPending
			}
		}
	}
	if have != "" && CompareVersions(have, a.c.TargetVersion) >= 0 {
		a.ok(st, fmt.Sprintf("%s reports %s %s", st.Host, st.Arg, have))
		return
	}
	if a.elapsed(st) > verifyTimeout {
		a.fail(st, "%s still reports %s %q after %s", st.Host, st.Arg, have, verifyTimeout)
		return
	}
	msg := fmt.Sprintf("Waiting for %s to report %s %s (now %q)", st.Host, st.Arg, a.c.TargetVersion, have)
	if reboot {
		msg += "; a restart is pending, and the new revision loads only after it"
	}
	a.running(st, msg)
}

func (a *advance) runProbe(ctx context.Context, st *Step) {
	st.Attempts++
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	code, err := probe(pctx, a.s, st.Arg)
	switch {
	case err == nil && code < 400:
		a.ok(st, fmt.Sprintf("%s answered %d", st.Arg, code))
	case st.Attempts >= probeAttempts:
		if err != nil {
			a.fail(st, "%s did not answer: %v", st.Arg, err)
		} else {
			a.fail(st, "%s answered %d", st.Arg, code)
		}
	default:
		a.running(st, fmt.Sprintf("Probe attempt %d of %d did not pass; trying again", st.Attempts, probeAttempts))
	}
}

// probe is one GET through the address policy; redirects are not followed.
func probe(ctx context.Context, s *Service, rawURL string) (int, error) {
	dialer := s.reach.Dialer(10 * time.Second)
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
			Proxy: nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// target loads a registered device and opens its credential, inside the
// advance's transaction.
func (a *advance) target(ctx context.Context, id uuid.UUID) (Target, []byte, error) {
	t, ok := a.targets[id]
	if !ok {
		var err error
		t, err = scanTarget(a.tx.QueryRow(ctx, `select `+targetCols+` from infra_targets where id = $1`, id))
		if noRows(err) {
			return t, nil, errf(ErrNotFound, "the device is no longer registered")
		}
		if err != nil {
			return t, nil, err
		}
		a.targets[id] = t
	}
	if a.s.sealer == nil {
		return t, nil, ErrNotConfigured
	}
	var sealed []byte
	if err := a.tx.QueryRow(ctx, `select secret_sealed from infra_targets where id = $1`, id).Scan(&sealed); err != nil {
		return t, nil, err
	}
	secret, err := a.s.sealer.Open(ctx, sealed)
	return t, secret, err
}

// backupTx stores a backup in the advance's transaction.
func (a *advance) backupTx(ctx context.Context, t Target, cfg []byte, reason string) (uuid.UUID, error) {
	sealed, err := a.s.sealer.Seal(ctx, cfg)
	if err != nil {
		return uuid.Nil, err
	}
	sum := sha256.Sum256(cfg)
	id := store.NewID()
	changeID := a.c.ID
	if _, err := a.tx.Exec(ctx, `insert into infra_config_backups (id, tenant_id, target_id, change_id, taken_at,
		sha256, size_bytes, content_sealed, taken_by, reason) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		id, a.tenantID, t.ID, changeID, a.now, hex.EncodeToString(sum[:]), len(cfg), sealed, SystemActor.Email, reason); err != nil {
		return uuid.Nil, err
	}
	a.audit("infra.config_backup_taken", map[string]any{"device": t.Name, "sha256": hex.EncodeToString(sum[:]),
		"size_bytes": len(cfg), "reason": reason})
	return id, nil
}

func (a *advance) backupContentTx(ctx context.Context, id uuid.UUID) ([]byte, error) {
	var sealed []byte
	if err := a.tx.QueryRow(ctx, `select content_sealed from infra_config_backups where id = $1`, id).Scan(&sealed); err != nil {
		return nil, err
	}
	return a.s.sealer.Open(ctx, sealed)
}

func (a *advance) runNetwork(ctx context.Context, st *Step, start bool) {
	if st.TargetID == nil {
		a.fail(st, "the step names no device")
		return
	}
	t, secret, err := a.target(ctx, *st.TargetID)
	if err != nil {
		a.fail(st, "%v", err)
		return
	}
	if st.Op == "diff" {
		a.runDiff(ctx, st)
		return
	}
	nd, err := a.s.drivers.Network(t, secret)
	if err != nil {
		a.fail(st, "%v", err)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	version := a.c.TargetVersion
	switch st.Op {
	case "backup_before", "backup_after":
		if st.Op == "backup_after" {
			f, err := nd.Facts(rctx)
			if err != nil {
				a.fail(st, "%s does not answer after the upgrade: %v", t.Name, err)
				return
			}
			if !versionMatches(f.Version, version) {
				a.fail(st, "%s reports %s, not %s", t.Name, f.Version, version)
				return
			}
			if _, err := a.tx.Exec(ctx, `update infra_targets set version = $2, last_read_at = $3, last_error = '' where id = $1`,
				t.ID, clean(f.Version, 80), a.now); err != nil {
				a.fail(st, "%v", err)
				return
			}
		}
		cfg, err := nd.Backup(rctx)
		if err != nil || len(cfg) == 0 {
			a.fail(st, "configuration backup of %s failed: %v", t.Name, err)
			return
		}
		id, err := a.backupTx(ctx, t, cfg, "change "+a.c.ID.String()+" "+st.Op)
		if err != nil {
			a.fail(st, "storing the backup: %v", err)
			return
		}
		st.BackupID = &id
		a.ok(st, fmt.Sprintf("Configuration of %s backed up (%d bytes)", t.Name, len(cfg)))
	case "upgrade":
		if start {
			if f, err := nd.Facts(rctx); err == nil && versionMatches(f.Version, version) {
				a.ok(st, t.Name+" already reports "+f.Version)
				return
			}
			job, err := nd.StartUpgrade(rctx, version)
			if errors.Is(err, ErrManualUpgrade) {
				st.State = StateOperator
				st.Instructions = manualUpgradeSteps(t.Kind, version)
				st.Message = "Guided manual upgrade: follow the steps, then confirm; DSS One reads the version back"
				return
			}
			if err != nil {
				a.fail(st, "%v", err)
				return
			}
			st.Job = job
			a.running(st, "Upgrade of "+t.Name+" started ("+job+")")
			return
		}
		next, done, err := nd.PollUpgrade(rctx, st.Job, version)
		switch {
		case err != nil:
			a.fail(st, "%v", err)
		case done:
			a.ok(st, t.Name+" reports "+version)
		case a.elapsed(st) > upgradeTimeout:
			a.fail(st, "%s did not report %s within %s", t.Name, version, upgradeTimeout)
		default:
			st.Job = next
			st.State = StateRunning
		}
	default:
		a.fail(st, "unknown network step %q", st.Op)
	}
}

func (a *advance) runDiff(ctx context.Context, st *Step) {
	var before, after *uuid.UUID
	for _, o := range a.c.Plan {
		if o.Kind == StepNet && o.TargetID != nil && *o.TargetID == *st.TargetID {
			switch o.Op {
			case "backup_before":
				before = o.BackupID
			case "backup_after":
				after = o.BackupID
			}
		}
	}
	if before == nil || after == nil {
		a.fail(st, "the before and after backups are missing")
		return
	}
	x, err := a.backupContentTx(ctx, *before)
	if err != nil {
		a.fail(st, "%v", err)
		return
	}
	y, err := a.backupContentTx(ctx, *after)
	if err != nil {
		a.fail(st, "%v", err)
		return
	}
	d := DiffConfigs(x, y)
	st.Diff = d.Lines
	if len(st.Diff) > 200 {
		st.Diff = st.Diff[:200]
	}
	a.ok(st, fmt.Sprintf("%d lines added, %d removed (secret values masked)", d.Added, d.Removed))
}

func (a *advance) runVLCM(ctx context.Context, st *Step, start bool) {
	if st.TargetID == nil {
		a.fail(st, "the step names no vCenter")
		return
	}
	t, secret, err := a.target(ctx, *st.TargetID)
	if err != nil {
		a.fail(st, "%v", err)
		return
	}
	vc, err := a.s.drivers.VCenter(t, secret)
	if err != nil {
		a.fail(st, "%v", err)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	if st.Op == "compliance" {
		status, err := vc.Compliance(rctx, st.Arg)
		switch {
		case err != nil:
			a.fail(st, "%v", err)
		case status == "COMPLIANT":
			a.ok(st, "Cluster "+st.Arg+" is compliant with its image")
		default:
			a.fail(st, "cluster %s is %s after remediation", st.Arg, status)
		}
		return
	}
	if start {
		var task string
		switch st.Op {
		case "check":
			clusters, err := vc.Clusters(rctx)
			if err != nil {
				a.fail(st, "%v", err)
				return
			}
			found := false
			for _, c := range clusters {
				if c.ID == st.Arg {
					found = true
					if !c.DRSEnabled {
						a.fail(st, "DRS is off on %s: vLCM could not evacuate a host before patching it", c.Name)
						return
					}
				}
			}
			if !found {
				a.fail(st, "vCenter has no cluster %s", st.Arg)
				return
			}
			task, err = vc.Check(rctx, st.Arg)
			if err != nil {
				a.fail(st, "%v", err)
				return
			}
		case "apply":
			task, err = vc.Apply(rctx, st.Arg)
			if err != nil {
				a.fail(st, "%v", err)
				return
			}
		default:
			a.fail(st, "unknown vLCM step %q", st.Op)
			return
		}
		st.Job = task
		a.running(st, "vLCM task "+task+" started")
		return
	}
	done, err := vc.Task(rctx, st.Job)
	switch {
	case err != nil:
		a.fail(st, "%v", err)
	case done:
		a.ok(st, "vLCM task "+st.Job+" succeeded")
	case a.elapsed(st) > taskTimeout:
		a.fail(st, "vLCM task %s still running after %s", st.Job, taskTimeout)
	}
}

// pveJob is a migration step's progress.
type pveJob struct {
	VMID int    `json:"vmid"`
	UPID string `json:"upid"`
}

// runProxmox migrates every running VM off a node, one at a time, before
// the node's agent upgrades it. A running container fails the step:
// containers move only by a restart migration, which is a decision for an
// operator, not for a patch run.
func (a *advance) runProxmox(ctx context.Context, st *Step, _ bool) {
	if st.TargetID == nil {
		a.fail(st, "the step names no Proxmox API")
		return
	}
	node, dest, _ := strings.Cut(st.Arg, ">")
	t, secret, err := a.target(ctx, *st.TargetID)
	if err != nil {
		a.fail(st, "%v", err)
		return
	}
	px, err := a.s.drivers.Proxmox(t, secret)
	if err != nil {
		a.fail(st, "%v", err)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	if st.Job != "" {
		var j pveJob
		_ = json.Unmarshal([]byte(st.Job), &j)
		done, err := px.Task(rctx, node, j.UPID)
		if err != nil {
			a.fail(st, "migrating VM %d: %v", j.VMID, err)
			return
		}
		if !done {
			if a.elapsed(st) > taskTimeout {
				a.fail(st, "migrating VM %d did not finish in %s", j.VMID, taskTimeout)
				return
			}
			a.running(st, fmt.Sprintf("Migrating VM %d to %s", j.VMID, dest))
			return
		}
	}
	vms, cts, err := px.Guests(rctx, node)
	if err != nil {
		a.fail(st, "%v", err)
		return
	}
	if len(cts) > 0 {
		a.fail(st, "%d containers run on %s; move or stop them first (containers migrate only with a restart)", len(cts), node)
		return
	}
	if len(vms) == 0 {
		st.Job = ""
		a.ok(st, "No VMs run on "+node)
		return
	}
	upid, err := px.Migrate(rctx, node, vms[0], dest)
	if err != nil {
		a.fail(st, "migrating VM %d: %v", vms[0], err)
		return
	}
	raw, _ := json.Marshal(pveJob{VMID: vms[0], UPID: upid})
	st.Job = string(raw)
	a.running(st, fmt.Sprintf("Migrating VM %d to %s (%d running)", vms[0], dest, len(vms)))
}

// SweepInterval is how often RunSweeps advances active changes.
const SweepInterval = time.Minute

// Sweep advances every active change of every tenant once.
func (s *Service) Sweep(ctx context.Context) (int, error) {
	type ref struct{ tenant, id uuid.UUID }
	var refs []ref
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select tenant_id, id from infra_changes
			where status in ('approved', 'running', 'waiting') order by updated_at limit 500`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ref
			if err := rows.Scan(&r.tenant, &r.id); err != nil {
				return err
			}
			refs = append(refs, r)
		}
		return rows.Err()
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, r := range refs {
		if _, err := s.Advance(ctx, r.tenant, r.id); err != nil {
			s.log.Warn("infrapatch: advancing a change failed", "change", r.id, "err", err)
			continue
		}
		n++
	}
	return n, nil
}

// RunSweeps advances active changes every SweepInterval until ctx ends.
func (s *Service) RunSweeps(ctx context.Context) {
	t := time.NewTicker(SweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("infrapatch: sweep failed", "err", err)
			}
		}
	}
}
