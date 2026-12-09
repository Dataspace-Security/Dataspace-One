// Package osbaseline evaluates configuration baseline rules on the device
// and applies the remediations an administrator approved (PRD 7.20).
//
// The rules come from the signed ops document as ids from the fixed
// catalogue in internal/baseline; each id maps to code here that reads one
// setting, and for some, changes it and puts it back. Nothing the server
// sends is executed: an unknown id is an error result and nothing runs.
//
// A remediation runs only for an order in the signed ops document, once
// (the order id is remembered), and is reported applied only when the rule
// passes when read again afterwards. Before changing a setting the device
// records what it found, so a rollback order can put exactly that back.
//
// This is configuration, not patching (Rule 12): nothing here touches the
// patch engine, its tickets or its inventory.
package osbaseline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/baseline"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Host is what the checks need from the machine (a fake in tests).
type Host interface {
	OS() string
	// Run starts a program with no shell. code is its exit status.
	Run(ctx context.Context, name string, args ...string) (out []byte, code int, err error)
	// PowerShell runs a script with extra environment (Windows only).
	PowerShell(ctx context.Context, script string, env ...string) ([]byte, error)
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte) error
	Remove(path string) error
	Glob(pattern string) ([]string, error)
	LookPath(name string) error
}

// errNotApplicable marks a rule that does not apply to this machine (the
// component it checks is absent).
var errNotApplicable = errors.New("not applicable on this machine")

// rule is one catalogue check implemented for one OS.
type rule struct {
	// check reads the setting: pass or not, and what was seen.
	check func(ctx context.Context, h Host, value int) (bool, string, error)
	// remediate changes the setting and returns what it was, for rollback.
	remediate func(ctx context.Context, h Host, value int) (string, error)
	// rollback puts back what remediate found.
	rollback func(ctx context.Context, h Host, previous string) error
}

// Evaluator runs rules and orders on one device.
type Evaluator struct {
	host Host
	dir  string
	now  func() time.Time

	mu    sync.Mutex
	state persisted
}

// persisted survives restarts: which orders ran, and each rule's value
// before the last remediation the device applied.
type persisted struct {
	Done     map[string]protocol.BaselineOrderResult `json:"done"`
	Previous map[string]string                       `json:"previous"`
}

const stateFile = "baseline-state.json"

// New opens an evaluator keeping its state in dir.
func New(h Host, dir string) *Evaluator {
	e := &Evaluator{host: h, dir: dir, now: time.Now}
	e.state = persisted{Done: map[string]protocol.BaselineOrderResult{}, Previous: map[string]string{}}
	if b, err := os.ReadFile(filepath.Join(dir, stateFile)); err == nil {
		var st persisted
		if json.Unmarshal(b, &st) == nil {
			if st.Done != nil {
				e.state.Done = st.Done
			}
			if st.Previous != nil {
				e.state.Previous = st.Previous
			}
		}
	}
	return e
}

func (e *Evaluator) save() error {
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(e.state)
	if err != nil {
		return err
	}
	tmp := filepath.Join(e.dir, stateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(e.dir, stateFile))
}

func (e *Evaluator) lookup(id string) (baseline.Check, rule, error) {
	c, ok := baseline.Lookup(id)
	if !ok {
		return c, rule{}, fmt.Errorf("unknown rule %s; this agent does not know it", id)
	}
	if c.OS != e.host.OS() {
		return c, rule{}, errNotApplicable
	}
	r, ok := rules[id]
	if !ok || r.check == nil {
		return c, rule{}, fmt.Errorf("rule %s is not implemented by this agent", id)
	}
	return c, r, nil
}

// checkTimeout bounds one check, remediation or rollback.
const checkTimeout = 2 * time.Minute

// Evaluate reads every rule.
func (e *Evaluator) Evaluate(ctx context.Context, rs []protocol.BaselineRule) []protocol.BaselineResult {
	out := make([]protocol.BaselineResult, 0, len(rs))
	for _, br := range rs {
		res := protocol.BaselineResult{RuleID: br.ID}
		c, r, err := e.lookup(br.ID)
		if err == nil {
			cctx, cancel := context.WithTimeout(ctx, checkTimeout)
			var pass bool
			pass, res.Observed, err = r.check(cctx, e.host, c.ValueFor(br.Value))
			cancel()
			if err == nil {
				res.Status = protocol.BaselineFail
				if pass {
					res.Status = protocol.BaselinePass
				}
			}
		}
		switch {
		case errors.Is(err, errNotApplicable):
			res.Status, res.Observed = protocol.BaselineNotApplicable, err.Error()
		case err != nil:
			res.Status, res.Observed = protocol.BaselineError, err.Error()
		}
		res.CheckedAt = e.now().UTC()
		out = append(out, res)
	}
	return out
}

// Act carries out the orders not yet done and returns what happened to
// each order still listed (a done order is reported again until the server
// stops listing it, so a lost report is not a lost outcome).
func (e *Evaluator) Act(ctx context.Context, orders []protocol.BaselineOrder) []protocol.BaselineOrderResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []protocol.BaselineOrderResult
	listed := map[string]bool{}
	for _, o := range orders {
		listed[o.ID] = true
		if done, ok := e.state.Done[o.ID]; ok {
			out = append(out, done)
			continue
		}
		res := e.actOne(ctx, o)
		e.state.Done[o.ID] = res
		_ = e.save()
		out = append(out, res)
	}
	// Forget outcomes the server no longer lists: it has recorded them.
	for id := range e.state.Done {
		if !listed[id] {
			delete(e.state.Done, id)
		}
	}
	_ = e.save()
	return out
}

func (e *Evaluator) actOne(ctx context.Context, o protocol.BaselineOrder) protocol.BaselineOrderResult {
	res := protocol.BaselineOrderResult{OrderID: o.ID, RuleID: o.RuleID, At: e.now().UTC()}
	c, r, err := e.lookup(o.RuleID)
	if err != nil {
		res.State, res.Detail = protocol.BaselineOrderNotPossible, err.Error()
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	value := c.ValueFor(o.Value)
	switch o.Action {
	case protocol.BaselineRemediate:
		if r.remediate == nil {
			res.State, res.Detail = protocol.BaselineOrderNotPossible, "no remediation for this rule: "+c.NoRemediation
			return res
		}
		if pass, seen, err := r.check(ctx, e.host, value); err == nil && pass {
			res.State, res.Detail = protocol.BaselineOrderApplied, "already compliant ("+seen+"); nothing changed"
			return res
		}
		prev, err := r.remediate(ctx, e.host, value)
		if err != nil {
			res.State, res.Detail = protocol.BaselineOrderFailed, err.Error()
			return res
		}
		e.state.Previous[o.RuleID] = prev
		res.Previous = prev
		// The setting is only remediated when the rule passes when read again.
		pass, seen, err := r.check(ctx, e.host, value)
		switch {
		case err != nil:
			res.State, res.Detail = protocol.BaselineOrderFailed, "changed, but could not read it back: "+err.Error()
		case !pass:
			res.State, res.Detail = protocol.BaselineOrderFailed, "changed, but the rule still fails: "+seen
		default:
			res.State, res.Detail = protocol.BaselineOrderApplied, "now "+seen
		}
	case protocol.BaselineRollback:
		prev, ok := e.state.Previous[o.RuleID]
		if r.rollback == nil || !ok {
			res.State, res.Detail = protocol.BaselineOrderNotPossible, "this device has no recorded value from a remediation of this rule to put back"
			return res
		}
		if err := r.rollback(ctx, e.host, prev); err != nil {
			res.State, res.Detail = protocol.BaselineOrderFailed, err.Error()
			return res
		}
		delete(e.state.Previous, o.RuleID)
		res.State, res.Previous = protocol.BaselineOrderRolledBack, prev
		res.Detail = "restored the value found before the remediation"
		if _, seen, err := r.check(ctx, e.host, value); err == nil {
			res.Detail += "; now " + seen
		}
	default:
		res.State, res.Detail = protocol.BaselineOrderNotPossible, "unknown action "+o.Action
	}
	return res
}
