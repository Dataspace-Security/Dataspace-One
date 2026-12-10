package k8s

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Rolling node maintenance: one node at a time, cordon, drain through the
// Eviction API (so PodDisruptionBudgets are honoured), patch through the
// agent on the node, uncordon, check the node is healthy, then the next node.
// A run starts only after a second person approves it, can be paused at any
// point, and pauses itself rather than carrying on when something is wrong:
// a node that does not come back healthy stops the run before the next node
// is touched.

// Run states.
const (
	RunAwaitingApproval = "awaiting_approval"
	RunRunning          = "running"
	RunPaused           = "paused"
	RunCompleted        = "completed"
	RunCancelled        = "cancelled"
	RunRejected         = "rejected"
)

// Node steps, in order.
const (
	StepPending  = "pending"
	StepCordon   = "cordon"
	StepDrain    = "drain"
	StepPatch    = "patch"
	StepUncordon = "uncordon"
	StepHealth   = "health"
	StepDone     = "done"
)

// Time limits after which a step pauses the run for a person to look.
var (
	DrainTimeout  = 60 * time.Minute
	PatchTimeout  = 6 * time.Hour
	HealthTimeout = 15 * time.Minute
)

// NodeStep is one node's place in a run.
type NodeStep struct {
	Name      string    `json:"name"`
	DeviceID  string    `json:"device_id,omitempty"`
	Step      string    `json:"step"`
	StartedAt time.Time `json:"started_at,omitzero"`
	Detail    string    `json:"detail,omitempty"`
}

// LogEntry is one thing a run did.
type LogEntry struct {
	At   time.Time `json:"at"`
	Node string    `json:"node,omitempty"`
	Text string    `json:"text"`
}

// Run is a maintenance run's state, stored whole.
type Run struct {
	State   string     `json:"state"`
	Nodes   []NodeStep `json:"nodes"`
	Current int        `json:"current"`
	Detail  string     `json:"detail,omitempty"`
	Log     []LogEntry `json:"log"`
}

// NewRun is a run over nodes in the given order, waiting for approval.
func NewRun(nodes []NodeStep) Run {
	for i := range nodes {
		nodes[i].Step = StepPending
	}
	return Run{State: RunAwaitingApproval, Nodes: nodes, Log: []LogEntry{}}
}

// PodRef is one pod on a node.
type PodRef struct {
	Namespace string
	Name      string
	// Skip: owned by a DaemonSet, a static (mirror) pod, or finished --
	// drain leaves these, as kubectl drain does.
	Skip bool
}

// ClusterAPI is what a run needs from the cluster.
type ClusterAPI interface {
	SetUnschedulable(ctx context.Context, node string, on bool) error
	Evict(ctx context.Context, namespace, pod string) error
	PodsOnNode(ctx context.Context, node string) ([]PodRef, error)
	Node(ctx context.Context, name string) (Node, error)
}

// PatchGate answers whether the agent on a device has finished patching
// since a time: no patch work outstanding, no restart pending, and a
// check-in after it.
type PatchGate interface {
	Patched(ctx context.Context, deviceID string, since time.Time) (bool, string, error)
}

// PodsOnNode lists the pods scheduled on node.
func (c *Client) PodsOnNode(ctx context.Context, node string) ([]PodRef, error) {
	if !ValidName(node) {
		return nil, errors.New("k8s: not a node name")
	}
	pods, _, err := c.pods(ctx, "spec.nodeName="+node)
	if err != nil {
		return nil, err
	}
	out := make([]PodRef, 0, len(pods))
	for _, p := range pods {
		skip := p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed"
		if _, mirror := p.Metadata.Annotations["kubernetes.io/config.mirror"]; mirror {
			skip = true
		}
		for _, o := range p.Metadata.OwnerReferences {
			if o.Kind == "DaemonSet" {
				skip = true
			}
		}
		out = append(out, PodRef{Namespace: p.Metadata.Namespace, Name: p.Metadata.Name, Skip: skip})
	}
	return out, nil
}

func (r *Run) log(now time.Time, node, format string, args ...any) {
	r.Log = append(r.Log, LogEntry{At: now.UTC(), Node: node, Text: fmt.Sprintf(format, args...)})
	if len(r.Log) > 500 {
		r.Log = r.Log[len(r.Log)-500:]
	}
}

func (r *Run) pause(now time.Time, node, why string) {
	r.State = RunPaused
	r.Detail = why
	r.log(now, node, "paused: %s", why)
}

func (r *Run) next(n *NodeStep, step string, now time.Time) {
	n.Step, n.StartedAt, n.Detail = step, now.UTC(), ""
}

// Step advances a running run by at most one step of the current node and
// reports whether anything changed. It is safe to call again after a crash:
// every step is idempotent (cordoning a cordoned node, evicting a pod that
// is gone, uncordoning an uncordoned node).
func Step(ctx context.Context, r *Run, api ClusterAPI, gate PatchGate, now time.Time) bool {
	if r.State != RunRunning || r.Current >= len(r.Nodes) {
		return false
	}
	n := &r.Nodes[r.Current]
	switch n.Step {
	case StepPending:
		r.next(n, StepCordon, now)
		r.log(now, n.Name, "started")
		return true
	case StepCordon:
		if err := api.SetUnschedulable(ctx, n.Name, true); err != nil {
			r.pause(now, n.Name, "cordon failed: "+err.Error())
			return true
		}
		r.log(now, n.Name, "cordoned")
		r.next(n, StepDrain, now)
		return true
	case StepDrain:
		pods, err := api.PodsOnNode(ctx, n.Name)
		if err != nil {
			r.pause(now, n.Name, "listing the node's pods failed: "+err.Error())
			return true
		}
		left, blocked := 0, 0
		for _, p := range pods {
			if p.Skip {
				continue
			}
			left++
			switch err := api.Evict(ctx, p.Namespace, p.Name); {
			case errors.Is(err, ErrDisruptionBudget):
				blocked++
			case err != nil:
				r.pause(now, n.Name, fmt.Sprintf("evicting %s/%s failed: %v", p.Namespace, p.Name, err))
				return true
			}
		}
		if left == 0 {
			r.log(now, n.Name, "drained")
			r.next(n, StepPatch, now)
			return true
		}
		detail := fmt.Sprintf("%d pods being evicted", left)
		if blocked > 0 {
			detail += fmt.Sprintf("; %d waiting for a disruption budget", blocked)
		}
		if now.Sub(n.StartedAt) > DrainTimeout {
			r.pause(now, n.Name, "the drain has not finished within "+DrainTimeout.String()+": "+detail)
			return true
		}
		changed := n.Detail != detail
		n.Detail = detail
		return changed
	case StepPatch:
		if n.DeviceID == "" {
			r.pause(now, n.Name, "the node is not linked to a device running the agent, so it cannot be patched from here")
			return true
		}
		ok, detail, err := gate.Patched(ctx, n.DeviceID, n.StartedAt)
		if err != nil {
			r.pause(now, n.Name, "reading the device's patch state failed: "+err.Error())
			return true
		}
		if ok {
			r.log(now, n.Name, "patched by the agent")
			r.next(n, StepUncordon, now)
			return true
		}
		if now.Sub(n.StartedAt) > PatchTimeout {
			r.pause(now, n.Name, "the agent has not finished patching within "+PatchTimeout.String()+": "+detail)
			return true
		}
		changed := n.Detail != detail
		n.Detail = detail
		return changed
	case StepUncordon:
		if err := api.SetUnschedulable(ctx, n.Name, false); err != nil {
			r.pause(now, n.Name, "uncordon failed: "+err.Error())
			return true
		}
		r.log(now, n.Name, "uncordoned")
		r.next(n, StepHealth, now)
		return true
	case StepHealth:
		node, err := api.Node(ctx, n.Name)
		if err == nil && node.Ready && !node.Unschedulable && node.LastHeartbeat.After(n.StartedAt) {
			r.log(now, n.Name, "healthy")
			r.next(n, StepDone, now)
			r.Current++
			if r.Current >= len(r.Nodes) {
				r.State = RunCompleted
				r.Detail = ""
				r.log(now, "", "every node is done")
			}
			return true
		}
		if now.Sub(n.StartedAt) > HealthTimeout {
			why := "the node is not Ready"
			if err != nil {
				why = "the node could not be read: " + err.Error()
			}
			r.pause(now, n.Name, why+" after "+HealthTimeout.String()+"; stopped before the next node")
			return true
		}
		changed := n.Detail != "waiting for the node to report Ready"
		n.Detail = "waiting for the node to report Ready"
		return changed
	}
	return false
}
