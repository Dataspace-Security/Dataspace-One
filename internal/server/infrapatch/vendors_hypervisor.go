package infrapatch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// VMware vCenter: the vSphere Automation REST API (/api, vSphere 7.0 U2
// and later). A session is created with the account's user name and
// password and then carried in vmware-api-session-id. Host patching is
// vSphere Lifecycle Manager's: a cluster managed by a single image is
// checked and remediated as a whole, and vLCM itself puts each host in
// maintenance mode (DRS evacuates its VMs), patches it and brings it back,
// one host at a time. DSS One never accepts an EULA on anyone's behalf: a
// remediation that needs one fails and says so.
type vCenter struct {
	c          *vendorClient
	user, pass string
	mu         sync.Mutex
	session    string
}

var vcIDRe = regexp.MustCompile(`^[A-Za-z0-9:._-]{1,80}$`)

func (v *vCenter) login(ctx context.Context) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.session != "" {
		return v.session, nil
	}
	b, err := v.c.do(ctx, "POST", "/api/session", nil, map[string]string{"Authorization": "Basic " + basicAuth(v.user, v.pass)})
	if err != nil {
		return "", err
	}
	var tok string
	if err := json.Unmarshal(b, &tok); err != nil || tok == "" {
		return "", fmt.Errorf("%w: vCenter session: unexpected answer", ErrUnavailable)
	}
	v.session = tok
	return tok, nil
}

func (v *vCenter) call(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	tok, err := v.login(ctx)
	if err != nil {
		return nil, err
	}
	h := map[string]string{"vmware-api-session-id": tok, "Accept": "application/json"}
	if body != nil {
		h["Content-Type"] = "application/json"
	}
	return v.c.do(ctx, method, path, body, h)
}

func (v *vCenter) Clusters(ctx context.Context) ([]HypervisorCluster, error) {
	b, err := v.call(ctx, "GET", "/api/vcenter/cluster", nil)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Cluster    string `json:"cluster"`
		Name       string `json:"name"`
		DRSEnabled bool   `json:"drs_enabled"`
		HAEnabled  bool   `json:"ha_enabled"`
	}
	if err := json.Unmarshal(b, &rows); err != nil {
		return nil, fmt.Errorf("%w: vCenter clusters: %v", ErrUnavailable, err)
	}
	out := []HypervisorCluster{}
	for _, r := range rows {
		out = append(out, HypervisorCluster{ID: r.Cluster, Name: r.Name, DRSEnabled: r.DRSEnabled, HAEnabled: r.HAEnabled})
	}
	return out, nil
}

// Hosts lists ESXi hosts by cluster, with the base image version vLCM
// reports for each (empty when the host is not image-managed).
func (v *vCenter) Hosts(ctx context.Context) ([]HypervisorHost, error) {
	clusters, err := v.Clusters(ctx)
	if err != nil {
		return nil, err
	}
	var out []HypervisorHost
	for _, c := range clusters {
		if !vcIDRe.MatchString(c.ID) {
			continue
		}
		b, err := v.call(ctx, "GET", "/api/vcenter/host?clusters="+url.QueryEscape(c.ID), nil)
		if err != nil {
			return nil, err
		}
		var rows []struct {
			Host            string `json:"host"`
			Name            string `json:"name"`
			ConnectionState string `json:"connection_state"`
		}
		if err := json.Unmarshal(b, &rows); err != nil {
			return nil, fmt.Errorf("%w: vCenter hosts: %v", ErrUnavailable, err)
		}
		for _, r := range rows {
			h := HypervisorHost{ID: r.Host, Name: r.Name, Cluster: c.Name, State: r.ConnectionState}
			if vcIDRe.MatchString(r.Host) {
				if sb, err := v.call(ctx, "GET", "/api/esx/settings/hosts/"+r.Host+"/software", nil); err == nil {
					var sw struct {
						BaseImage struct {
							Version string `json:"version"`
						} `json:"base_image"`
					}
					if json.Unmarshal(sb, &sw) == nil {
						h.Version = sw.BaseImage.Version
					}
				}
			}
			out = append(out, h)
		}
	}
	return out, nil
}

func (v *vCenter) Compliance(ctx context.Context, cluster string) (string, error) {
	if !vcIDRe.MatchString(cluster) {
		return "", errf(ErrInvalid, "bad cluster id")
	}
	b, err := v.call(ctx, "GET", "/api/esx/settings/clusters/"+cluster+"/software/compliance", nil)
	if err != nil {
		return "", err
	}
	var doc struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return "", fmt.Errorf("%w: vLCM compliance: %v", ErrUnavailable, err)
	}
	return doc.Status, nil
}

func (v *vCenter) task(ctx context.Context, cluster, action string, body []byte) (string, error) {
	if !vcIDRe.MatchString(cluster) {
		return "", errf(ErrInvalid, "bad cluster id")
	}
	b, err := v.call(ctx, "POST", "/api/esx/settings/clusters/"+cluster+"/software?action="+action+"&vmw-task=true", body)
	if err != nil {
		return "", err
	}
	var id string
	if err := json.Unmarshal(b, &id); err != nil || id == "" {
		return "", fmt.Errorf("%w: vLCM %s returned no task", ErrUnavailable, action)
	}
	return id, nil
}

func (v *vCenter) Check(ctx context.Context, cluster string) (string, error) {
	return v.task(ctx, cluster, "check", []byte(`{}`))
}

// Apply remediates the cluster. accept_eula is left out on purpose.
func (v *vCenter) Apply(ctx context.Context, cluster string) (string, error) {
	return v.task(ctx, cluster, "apply", []byte(`{}`))
}

func (v *vCenter) Task(ctx context.Context, task string) (bool, error) {
	if !vcIDRe.MatchString(task) {
		return false, errf(ErrInvalid, "bad task id")
	}
	b, err := v.call(ctx, "GET", "/api/cis/tasks/"+task, nil)
	if err != nil {
		return false, err
	}
	var doc struct {
		Status string `json:"status"`
		Error  struct {
			Messages []struct {
				DefaultMessage string `json:"default_message"`
			} `json:"messages"`
		} `json:"error"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return false, fmt.Errorf("%w: vCenter task: %v", ErrUnavailable, err)
	}
	switch doc.Status {
	case "SUCCEEDED":
		return true, nil
	case "FAILED":
		msg := "failed"
		if len(doc.Error.Messages) > 0 {
			msg = doc.Error.Messages[0].DefaultMessage
		}
		return true, fmt.Errorf("vLCM task %s: %s", task, clean(msg, 300))
	}
	return false, nil
}

// Proxmox VE: the /api2/json API with an API token
// (Authorization: PVEAPIToken=user@realm!tokenid=secret). DSS One uses it
// to list nodes and their versions and to live-migrate running VMs off a
// node before the node's own agent upgrades it with apt.
type proxmox struct {
	c       *vendorClient
	tokenID string
	secret  string
}

var (
	pveNodeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
	pveUPIDRe = regexp.MustCompile(`^UPID:[A-Za-z0-9.:@!_-]{1,200}$`)
)

func (p *proxmox) call(ctx context.Context, method, path string, form url.Values) ([]byte, error) {
	h := map[string]string{"Authorization": "PVEAPIToken=" + p.tokenID + "=" + p.secret}
	var body []byte
	if form != nil {
		body = []byte(form.Encode())
		h["Content-Type"] = "application/x-www-form-urlencoded"
	}
	b, err := p.c.do(ctx, method, "/api2/json"+path, body, h)
	if err != nil {
		return nil, err
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, fmt.Errorf("%w: Proxmox answer: %v", ErrUnavailable, err)
	}
	return env.Data, nil
}

func (p *proxmox) Nodes(ctx context.Context) ([]HypervisorHost, error) {
	b, err := p.call(ctx, "GET", "/nodes", nil)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Node   string `json:"node"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(b, &rows); err != nil {
		return nil, fmt.Errorf("%w: Proxmox nodes: %v", ErrUnavailable, err)
	}
	var out []HypervisorHost
	for _, r := range rows {
		if !pveNodeRe.MatchString(r.Node) {
			continue
		}
		h := HypervisorHost{ID: r.Node, Name: r.Node, State: r.Status}
		if vb, err := p.call(ctx, "GET", "/nodes/"+r.Node+"/version", nil); err == nil {
			var v struct {
				Version string `json:"version"`
			}
			_ = json.Unmarshal(vb, &v)
			h.Version = v.Version
		}
		// The node's cached list of updates (GET reads the cache; DSS One
		// never refreshes it).
		if ub, err := p.call(ctx, "GET", "/nodes/"+r.Node+"/apt/update", nil); err == nil {
			var ups []json.RawMessage
			if json.Unmarshal(ub, &ups) == nil {
				h.Updates = len(ups)
			}
		}
		out = append(out, h)
	}
	return out, nil
}

func (p *proxmox) Guests(ctx context.Context, node string) ([]int, []int, error) {
	if !pveNodeRe.MatchString(node) {
		return nil, nil, errf(ErrInvalid, "bad node name")
	}
	running := func(kind string) ([]int, error) {
		b, err := p.call(ctx, "GET", "/nodes/"+node+"/"+kind, nil)
		if err != nil {
			return nil, err
		}
		var rows []struct {
			VMID   json.Number `json:"vmid"`
			Status string      `json:"status"`
		}
		if err := json.Unmarshal(b, &rows); err != nil {
			return nil, fmt.Errorf("%w: Proxmox %s: %v", ErrUnavailable, kind, err)
		}
		var ids []int
		for _, r := range rows {
			if r.Status != "running" {
				continue
			}
			if n, err := strconv.Atoi(r.VMID.String()); err == nil {
				ids = append(ids, n)
			}
		}
		return ids, nil
	}
	vms, err := running("qemu")
	if err != nil {
		return nil, nil, err
	}
	cts, err := running("lxc")
	return vms, cts, err
}

func (p *proxmox) Migrate(ctx context.Context, node string, vmid int, target string) (string, error) {
	if !pveNodeRe.MatchString(node) || !pveNodeRe.MatchString(target) || vmid <= 0 {
		return "", errf(ErrInvalid, "bad migration")
	}
	b, err := p.call(ctx, "POST", fmt.Sprintf("/nodes/%s/qemu/%d/migrate", node, vmid),
		url.Values{"target": {target}, "online": {"1"}})
	if err != nil {
		return "", err
	}
	var upid string
	if err := json.Unmarshal(b, &upid); err != nil || !pveUPIDRe.MatchString(upid) {
		return "", fmt.Errorf("%w: Proxmox migration returned no task", ErrUnavailable)
	}
	return upid, nil
}

func (p *proxmox) Task(ctx context.Context, node, upid string) (bool, error) {
	if !pveNodeRe.MatchString(node) || !pveUPIDRe.MatchString(upid) {
		return false, errf(ErrInvalid, "bad task")
	}
	b, err := p.call(ctx, "GET", "/nodes/"+node+"/tasks/"+url.PathEscape(upid)+"/status", nil)
	if err != nil {
		return false, err
	}
	var st struct {
		Status     string `json:"status"`
		ExitStatus string `json:"exitstatus"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return false, fmt.Errorf("%w: Proxmox task: %v", ErrUnavailable, err)
	}
	if st.Status != "stopped" {
		return false, nil
	}
	if !strings.EqualFold(st.ExitStatus, "OK") {
		return true, fmt.Errorf("Proxmox task ended %s", clean(st.ExitStatus, 200))
	}
	return true, nil
}
