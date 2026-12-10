package k8s

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Node is one node as the inventory shows it.
type Node struct {
	Name             string    `json:"name"`
	KubeletVersion   string    `json:"kubelet_version"`
	OSImage          string    `json:"os_image"`
	KernelVersion    string    `json:"kernel_version"`
	ContainerRuntime string    `json:"container_runtime"`
	MachineID        string    `json:"machine_id,omitempty"`
	SystemUUID       string    `json:"system_uuid,omitempty"`
	InternalIP       string    `json:"internal_ip,omitempty"`
	Ready            bool      `json:"ready"`
	Unschedulable    bool      `json:"unschedulable"`
	ControlPlane     bool      `json:"control_plane"`
	LastHeartbeat    time.Time `json:"last_heartbeat,omitzero"`
	// DeviceID links the node to an enrolled device running the agent, by
	// machine id or host name; set by the caller, which holds the devices.
	DeviceID string `json:"device_id,omitempty"`
}

// Addon is one cluster add-on and the version its image tag names.
type Addon struct {
	Kind      string `json:"kind"` // dns, proxy, cni, csi, ingress
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Version   string `json:"version"`
	Image     string `json:"image"`
}

// RunningImage is one image a pod is running, with the digest the kubelet
// pulled (from the container status's imageID).
type RunningImage struct {
	Image     string `json:"image"`
	Digest    string `json:"digest,omitempty"`
	Namespace string `json:"namespace"`
	Pods      int    `json:"pods"`
}

// Inventory is one read of a cluster.
type Inventory struct {
	Version    string         `json:"version"`
	Platform   string         `json:"platform,omitempty"`
	Nodes      []Node         `json:"nodes"`
	Addons     []Addon        `json:"addons"`
	Served     []string       `json:"served_group_versions"`
	Running    []RunningImage `json:"running_images"`
	Readiness  Readiness      `json:"readiness"`
	ReadAt     time.Time      `json:"read_at"`
	PodsCapped bool           `json:"pods_capped,omitempty"`
}

type nodeList struct {
	Items []nodeObj `json:"items"`
}

type nodeObj struct {
	Metadata struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Unschedulable bool `json:"unschedulable"`
	} `json:"spec"`
	Status struct {
		NodeInfo struct {
			KubeletVersion          string `json:"kubeletVersion"`
			OSImage                 string `json:"osImage"`
			KernelVersion           string `json:"kernelVersion"`
			ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
			MachineID               string `json:"machineID"`
			SystemUUID              string `json:"systemUUID"`
		} `json:"nodeInfo"`
		Conditions []struct {
			Type              string    `json:"type"`
			Status            string    `json:"status"`
			LastHeartbeatTime time.Time `json:"lastHeartbeatTime"`
		} `json:"conditions"`
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
	} `json:"status"`
}

func (n nodeObj) node() Node {
	out := Node{
		Name: n.Metadata.Name, KubeletVersion: n.Status.NodeInfo.KubeletVersion, OSImage: n.Status.NodeInfo.OSImage,
		KernelVersion: n.Status.NodeInfo.KernelVersion, ContainerRuntime: n.Status.NodeInfo.ContainerRuntimeVersion,
		MachineID: n.Status.NodeInfo.MachineID, SystemUUID: n.Status.NodeInfo.SystemUUID, Unschedulable: n.Spec.Unschedulable,
	}
	_, cp := n.Metadata.Labels["node-role.kubernetes.io/control-plane"]
	_, master := n.Metadata.Labels["node-role.kubernetes.io/master"]
	out.ControlPlane = cp || master
	for _, c := range n.Status.Conditions {
		if c.Type == "Ready" {
			out.Ready = c.Status == "True"
			out.LastHeartbeat = c.LastHeartbeatTime
		}
	}
	for _, a := range n.Status.Addresses {
		if a.Type == "InternalIP" && out.InternalIP == "" {
			out.InternalIP = a.Address
		}
	}
	return out
}

// Node reads one node.
func (c *Client) Node(ctx context.Context, name string) (Node, error) {
	if !ValidName(name) {
		return Node{}, fmt.Errorf("k8s: not a node name")
	}
	var n nodeObj
	if err := c.get(ctx, "/api/v1/nodes/"+name, nil, &n); err != nil {
		return Node{}, err
	}
	return n.node(), nil
}

type podList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []podObj `json:"items"`
}

type podObj struct {
	Metadata struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Annotations     map[string]string `json:"annotations"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		NodeName string `json:"nodeName"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		ContainerStatuses []struct {
			Image   string `json:"image"`
			ImageID string `json:"imageID"`
		} `json:"containerStatuses"`
		InitContainerStatuses []struct {
			Image   string `json:"image"`
			ImageID string `json:"imageID"`
		} `json:"initContainerStatuses"`
	} `json:"status"`
}

// maxPods bounds the pods one read lists (in pages of 500).
const maxPods = 50000

func (c *Client) pods(ctx context.Context, fieldSelector string) ([]podObj, bool, error) {
	var out []podObj
	cont := ""
	for page := 0; page < maxPods/500; page++ {
		q := url.Values{"limit": {"500"}}
		if fieldSelector != "" {
			q.Set("fieldSelector", fieldSelector)
		}
		if cont != "" {
			q.Set("continue", cont)
		}
		var pl podList
		if err := c.get(ctx, "/api/v1/pods", q, &pl); err != nil {
			return nil, false, err
		}
		out = append(out, pl.Items...)
		cont = pl.Metadata.Continue
		if cont == "" {
			return out, false, nil
		}
	}
	return out, true, nil
}

var digestInImageID = regexp.MustCompile(`sha256:[a-f0-9]{64}`)

type workloadList struct {
	Items []struct {
		Metadata struct {
			Name      string            `json:"name"`
			Namespace string            `json:"namespace"`
			Labels    map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name  string `json:"name"`
						Image string `json:"image"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	} `json:"items"`
}

// addonRules recognise add-ons by workload name (and namespace where it is
// distinctive). Kind is what the console groups them by.
var addonRules = []struct {
	kind, ns string
	name     *regexp.Regexp
}{
	{"dns", "kube-system", regexp.MustCompile(`^(coredns|kube-dns)$`)},
	{"proxy", "kube-system", regexp.MustCompile(`^kube-proxy$`)},
	{"cni", "", regexp.MustCompile(`^(calico-node|cilium|aws-node|kube-flannel-ds|kube-flannel|weave-net|antrea-agent|canal|azure-cns|azure-ip-masq-agent|kube-router)$`)},
	{"csi", "", regexp.MustCompile(`(^|-)csi(-|$)|^ebs-csi|^efs-csi|^csi-azure|^pdcsi`)},
	{"ingress", "", regexp.MustCompile(`ingress-nginx-controller|^ingress-nginx|^traefik$|^haproxy-ingress|^contour$|^istio-ingressgateway$`)},
}

// Read takes one inventory of the cluster.
func (c *Client) Read(ctx context.Context, now time.Time) (Inventory, error) {
	inv := Inventory{ReadAt: now.UTC()}
	var ver struct {
		GitVersion string `json:"gitVersion"`
		Platform   string `json:"platform"`
	}
	if err := c.get(ctx, "/version", nil, &ver); err != nil {
		return Inventory{}, err
	}
	inv.Version, inv.Platform = ver.GitVersion, ver.Platform

	var nl nodeList
	if err := c.get(ctx, "/api/v1/nodes", url.Values{"limit": {"5000"}}, &nl); err != nil {
		return Inventory{}, err
	}
	for _, n := range nl.Items {
		inv.Nodes = append(inv.Nodes, n.node())
	}
	sort.Slice(inv.Nodes, func(i, j int) bool { return inv.Nodes[i].Name < inv.Nodes[j].Name })

	var groups struct {
		Groups []struct {
			Versions []struct {
				GroupVersion string `json:"groupVersion"`
			} `json:"versions"`
		} `json:"groups"`
	}
	if err := c.get(ctx, "/apis", nil, &groups); err != nil {
		return Inventory{}, err
	}
	for _, g := range groups.Groups {
		for _, v := range g.Versions {
			inv.Served = append(inv.Served, v.GroupVersion)
		}
	}
	sort.Strings(inv.Served)

	for _, kind := range []string{"deployments", "daemonsets"} {
		var wl workloadList
		if err := c.get(ctx, "/apis/apps/v1/"+kind, url.Values{"limit": {"2000"}}, &wl); err != nil {
			return Inventory{}, err
		}
		for _, w := range wl.Items {
			for _, r := range addonRules {
				if (r.ns != "" && w.Metadata.Namespace != r.ns) || !r.name.MatchString(w.Metadata.Name) {
					continue
				}
				img := ""
				if cs := w.Spec.Template.Spec.Containers; len(cs) > 0 {
					img = cs[0].Image
				}
				inv.Addons = append(inv.Addons, Addon{Kind: r.kind, Name: w.Metadata.Name, Namespace: w.Metadata.Namespace,
					Version: imageTag(img), Image: img})
				break
			}
		}
	}
	var csi struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := c.get(ctx, "/apis/storage.k8s.io/v1/csidrivers", nil, &csi); err == nil {
		for _, d := range csi.Items {
			inv.Addons = append(inv.Addons, Addon{Kind: "csi", Name: d.Metadata.Name, Namespace: "(cluster)"})
		}
	}
	sort.Slice(inv.Addons, func(i, j int) bool {
		if inv.Addons[i].Kind != inv.Addons[j].Kind {
			return inv.Addons[i].Kind < inv.Addons[j].Kind
		}
		return inv.Addons[i].Name < inv.Addons[j].Name
	})

	pods, capped, err := c.pods(ctx, "status.phase=Running")
	if err != nil {
		return Inventory{}, err
	}
	inv.PodsCapped = capped
	type rk struct{ image, digest, ns string }
	count := map[rk]int{}
	for _, p := range pods {
		for _, cs := range append(p.Status.ContainerStatuses, p.Status.InitContainerStatuses...) {
			k := rk{cs.Image, digestInImageID.FindString(cs.ImageID), p.Metadata.Namespace}
			if k.image != "" {
				count[k]++
			}
		}
	}
	for k, n := range count {
		inv.Running = append(inv.Running, RunningImage{Image: k.image, Digest: k.digest, Namespace: k.ns, Pods: n})
	}
	sort.Slice(inv.Running, func(i, j int) bool {
		a, b := inv.Running[i], inv.Running[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Image < b.Image
	})
	inv.Readiness = AssessReadiness(inv.Version, inv.Nodes, inv.Served)
	return inv, nil
}

func imageTag(img string) string {
	if i := strings.Index(img, "@"); i >= 0 {
		img = img[:i]
	}
	if j := strings.LastIndex(img, ":"); j > strings.LastIndex(img, "/") {
		return img[j+1:]
	}
	return ""
}

// MinorOf reads "v1.29.4-eks-xyz" as (1, 29).
func MinorOf(v string) (major, minor int, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(strings.TrimRightFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return ma, mi, true
}
