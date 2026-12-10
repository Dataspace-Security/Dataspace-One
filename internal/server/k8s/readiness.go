package k8s

import (
	"fmt"
	"sort"
)

// Deprecation is one API group-version Kubernetes removed (or will remove)
// in RemovedIn. From the upstream deprecation guide.
type Deprecation struct {
	GroupVersion string `json:"group_version"`
	Resources    string `json:"resources"`
	RemovedIn    string `json:"removed_in"` // "1.25"
	Replacement  string `json:"replacement"`
}

// Deprecations is the table served group-versions are compared with.
var Deprecations = []Deprecation{
	{"extensions/v1beta1", "Ingress, DaemonSet, Deployment, ReplicaSet, NetworkPolicy, PodSecurityPolicy", "1.22", "networking.k8s.io/v1, apps/v1, policy/v1"},
	{"apps/v1beta1", "Deployment, StatefulSet", "1.16", "apps/v1"},
	{"apps/v1beta2", "Deployment, StatefulSet, DaemonSet, ReplicaSet", "1.16", "apps/v1"},
	{"networking.k8s.io/v1beta1", "Ingress, IngressClass", "1.22", "networking.k8s.io/v1"},
	{"admissionregistration.k8s.io/v1beta1", "MutatingWebhookConfiguration, ValidatingWebhookConfiguration", "1.22", "admissionregistration.k8s.io/v1"},
	{"apiextensions.k8s.io/v1beta1", "CustomResourceDefinition", "1.22", "apiextensions.k8s.io/v1"},
	{"apiregistration.k8s.io/v1beta1", "APIService", "1.22", "apiregistration.k8s.io/v1"},
	{"authentication.k8s.io/v1beta1", "TokenReview", "1.22", "authentication.k8s.io/v1"},
	{"authorization.k8s.io/v1beta1", "SubjectAccessReview", "1.22", "authorization.k8s.io/v1"},
	{"certificates.k8s.io/v1beta1", "CertificateSigningRequest", "1.22", "certificates.k8s.io/v1"},
	{"coordination.k8s.io/v1beta1", "Lease", "1.22", "coordination.k8s.io/v1"},
	{"rbac.authorization.k8s.io/v1beta1", "Role, ClusterRole, bindings", "1.22", "rbac.authorization.k8s.io/v1"},
	{"scheduling.k8s.io/v1beta1", "PriorityClass", "1.22", "scheduling.k8s.io/v1"},
	{"storage.k8s.io/v1beta1", "CSIDriver, CSINode, StorageClass, VolumeAttachment, CSIStorageCapacity", "1.27", "storage.k8s.io/v1"},
	{"batch/v1beta1", "CronJob", "1.25", "batch/v1"},
	{"discovery.k8s.io/v1beta1", "EndpointSlice", "1.25", "discovery.k8s.io/v1"},
	{"events.k8s.io/v1beta1", "Event", "1.25", "events.k8s.io/v1"},
	{"autoscaling/v2beta1", "HorizontalPodAutoscaler", "1.25", "autoscaling/v2"},
	{"autoscaling/v2beta2", "HorizontalPodAutoscaler", "1.26", "autoscaling/v2"},
	{"policy/v1beta1", "PodDisruptionBudget, PodSecurityPolicy", "1.25", "policy/v1 (PodSecurityPolicy: none; use Pod Security Admission)"},
	{"node.k8s.io/v1beta1", "RuntimeClass", "1.25", "node.k8s.io/v1"},
	{"flowcontrol.apiserver.k8s.io/v1beta1", "FlowSchema, PriorityLevelConfiguration", "1.26", "flowcontrol.apiserver.k8s.io/v1"},
	{"flowcontrol.apiserver.k8s.io/v1beta2", "FlowSchema, PriorityLevelConfiguration", "1.29", "flowcontrol.apiserver.k8s.io/v1"},
	{"flowcontrol.apiserver.k8s.io/v1beta3", "FlowSchema, PriorityLevelConfiguration", "1.32", "flowcontrol.apiserver.k8s.io/v1"},
	{"resource.k8s.io/v1alpha2", "ResourceClaim and related", "1.31", "resource.k8s.io/v1beta1"},
}

// Issue is one readiness finding.
type Issue struct {
	Severity string `json:"severity"` // blocker, warning
	Kind     string `json:"kind"`     // skew, deprecated_api, version
	Subject  string `json:"subject"`
	Detail   string `json:"detail"`
}

// Readiness is the cluster's readiness to move to the next minor version.
type Readiness struct {
	Current string  `json:"current"`
	Target  string  `json:"target"`
	Ready   bool    `json:"ready"`
	Issues  []Issue `json:"issues"`
}

// MaxKubeletSkew is how many minor versions a kubelet may trail the API
// server (three since Kubernetes 1.28).
const MaxKubeletSkew = 3

// AssessReadiness checks version skew and deprecated APIs for an upgrade of
// the control plane to the next minor version.
//
//   - A kubelet newer than the API server is a blocker now.
//   - A kubelet already MaxKubeletSkew minors behind blocks the upgrade: one
//     more control-plane minor puts it outside the supported skew. Upgrade
//     those nodes first.
//   - A served group-version removed in the target (or earlier) is a
//     blocker: manifests and clients using it stop working after the
//     upgrade. Served means the cluster still offers it; whether a workload
//     uses it is for the owner to check (kubectl get --raw /metrics,
//     apiserver_requested_deprecated_apis).
func AssessReadiness(version string, nodes []Node, served []string) Readiness {
	r := Readiness{Current: version, Issues: []Issue{}}
	ma, mi, ok := MinorOf(version)
	if !ok {
		r.Issues = append(r.Issues, Issue{"warning", "version", "control plane", "the control plane version could not be read"})
		return r
	}
	r.Target = fmt.Sprintf("%d.%d", ma, mi+1)
	for _, n := range nodes {
		nma, nmi, ok := MinorOf(n.KubeletVersion)
		switch {
		case !ok:
			r.Issues = append(r.Issues, Issue{"warning", "skew", n.Name, "the kubelet version could not be read"})
		case nma != ma || nmi > mi:
			r.Issues = append(r.Issues, Issue{"blocker", "skew", n.Name,
				fmt.Sprintf("kubelet %s is newer than the control plane %s", n.KubeletVersion, version)})
		case mi-nmi >= MaxKubeletSkew:
			r.Issues = append(r.Issues, Issue{"blocker", "skew", n.Name,
				fmt.Sprintf("kubelet %s is %d minor versions behind; upgrading the control plane would exceed the supported skew of %d -- upgrade this node first",
					n.KubeletVersion, mi-nmi, MaxKubeletSkew)})
		case mi-nmi > 0:
			r.Issues = append(r.Issues, Issue{"warning", "skew", n.Name,
				fmt.Sprintf("kubelet %s trails the control plane by %d minor versions", n.KubeletVersion, mi-nmi)})
		}
	}
	have := map[string]bool{}
	for _, s := range served {
		have[s] = true
	}
	for _, d := range Deprecations {
		if !have[d.GroupVersion] {
			continue
		}
		_, rmi, _ := MinorOf(d.RemovedIn)
		sev := "warning"
		detail := fmt.Sprintf("served; removed in %s (%s); move to %s", d.RemovedIn, d.Resources, d.Replacement)
		if rmi <= mi+1 {
			sev = "blocker"
			detail = fmt.Sprintf("served, and removed in %s (%s); move manifests and clients to %s before upgrading", d.RemovedIn, d.Resources, d.Replacement)
		}
		r.Issues = append(r.Issues, Issue{sev, "deprecated_api", d.GroupVersion, detail})
	}
	sort.SliceStable(r.Issues, func(i, j int) bool { return r.Issues[i].Severity == "blocker" && r.Issues[j].Severity != "blocker" })
	r.Ready = true
	for _, is := range r.Issues {
		if is.Severity == "blocker" {
			r.Ready = false
		}
	}
	return r
}
