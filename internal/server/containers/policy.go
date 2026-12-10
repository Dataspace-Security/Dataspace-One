package containers

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Promotion policy modes. Audit answers "allowed" with warnings, so a
// cluster can call the webhook before anyone trusts it to refuse pods.
const (
	ModeAudit   = "audit"
	ModeEnforce = "enforce"
)

// Policy is the workspace's promotion control: which images are allowed for
// production.
type Policy struct {
	Mode string `json:"mode"`
	// RequireSignature: the image must carry a cosign signature that
	// verifies under one of the workspace's signing keys.
	RequireSignature bool `json:"require_signature"`
	// BlockSeverity: an image with a finding at or above this severity is
	// refused ("" for no threshold). "unknown" is not accepted here: a
	// threshold that refused every unscored CVE would refuse nearly everything.
	BlockSeverity string `json:"block_severity"`
	// BlockKEV refuses an image with any finding in the CISA KEV list.
	BlockKEV bool `json:"block_kev"`
	// AllowUnscanned admits an image this workspace has not scanned. Off by
	// default: an image nobody has looked at is not "below the threshold".
	AllowUnscanned bool `json:"allow_unscanned"`
	// ExemptNamespaces are not checked (kube-system by default, so the
	// cluster's own components are never refused by this webhook).
	ExemptNamespaces []string `json:"exempt_namespaces"`
}

// DefaultPolicy is the policy before a workspace saves one: audit only.
func DefaultPolicy() Policy {
	return Policy{Mode: ModeAudit, RequireSignature: true, BlockSeverity: "critical", BlockKEV: true,
		ExemptNamespaces: []string{"kube-system"}}
}

// Validate checks a policy for saving.
func (p Policy) Validate() error {
	if p.Mode != ModeAudit && p.Mode != ModeEnforce {
		return errors.New("containers: mode is audit or enforce")
	}
	if p.BlockSeverity != "" && (!ValidSeverity(p.BlockSeverity) || p.BlockSeverity == "unknown") {
		return errors.New("containers: block_severity is low, medium, high, critical or empty")
	}
	if len(p.ExemptNamespaces) > 50 {
		return errors.New("containers: at most 50 exempt namespaces")
	}
	for _, n := range p.ExemptNamespaces {
		if n == "" || len(n) > 63 {
			return errors.New("containers: an exempt namespace name is not valid")
		}
	}
	return nil
}

// ImageFacts is what the inventory knows about one image digest.
type ImageFacts struct {
	Known     bool
	Scanned   bool
	Signature string // SigVerified, ...
	Summary   Summary
}

// Decide applies the policy to one image. allowed is the production
// verdict; reasons say why not.
func (p Policy) Decide(f ImageFacts) (allowed bool, reasons []string) {
	if !f.Known || !f.Scanned {
		if !p.AllowUnscanned {
			reasons = append(reasons, "the image has not been scanned")
		}
	} else {
		if p.BlockKEV && f.Summary.KEV > 0 {
			reasons = append(reasons, fmt.Sprintf("%d known-exploited (KEV) vulnerabilities", f.Summary.KEV))
		}
		if p.BlockSeverity != "" && f.Summary.Worst != "" && SeverityRank(f.Summary.Worst) >= SeverityRank(p.BlockSeverity) {
			reasons = append(reasons, fmt.Sprintf("a %s vulnerability (threshold: %s)", f.Summary.Worst, p.BlockSeverity))
		}
	}
	if p.RequireSignature && f.Signature != SigVerified {
		sig := f.Signature
		if sig == "" {
			sig = "not checked"
		}
		reasons = append(reasons, "no verified signature ("+sig+")")
	}
	return len(reasons) == 0, reasons
}

// Kubernetes admission (admission.k8s.io/v1 AdmissionReview), the subset read
// and written.
type AdmissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *AdmissionRequest  `json:"request,omitempty"`
	Response   *AdmissionResponse `json:"response,omitempty"`
}

type AdmissionRequest struct {
	UID  string `json:"uid"`
	Kind struct {
		Kind string `json:"kind"`
	} `json:"kind"`
	Namespace string          `json:"namespace"`
	Operation string          `json:"operation"`
	Object    json.RawMessage `json:"object"`
}

type AdmissionResponse struct {
	UID      string           `json:"uid"`
	Allowed  bool             `json:"allowed"`
	Status   *AdmissionStatus `json:"status,omitempty"`
	Warnings []string         `json:"warnings,omitempty"`
}

type AdmissionStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// podSpec is the part of a pod spec that names images.
type podSpec struct {
	Containers []struct {
		Image string `json:"image"`
	} `json:"containers"`
	InitContainers []struct {
		Image string `json:"image"`
	} `json:"initContainers"`
	EphemeralContainers []struct {
		Image string `json:"image"`
	} `json:"ephemeralContainers"`
}

// ImagesOf lists the images a Pod, a workload with a pod template
// (Deployment, StatefulSet, DaemonSet, ReplicaSet, Job) or a CronJob names.
func ImagesOf(kind string, object []byte) ([]string, error) {
	var spec podSpec
	switch kind {
	case "Pod":
		var o struct {
			Spec podSpec `json:"spec"`
		}
		if err := json.Unmarshal(object, &o); err != nil {
			return nil, err
		}
		spec = o.Spec
	case "CronJob":
		var o struct {
			Spec struct {
				JobTemplate struct {
					Spec struct {
						Template struct {
							Spec podSpec `json:"spec"`
						} `json:"template"`
					} `json:"spec"`
				} `json:"jobTemplate"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(object, &o); err != nil {
			return nil, err
		}
		spec = o.Spec.JobTemplate.Spec.Template.Spec
	default:
		var o struct {
			Spec struct {
				Template struct {
					Spec podSpec `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(object, &o); err != nil {
			return nil, err
		}
		spec = o.Spec.Template.Spec
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, c := range spec.Containers {
		add(c.Image)
	}
	for _, c := range spec.InitContainers {
		add(c.Image)
	}
	for _, c := range spec.EphemeralContainers {
		add(c.Image)
	}
	return out, nil
}

// Lookup resolves an image reference (as a pod names it) to what the
// inventory knows. A reference by tag is resolved through the tags the
// inventory recorded; one by digest directly.
type Lookup func(ref, tagOrDigest string) ImageFacts

// Review answers one AdmissionReview. A malformed review is an error (the
// caller answers 400); a review of an exempt namespace, or of an object
// that names no images, is allowed.
func (p Policy) Review(body []byte, lookup Lookup) (AdmissionReview, error) {
	var in AdmissionReview
	if err := json.Unmarshal(body, &in); err != nil || in.Request == nil || in.Request.UID == "" {
		return AdmissionReview{}, errors.New("containers: not an AdmissionReview request")
	}
	resp := &AdmissionResponse{UID: in.Request.UID, Allowed: true}
	out := AdmissionReview{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: resp}
	for _, ns := range p.ExemptNamespaces {
		if ns == in.Request.Namespace {
			return out, nil
		}
	}
	if in.Request.Operation == "DELETE" || len(in.Request.Object) == 0 {
		return out, nil
	}
	images, err := ImagesOf(in.Request.Kind.Kind, in.Request.Object)
	if err != nil {
		return AdmissionReview{}, errors.New("containers: the object is not readable")
	}
	var problems []string
	for _, im := range images {
		ref, td := SplitRef(im)
		if ref == "" {
			problems = append(problems, im+": not a readable image reference")
			continue
		}
		if ok, reasons := p.Decide(lookup(ref, td)); !ok {
			problems = append(problems, im+": "+strings.Join(reasons, "; "))
		}
	}
	if len(problems) == 0 {
		return out, nil
	}
	sort.Strings(problems)
	msg := "DSS One promotion policy: " + strings.Join(problems, " | ")
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	if p.Mode == ModeEnforce {
		resp.Allowed = false
		resp.Status = &AdmissionStatus{Code: 403, Message: msg}
	} else {
		resp.Warnings = []string{"(audit) " + msg}
		if len(resp.Warnings[0]) > 1000 {
			resp.Warnings[0] = resp.Warnings[0][:1000]
		}
	}
	return out, nil
}

// Running is one image digest seen running in a cluster.
type Running struct {
	Ref    string
	Digest string
}

// OpenRemediation is a tracked "rebuild needed" for one CVE in one image
// repository.
type OpenRemediation struct {
	Ref          string
	CVE          string
	OpenedDigest string
}

// RemediationChanges are what one pass over the running images decides.
type RemediationChanges struct {
	Open []OpenRemediation
	// Resolved maps an open remediation (Ref, CVE) to the digest that
	// replaced the vulnerable one.
	Resolved map[[2]string]string
}

// TrackRemediation compares what is running with what is tracked. A running
// digest with a finding opens a "rebuild needed" for (repository, CVE) if
// none is open. An open one is resolved when no running digest of that
// repository still has the CVE and at least one scanned running digest of
// the repository is a different digest without it: a new build was rolled
// out. A repository that simply stopped running is not "resolved" -- the
// remediation stays open until a fixed digest is seen.
//
// findings(digest) returns the CVEs of a scanned digest and whether it was
// scanned.
func TrackRemediation(running []Running, open []OpenRemediation, findings func(ref, digest string) (map[string]bool, bool)) RemediationChanges {
	ch := RemediationChanges{Resolved: map[[2]string]string{}}
	isOpen := map[[2]string]bool{}
	for _, o := range open {
		isOpen[[2]string{o.Ref, o.CVE}] = true
	}
	byRef := map[string][]Running{}
	for _, r := range running {
		byRef[r.Ref] = append(byRef[r.Ref], r)
	}
	for _, r := range running {
		cves, scanned := findings(r.Ref, r.Digest)
		if !scanned {
			continue
		}
		for cve := range cves {
			k := [2]string{r.Ref, cve}
			if !isOpen[k] {
				isOpen[k] = true
				ch.Open = append(ch.Open, OpenRemediation{Ref: r.Ref, CVE: cve, OpenedDigest: r.Digest})
			}
		}
	}
	for _, o := range open {
		stillVulnerable, fixedBy := false, ""
		for _, r := range byRef[o.Ref] {
			cves, scanned := findings(r.Ref, r.Digest)
			if !scanned {
				continue
			}
			if cves[o.CVE] {
				stillVulnerable = true
				break
			}
			if r.Digest != o.OpenedDigest && fixedBy == "" {
				fixedBy = r.Digest
			}
		}
		if !stillVulnerable && fixedBy != "" {
			ch.Resolved[[2]string{o.Ref, o.CVE}] = fixedBy
		}
	}
	sort.Slice(ch.Open, func(i, j int) bool {
		if ch.Open[i].Ref != ch.Open[j].Ref {
			return ch.Open[i].Ref < ch.Open[j].Ref
		}
		return ch.Open[i].CVE < ch.Open[j].CVE
	})
	return ch
}
