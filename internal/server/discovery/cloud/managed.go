package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/awssig"
	"golang.org/x/oauth2/jwt"
)

// Provider-managed updates (PRD 7.18): the engine versions and pending
// maintenance of managed databases and managed Kubernetes, read with the
// same credentials the discovery source already holds. These are updates
// the provider applies -- they are shown beside, never as, endpoint
// packages, and nothing here installs software on a machine.
//
// Extra permissions the read needs, beyond the discovery read:
//
//	AWS:   rds:DescribeDBInstances, rds:DescribePendingMaintenanceActions,
//	       eks:ListClusters, eks:DescribeCluster
//	Azure: Reader on the subscription (Microsoft.ContainerService and
//	       Microsoft.Sql reads)
//	GCP:   roles/cloudsql.viewer, roles/container.clusterViewer
//
// "Apply now" (ApplyMaintenance) needs rds:ApplyPendingMaintenanceAction or
// cloudsql.instances.update, and runs only after a second person approves.

// Managed service kinds.
const (
	ManagedRDS      = "rds"
	ManagedEKS      = "eks"
	ManagedAzureSQL = "azure_sql"
	ManagedAKS      = "aks"
	ManagedCloudSQL = "cloud_sql"
	ManagedGKE      = "gke"
)

// PendingAction is one maintenance the provider has queued.
type PendingAction struct {
	Action           string     `json:"action"`
	Description      string     `json:"description,omitempty"`
	AutoAppliedAfter *time.Time `json:"auto_applied_after,omitempty"`
	ForcedApplyDate  *time.Time `json:"forced_apply_date,omitempty"`
	ScheduledFor     *time.Time `json:"scheduled_for,omitempty"`
	// Applicable: ApplyMaintenance can ask the provider to apply it now.
	Applicable bool `json:"applicable"`
}

// ManagedService is one managed database or cluster.
type ManagedService struct {
	Provider   string          `json:"provider"`
	Kind       string          `json:"kind"`
	ResourceID string          `json:"resource_id"`
	Name       string          `json:"name"`
	Region     string          `json:"region"`
	Engine     string          `json:"engine,omitempty"`
	Version    string          `json:"version"`
	Available  []string        `json:"available_versions,omitempty"`
	Pending    []PendingAction `json:"pending"`
	Note       string          `json:"note,omitempty"`
}

// MaxManaged bounds one read.
const MaxManaged = 5000

// ReadManaged lists the provider's managed databases and Kubernetes
// clusters with their versions and pending maintenance.
func (r *Reader) ReadManaged(ctx context.Context, kind string, cfg Config, secret []byte) ([]ManagedService, error) {
	if err := cfg.Validate(kind); err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("cloud: no credential")
	}
	var out []ManagedService
	var err error
	switch kind {
	case KindAWS:
		out, err = r.managedAWS(ctx, cfg, string(secret))
	case KindAzure:
		out, err = r.managedAzure(ctx, cfg, string(secret))
	case KindGCP:
		out, err = r.managedGCP(ctx, cfg, secret)
	default:
		return nil, fmt.Errorf("cloud: %s has no managed services to read", kind)
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > MaxManaged {
		out = out[:MaxManaged]
	}
	return out, nil
}

// awsRegions is the configured regions or every enabled one.
func (r *Reader) awsRegions(ctx context.Context, cfg Config, secret string) ([]string, error) {
	if len(cfg.Regions) > 0 {
		return cfg.Regions, nil
	}
	var body struct {
		Regions []struct {
			Name string `xml:"regionName"`
		} `xml:"regionInfo>item"`
	}
	if err := r.ec2(ctx, "us-east-1", cfg.AccessKeyID, secret, url.Values{"Action": {"DescribeRegions"}}, &body); err != nil {
		return nil, err
	}
	var out []string
	for _, rg := range body.Regions {
		if regionOK(rg.Name) {
			out = append(out, rg.Name)
		}
	}
	return out, nil
}

// awsDo sends one signed AWS request and decodes XML (Query APIs) or JSON.
func (r *Reader) awsDo(ctx context.Context, method, rawURL, region, service, keyID, secret string, body []byte, contentType string, out any, isXML bool) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	awssig.Sign(req, body, keyID, secret, region, service, r.clock())
	resp, err := r.client().Do(req)
	if err != nil {
		return fmt.Errorf("cloud: request failed: %w", scrub(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return err
	}
	if len(data) > maxBody {
		return errors.New("cloud: a page was larger than 32 MB")
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("cloud: %s in %s answered %s", strings.ToUpper(service), region, resp.Status)
	}
	if out == nil {
		return nil
	}
	if isXML {
		err = xml.Unmarshal(data, out)
	} else {
		err = json.Unmarshal(data, out)
	}
	if err != nil {
		return fmt.Errorf("cloud: %s in %s answered with something that is not the expected list", strings.ToUpper(service), region)
	}
	return nil
}

func (r *Reader) rdsQuery(ctx context.Context, region, keyID, secret string, q url.Values, out any) error {
	q.Set("Version", "2014-10-31")
	base := r.host("rds", "https://rds."+region+".amazonaws.com")
	return r.awsDo(ctx, http.MethodGet, base+"/?"+awssig.CanonicalQuery(q), region, "rds", keyID, secret, nil, "", out, true)
}

func (r *Reader) managedAWS(ctx context.Context, cfg Config, secret string) ([]ManagedService, error) {
	regions, err := r.awsRegions(ctx, cfg, secret)
	if err != nil {
		return nil, err
	}
	var out []ManagedService
	pages := 0
	for _, region := range regions {
		byARN := map[string]int{}
		marker := ""
		for first := true; (first || marker != "") && pages < MaxPages; first, pages = false, pages+1 {
			q := url.Values{"Action": {"DescribeDBInstances"}, "MaxRecords": {"100"}}
			if marker != "" {
				q.Set("Marker", marker)
			}
			var body struct {
				Instances []struct {
					ID      string `xml:"DBInstanceIdentifier"`
					ARN     string `xml:"DBInstanceArn"`
					Engine  string `xml:"Engine"`
					Version string `xml:"EngineVersion"`
					AutoMin bool   `xml:"AutoMinorVersionUpgrade"`
				} `xml:"DescribeDBInstancesResult>DBInstances>DBInstance"`
				Marker string `xml:"DescribeDBInstancesResult>Marker"`
			}
			if err := r.rdsQuery(ctx, region, cfg.AccessKeyID, secret, q, &body); err != nil {
				return nil, err
			}
			for _, in := range body.Instances {
				ms := ManagedService{Provider: KindAWS, Kind: ManagedRDS, ResourceID: in.ARN, Name: in.ID, Region: region,
					Engine: in.Engine, Version: in.Version, Pending: []PendingAction{}}
				if in.AutoMin {
					ms.Note = "minor engine versions are applied automatically in the maintenance window"
				}
				byARN[in.ARN] = len(out)
				out = append(out, ms)
			}
			marker = body.Marker
		}
		marker = ""
		for first := true; (first || marker != "") && pages < MaxPages; first, pages = false, pages+1 {
			q := url.Values{"Action": {"DescribePendingMaintenanceActions"}, "MaxRecords": {"100"}}
			if marker != "" {
				q.Set("Marker", marker)
			}
			var body struct {
				Items []struct {
					ARN     string `xml:"ResourceIdentifier"`
					Details []struct {
						Action      string     `xml:"Action"`
						Description string     `xml:"Description"`
						AutoAfter   *time.Time `xml:"AutoAppliedAfterDate"`
						Forced      *time.Time `xml:"ForcedApplyDate"`
						Current     *time.Time `xml:"CurrentApplyDate"`
					} `xml:"PendingMaintenanceActionDetails>PendingMaintenanceAction"`
				} `xml:"DescribePendingMaintenanceActionsResult>PendingMaintenanceActions>ResourcePendingMaintenanceActions"`
				Marker string `xml:"DescribePendingMaintenanceActionsResult>Marker"`
			}
			if err := r.rdsQuery(ctx, region, cfg.AccessKeyID, secret, q, &body); err != nil {
				return nil, err
			}
			for _, it := range body.Items {
				i, ok := byARN[it.ARN]
				if !ok {
					continue // a cluster-level action (Aurora); the instance list is what is shown
				}
				for _, d := range it.Details {
					out[i].Pending = append(out[i].Pending, PendingAction{Action: d.Action, Description: d.Description,
						AutoAppliedAfter: d.AutoAfter, ForcedApplyDate: d.Forced, ScheduledFor: d.Current, Applicable: true})
				}
			}
			marker = body.Marker
		}
		// EKS (REST JSON).
		eks := r.host("eks", "https://eks."+region+".amazonaws.com")
		next := ""
		for first := true; (first || next != "") && pages < MaxPages; first, pages = false, pages+1 {
			q := url.Values{"maxResults": {"100"}}
			if next != "" {
				q.Set("nextToken", next)
			}
			var list struct {
				Clusters  []string `json:"clusters"`
				NextToken string   `json:"nextToken"`
			}
			if err := r.awsDo(ctx, http.MethodGet, eks+"/clusters?"+awssig.CanonicalQuery(q), region, "eks", cfg.AccessKeyID, secret, nil, "", &list, false); err != nil {
				return nil, err
			}
			for _, name := range list.Clusters {
				if !nameOK(name) {
					continue
				}
				var d struct {
					Cluster struct {
						Name            string `json:"name"`
						ARN             string `json:"arn"`
						Version         string `json:"version"`
						PlatformVersion string `json:"platformVersion"`
						Status          string `json:"status"`
					} `json:"cluster"`
				}
				pages++
				if err := r.awsDo(ctx, http.MethodGet, eks+"/clusters/"+url.PathEscape(name), region, "eks", cfg.AccessKeyID, secret, nil, "", &d, false); err != nil {
					return nil, err
				}
				out = append(out, ManagedService{Provider: KindAWS, Kind: ManagedEKS, ResourceID: d.Cluster.ARN, Name: d.Cluster.Name,
					Region: region, Engine: "kubernetes", Version: d.Cluster.Version, Pending: []PendingAction{},
					Note: "platform version " + d.Cluster.PlatformVersion + "; control-plane upgrades are started by the owner in AWS"})
			}
			next = list.NextToken
		}
	}
	return out, nil
}

func nameOK(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func (r *Reader) managedAzure(ctx context.Context, cfg Config, secret string) ([]ManagedService, error) {
	arm := r.host("arm", "https://management.azure.com")
	ctx = withClient(ctx, r.client())
	c := r.microsoftClient(ctx, cfg, secret, arm+"/.default").Client(ctx)
	subs := cfg.Subscriptions
	if len(subs) == 0 {
		var list struct {
			Value []struct {
				ID string `json:"subscriptionId"`
			} `json:"value"`
		}
		if err := r.getJSON(ctx, c, arm+"/subscriptions?api-version=2022-12-01", nil, &list); err != nil {
			return nil, err
		}
		for _, s := range list.Value {
			if isGUID(s.ID) {
				subs = append(subs, s.ID)
			}
		}
	}
	var out []ManagedService
	pages := 0
	for _, sub := range subs {
		next := arm + "/subscriptions/" + sub + "/providers/Microsoft.ContainerService/managedClusters?api-version=2024-05-01"
		for ; next != "" && pages < MaxPages; pages++ {
			var body struct {
				Value []struct {
					ID         string `json:"id"`
					Name       string `json:"name"`
					Location   string `json:"location"`
					Properties struct {
						KubernetesVersion string `json:"kubernetesVersion"`
						AutoUpgrade       struct {
							Channel string `json:"upgradeChannel"`
						} `json:"autoUpgradeProfile"`
					} `json:"properties"`
				} `json:"value"`
				Next string `json:"nextLink"`
			}
			if err := r.getJSON(ctx, c, next, nil, &body); err != nil {
				return nil, err
			}
			for _, mc := range body.Value {
				if !strings.HasPrefix(strings.ToLower(mc.ID), "/subscriptions/"+sub+"/") {
					continue
				}
				ms := ManagedService{Provider: KindAzure, Kind: ManagedAKS, ResourceID: mc.ID, Name: mc.Name, Region: mc.Location,
					Engine: "kubernetes", Version: mc.Properties.KubernetesVersion, Pending: []PendingAction{}}
				if ch := mc.Properties.AutoUpgrade.Channel; ch != "" && ch != "none" {
					ms.Note = "auto-upgrade channel: " + ch
				}
				var up struct {
					Properties struct {
						ControlPlane struct {
							Upgrades []struct {
								Version string `json:"kubernetesVersion"`
							} `json:"upgrades"`
						} `json:"controlPlaneProfile"`
					} `json:"properties"`
				}
				pages++
				if err := r.getJSON(ctx, c, arm+mc.ID+"/upgradeProfiles/default?api-version=2024-05-01", nil, &up); err == nil {
					for _, u := range up.Properties.ControlPlane.Upgrades {
						ms.Available = append(ms.Available, u.Version)
					}
				}
				if len(ms.Available) > 0 {
					ms.Pending = append(ms.Pending, PendingAction{Action: "kubernetes-upgrade",
						Description: "control-plane upgrades available: " + strings.Join(ms.Available, ", ")})
				}
				out = append(out, ms)
			}
			if body.Next != "" && !sameHost(body.Next, arm) {
				return nil, errors.New("cloud: Azure's next page pointed off management.azure.com")
			}
			next = body.Next
		}
		next = arm + "/subscriptions/" + sub + "/providers/Microsoft.Sql/servers?api-version=2021-11-01"
		for ; next != "" && pages < MaxPages; pages++ {
			var body struct {
				Value []struct {
					ID         string `json:"id"`
					Name       string `json:"name"`
					Location   string `json:"location"`
					Properties struct {
						Version string `json:"version"`
					} `json:"properties"`
				} `json:"value"`
				Next string `json:"nextLink"`
			}
			if err := r.getJSON(ctx, c, next, nil, &body); err != nil {
				return nil, err
			}
			for _, s := range body.Value {
				out = append(out, ManagedService{Provider: KindAzure, Kind: ManagedAzureSQL, ResourceID: s.ID, Name: s.Name,
					Region: s.Location, Engine: "sqlserver", Version: s.Properties.Version, Pending: []PendingAction{},
					Note: "Azure SQL engine updates are applied by Azure in the server's maintenance window"})
			}
			if body.Next != "" && !sameHost(body.Next, arm) {
				return nil, errors.New("cloud: Azure's next page pointed off management.azure.com")
			}
			next = body.Next
		}
	}
	return out, nil
}

// gcpManagedScope reads Cloud SQL and GKE; gcpApplyScope also writes
// (Cloud SQL rescheduleMaintenance).
const (
	gcpManagedScope = "https://www.googleapis.com/auth/cloud-platform.read-only"
	gcpApplyScope   = "https://www.googleapis.com/auth/cloud-platform"
)

func (r *Reader) gcpClient(ctx context.Context, keyJSON []byte, scope string) (context.Context, *http.Client, error) {
	var key struct {
		Type        string `json:"type"`
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
		KeyID       string `json:"private_key_id"`
	}
	if err := json.Unmarshal(keyJSON, &key); err != nil || key.Type != "service_account" || key.ClientEmail == "" || key.PrivateKey == "" {
		return nil, nil, errors.New("cloud: the GCP credential must be a service account JSON key")
	}
	conf := &jwt.Config{Email: key.ClientEmail, PrivateKey: []byte(key.PrivateKey), PrivateKeyID: key.KeyID,
		Scopes: []string{scope}, TokenURL: r.host("oauth2", "https://oauth2.googleapis.com") + "/token"}
	ctx = withClient(ctx, r.client())
	return ctx, conf.Client(ctx), nil
}

func (r *Reader) managedGCP(ctx context.Context, cfg Config, keyJSON []byte) ([]ManagedService, error) {
	ctx, c, err := r.gcpClient(ctx, keyJSON, gcpManagedScope)
	if err != nil {
		return nil, err
	}
	sqladmin := r.host("sqladmin", "https://sqladmin.googleapis.com")
	container := r.host("container", "https://container.googleapis.com")
	var out []ManagedService
	pages := 0
	for _, project := range cfg.Projects {
		token := ""
		for first := true; (first || token != "") && pages < MaxPages; first, pages = false, pages+1 {
			u := sqladmin + "/v1/projects/" + url.PathEscape(project) + "/instances?maxResults=500"
			if token != "" {
				u += "&pageToken=" + url.QueryEscape(token)
			}
			var body struct {
				Items []struct {
					Name                 string   `json:"name"`
					Region               string   `json:"region"`
					DatabaseVersion      string   `json:"databaseVersion"`
					MaintenanceVersion   string   `json:"maintenanceVersion"`
					AvailableMaintenance []string `json:"availableMaintenanceVersions"`
					Scheduled            *struct {
						StartTime        *time.Time `json:"startTime"`
						CanReschedule    bool       `json:"canReschedule"`
						ScheduleDeadline *time.Time `json:"scheduleDeadlineTime"`
					} `json:"scheduledMaintenance"`
				} `json:"items"`
				Next string `json:"nextPageToken"`
			}
			if err := r.getJSON(ctx, c, u, nil, &body); err != nil {
				return nil, err
			}
			for _, in := range body.Items {
				ms := ManagedService{Provider: KindGCP, Kind: ManagedCloudSQL,
					ResourceID: "projects/" + project + "/instances/" + in.Name, Name: in.Name, Region: in.Region,
					Engine: in.DatabaseVersion, Version: in.MaintenanceVersion, Available: in.AvailableMaintenance, Pending: []PendingAction{}}
				if s := in.Scheduled; s != nil {
					ms.Pending = append(ms.Pending, PendingAction{Action: "scheduled-maintenance",
						Description: "maintenance scheduled by Google", ScheduledFor: s.StartTime, ForcedApplyDate: s.ScheduleDeadline,
						Applicable: s.CanReschedule})
				} else if len(in.AvailableMaintenance) > 0 {
					ms.Pending = append(ms.Pending, PendingAction{Action: "maintenance-version",
						Description: "newer maintenance versions available: " + strings.Join(in.AvailableMaintenance, ", ")})
				}
				out = append(out, ms)
			}
			token = body.Next
		}
		var clusters struct {
			Clusters []struct {
				Name                 string `json:"name"`
				Location             string `json:"location"`
				SelfLink             string `json:"selfLink"`
				CurrentMasterVersion string `json:"currentMasterVersion"`
				CurrentNodeVersion   string `json:"currentNodeVersion"`
				ReleaseChannel       struct {
					Channel string `json:"channel"`
				} `json:"releaseChannel"`
			} `json:"clusters"`
		}
		pages++
		if err := r.getJSON(ctx, c, container+"/v1/projects/"+url.PathEscape(project)+"/locations/-/clusters", nil, &clusters); err != nil {
			return nil, err
		}
		for _, cl := range clusters.Clusters {
			ms := ManagedService{Provider: KindGCP, Kind: ManagedGKE,
				ResourceID: "projects/" + project + "/locations/" + cl.Location + "/clusters/" + cl.Name,
				Name:       cl.Name, Region: cl.Location, Engine: "kubernetes", Version: cl.CurrentMasterVersion, Pending: []PendingAction{}}
			if cl.CurrentNodeVersion != "" && cl.CurrentNodeVersion != cl.CurrentMasterVersion {
				ms.Note = "nodes run " + cl.CurrentNodeVersion
			}
			if ch := cl.ReleaseChannel.Channel; ch != "" {
				ms.Note = strings.TrimPrefix(ms.Note+"; release channel "+strings.ToLower(ch), "; ")
			}
			out = append(out, ms)
		}
	}
	return out, nil
}

// ApplyMaintenance asks the provider to apply a pending maintenance now:
// RDS ApplyPendingMaintenanceAction (opt-in immediate) or Cloud SQL
// rescheduleMaintenance (IMMEDIATE). Other kinds are refused: AKS, EKS,
// GKE and Azure SQL upgrades are started by the owner in the provider's own
// console, where the upgrade's options are chosen.
func (r *Reader) ApplyMaintenance(ctx context.Context, kind string, cfg Config, secret []byte, svc ManagedService, action string) error {
	if err := cfg.Validate(kind); err != nil {
		return err
	}
	switch {
	case kind == KindAWS && svc.Kind == ManagedRDS:
		if !strings.HasPrefix(svc.ResourceID, "arn:aws") || !regionOK(svc.Region) || action == "" || len(action) > 100 {
			return errors.New("cloud: not an RDS instance and action")
		}
		q := url.Values{"Action": {"ApplyPendingMaintenanceAction"}, "ResourceIdentifier": {svc.ResourceID},
			"ApplyAction": {action}, "OptInType": {"immediate"}}
		return r.rdsQuery(ctx, svc.Region, cfg.AccessKeyID, string(secret), q, &struct{}{})
	case kind == KindGCP && svc.Kind == ManagedCloudSQL:
		parts := strings.Split(svc.ResourceID, "/")
		if len(parts) != 4 || parts[0] != "projects" || parts[2] != "instances" || !projectOK(parts[1]) || !nameOK(parts[3]) {
			return errors.New("cloud: not a Cloud SQL instance")
		}
		ctx, c, err := r.gcpClient(ctx, secret, gcpApplyScope)
		if err != nil {
			return err
		}
		u := r.host("sqladmin", "https://sqladmin.googleapis.com") + "/v1/projects/" + parts[1] + "/instances/" + parts[3] + "/rescheduleMaintenance"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(`{"reschedule":{"rescheduleType":"IMMEDIATE"}}`))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return fmt.Errorf("cloud: request failed: %w", scrub(err))
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("cloud: Cloud SQL answered %s", resp.Status)
		}
		return nil
	}
	return errors.New("cloud: this provider's update is started in the provider's own console, not from here")
}
