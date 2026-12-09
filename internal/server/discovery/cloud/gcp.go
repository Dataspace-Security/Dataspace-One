package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/discovery"
	"golang.org/x/oauth2/jwt"
)

// gcpScope is read-only Compute.
const gcpScope = "https://www.googleapis.com/auth/compute.readonly"

// readGCP lists Compute Engine instances in the configured projects, with a
// service account key (JSON) holding roles/compute.viewer. Location is the
// zone's region; department a department or cost-center label.
func (r *Reader) readGCP(ctx context.Context, cfg Config, keyJSON []byte) ([]discovery.Asset, error) {
	var key struct {
		Type        string `json:"type"`
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
		KeyID       string `json:"private_key_id"`
	}
	if err := json.Unmarshal(keyJSON, &key); err != nil || key.Type != "service_account" ||
		key.ClientEmail == "" || key.PrivateKey == "" {
		return nil, errors.New("cloud: the GCP credential must be a service account JSON key")
	}
	conf := &jwt.Config{
		Email:        key.ClientEmail,
		PrivateKey:   []byte(key.PrivateKey),
		PrivateKeyID: key.KeyID,
		Scopes:       []string{gcpScope},
		TokenURL:     r.host("oauth2", "https://oauth2.googleapis.com") + "/token",
	}
	ctx = withClient(ctx, r.client())
	c := conf.Client(ctx)
	compute := r.host("compute", "https://compute.googleapis.com")

	var out []discovery.Asset
	pages := 0
	for _, project := range cfg.Projects {
		token := ""
		for first := true; (first || token != "") && pages < MaxPages; first, pages = false, pages+1 {
			u := compute + "/compute/v1/projects/" + url.PathEscape(project) + "/aggregated/instances?maxResults=500"
			if token != "" {
				u += "&pageToken=" + url.QueryEscape(token)
			}
			var body struct {
				Items map[string]struct {
					Instances []struct {
						ID     string            `json:"id"`
						Name   string            `json:"name"`
						Zone   string            `json:"zone"`
						Status string            `json:"status"`
						Labels map[string]string `json:"labels"`
						NICs   []struct {
							IP string `json:"networkIP"`
						} `json:"networkInterfaces"`
						Disks []struct {
							Licenses []string `json:"licenses"`
							Boot     bool     `json:"boot"`
						} `json:"disks"`
					} `json:"instances"`
				} `json:"items"`
				Next string `json:"nextPageToken"`
			}
			if err := r.getJSON(ctx, c, u, nil, &body); err != nil {
				return nil, err
			}
			for _, scope := range body.Items {
				for _, in := range scope.Instances {
					if in.Status == "TERMINATED" {
						continue
					}
					a := discovery.Asset{SourceRef: project + "/" + in.ID, Hostname: in.Name,
						Location: zoneRegion(in.Zone), OS: gcpOS(in.Disks),
						Department: tag(in.Labels, "department", "dept", "cost-center", "costcenter", "team")}
					if len(in.NICs) > 0 {
						a.IPAddress = in.NICs[0].IP
					}
					out = append(out, a)
				}
			}
			if len(out) > MaxAssets {
				return out[:MaxAssets], nil
			}
			token = body.Next
		}
	}
	return out, nil
}

// zoneRegion turns ".../zones/europe-west1-b" into "europe-west1".
func zoneRegion(zone string) string {
	z := zone[strings.LastIndex(zone, "/")+1:]
	if i := strings.LastIndex(z, "-"); i > 0 {
		return z[:i]
	}
	return z
}

// gcpOS names the boot disk's OS from its licence URLs.
func gcpOS(disks []struct {
	Licenses []string `json:"licenses"`
	Boot     bool     `json:"boot"`
}) string {
	for _, d := range disks {
		if !d.Boot {
			continue
		}
		for _, l := range d.Licenses {
			if strings.Contains(strings.ToLower(l), "windows") {
				return "Windows Server"
			}
		}
		return "Linux"
	}
	return ""
}
