package cloud

import (
	"context"
	"net/url"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/discovery"
	"golang.org/x/oauth2/clientcredentials"
)

// microsoftClient is an HTTP client holding a client-credentials token for
// scope, from the directory's token endpoint.
func (r *Reader) microsoftClient(ctx context.Context, cfg Config, secret, scope string) *clientcredentials.Config {
	login := r.host("login", "https://login.microsoftonline.com")
	return &clientcredentials.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: secret,
		TokenURL:     login + "/" + url.PathEscape(cfg.DirectoryID) + "/oauth2/v2.0/token",
		Scopes:       []string{scope},
	}
}

// readEntra lists the directory's devices: Microsoft Graph /devices, which
// holds Entra-joined, hybrid-joined (on-premises AD synced) and registered
// machines. Disabled devices are left out.
func (r *Reader) readEntra(ctx context.Context, cfg Config, secret string) ([]discovery.Asset, error) {
	graph := r.host("graph", "https://graph.microsoft.com")
	ctx = withClient(ctx, r.client())
	c := r.microsoftClient(ctx, cfg, secret, graph+"/.default").Client(ctx)
	next := graph + "/v1.0/devices?$select=id,displayName,operatingSystem,operatingSystemVersion,accountEnabled,trustType&$top=999"
	var out []discovery.Asset
	for page := 0; next != "" && page < MaxPages; page++ {
		var body struct {
			Value []struct {
				ID             string `json:"id"`
				DisplayName    string `json:"displayName"`
				OS             string `json:"operatingSystem"`
				OSVersion      string `json:"operatingSystemVersion"`
				AccountEnabled *bool  `json:"accountEnabled"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		if err := r.getJSON(ctx, c, next, nil, &body); err != nil {
			return nil, err
		}
		for _, d := range body.Value {
			if d.AccountEnabled != nil && !*d.AccountEnabled {
				continue
			}
			out = append(out, discovery.Asset{SourceRef: d.ID, Hostname: d.DisplayName,
				OS: strings.TrimSpace(d.OS + " " + d.OSVersion)})
		}
		if len(out) > MaxAssets {
			return out[:MaxAssets], nil
		}
		next = body.Next
		if next != "" && !sameHost(next, graph) {
			next = ""
		}
	}
	return out, nil
}

// readAzure lists virtual machines in the configured subscriptions, or in
// every subscription the app can read. Location is the Azure region;
// department comes from a department or cost-center tag.
func (r *Reader) readAzure(ctx context.Context, cfg Config, secret string) ([]discovery.Asset, error) {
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
	var out []discovery.Asset
	pages := 0
	for _, sub := range subs {
		next := arm + "/subscriptions/" + sub + "/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01"
		for ; next != "" && pages < MaxPages; pages++ {
			var body struct {
				Value []struct {
					ID         string            `json:"id"`
					Name       string            `json:"name"`
					Location   string            `json:"location"`
					Tags       map[string]string `json:"tags"`
					Properties struct {
						OSProfile struct {
							ComputerName string `json:"computerName"`
						} `json:"osProfile"`
						StorageProfile struct {
							OSDisk struct {
								OSType string `json:"osType"`
							} `json:"osDisk"`
						} `json:"storageProfile"`
					} `json:"properties"`
				} `json:"value"`
				Next string `json:"nextLink"`
			}
			if err := r.getJSON(ctx, c, next, nil, &body); err != nil {
				return nil, err
			}
			for _, vm := range body.Value {
				name := vm.Properties.OSProfile.ComputerName
				if name == "" {
					name = vm.Name
				}
				out = append(out, discovery.Asset{SourceRef: strings.ToLower(vm.ID), Hostname: name,
					OS: vm.Properties.StorageProfile.OSDisk.OSType, Location: vm.Location,
					Department: tag(vm.Tags, "department", "dept", "cost-center", "costcenter", "owner-team")})
			}
			if len(out) > MaxAssets {
				return out[:MaxAssets], nil
			}
			next = body.Next
			if next != "" && !sameHost(next, arm) {
				next = ""
			}
		}
	}
	return out, nil
}

// tag is the first of keys present in tags, matched case-insensitively.
func tag(tags map[string]string, keys ...string) string {
	for _, k := range keys {
		for tk, v := range tags {
			if strings.EqualFold(tk, k) && strings.TrimSpace(v) != "" {
				return v
			}
		}
	}
	return ""
}
