package integrations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// --- Microsoft Defender for Endpoint -------------------------------------------
//
// The Defender for Endpoint API (api.security.microsoft.com), with an Entra
// app registration's client credentials. Application permissions needed:
// Machine.Read.All and Alert.Read.All to read; Machine.Isolate only if
// containment is wanted.
//
// Read: GET /api/machines (id, computerDnsName, osPlatform, riskScore,
// healthStatus, lastIpAddress, ipAddresses[].macAddress), and GET
// /api/alerts filtered to unresolved, grouped by machineId. Risk is the
// machine's own riskScore, raised to the worst open alert's severity.
// Isolate: POST /api/machines/{id}/isolate (IsolationType Full);
// release: POST /api/machines/{id}/unisolate. Both return a machine action
// whose id is kept.

const mdeScope = "https://api.securitycenter.microsoft.com/.default"

func mdeClient(ctx context.Context, c Conn) (*http.Client, context.Context) {
	base := httpClient(c)
	ctx = context.WithValue(ctx, oauth2.HTTPClient, base)
	login := c.loginBase
	if login == "" {
		login = "https://login.microsoftonline.com"
	}
	cc := &clientcredentials.Config{
		ClientID:     c.Config.ClientID,
		ClientSecret: string(c.Secret),
		TokenURL:     login + "/" + url.PathEscape(c.Config.DirectoryID) + "/oauth2/v2.0/token",
		Scopes:       []string{mdeScope},
	}
	hc := cc.Client(ctx)
	hc.Timeout = 60 * time.Second
	return hc, ctx
}

type mdeMachine struct {
	ID              string `json:"id"`
	ComputerDNSName string `json:"computerDnsName"`
	OSPlatform      string `json:"osPlatform"`
	OSVersion       string `json:"osVersion"`
	LastIPAddress   string `json:"lastIpAddress"`
	HealthStatus    string `json:"healthStatus"`
	RiskScore       string `json:"riskScore"`
	ExposureLevel   string `json:"exposureLevel"`
	IPAddresses     []struct {
		IPAddress  string `json:"ipAddress"`
		MACAddress string `json:"macAddress"`
	} `json:"ipAddresses"`
}

func readMDE(ctx context.Context, c Conn) ([]Asset, error) {
	hc, ctx := mdeClient(ctx, c)
	base := baseOf(c.URL)
	const vendor = "Defender for Endpoint"

	var machines []mdeMachine
	next := base + "/api/machines?$top=10000"
	for page := 0; next != "" && page < maxPages && len(machines) < MaxAssets; page++ {
		var body struct {
			Value []mdeMachine `json:"value"`
			Next  string       `json:"@odata.nextLink"`
		}
		if err := do(ctx, hc, vendor, http.MethodGet, next, nil, nil, &body); err != nil {
			return nil, scrubToken(err)
		}
		machines = append(machines, body.Value...)
		next = body.Next
		if next != "" && !sameOrigin(next, base) {
			next = ""
		}
	}

	alerts := map[string][]Alert{}
	next = base + "/api/alerts?$top=10000&$filter=" + url.QueryEscape("status ne 'Resolved'")
	for page := 0; next != "" && page < maxPages; page++ {
		var body struct {
			Value []struct {
				ID        string    `json:"id"`
				Title     string    `json:"title"`
				Severity  string    `json:"severity"`
				Status    string    `json:"status"`
				MachineID string    `json:"machineId"`
				Created   time.Time `json:"alertCreationTime"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		if err := do(ctx, hc, vendor, http.MethodGet, next, nil, nil, &body); err != nil {
			return nil, scrubToken(err)
		}
		for _, a := range body.Value {
			if a.MachineID == "" || strings.EqualFold(a.Status, "Resolved") {
				continue
			}
			alerts[a.MachineID] = append(alerts[a.MachineID], Alert{ID: a.ID, Title: a.Title,
				Severity: normalSeverity(a.Severity), Status: a.Status, At: a.Created})
		}
		next = body.Next
		if next != "" && !sameOrigin(next, base) {
			next = ""
		}
	}

	out := make([]Asset, 0, len(machines))
	for _, m := range machines {
		a := Asset{ExternalID: m.ID, Kind: AssetEDRHost, Hostname: m.ComputerDNSName,
			IP: m.LastIPAddress, OS: strings.TrimSpace(m.OSPlatform + " " + m.OSVersion),
			State: m.HealthStatus, Risk: normalSeverity(m.RiskScore)}
		for _, ip := range m.IPAddresses {
			if mac := NormalizeMAC(ip.MACAddress); mac != "" && (a.MAC == "" || ip.IPAddress == m.LastIPAddress) {
				a.MAC = mac
			}
		}
		a = withAlerts(a, alerts[m.ID])
		if m.ExposureLevel != "" {
			a.Details["exposure_level"] = m.ExposureLevel
		}
		out = append(out, a)
	}
	return out, nil
}

// withAlerts records a host's open alerts (newest first, bounded) and
// raises its risk to the worst of them.
func withAlerts(a Asset, alerts []Alert) Asset {
	if a.Details == nil {
		a.Details = map[string]any{}
	}
	a.OpenAlerts = len(alerts)
	sort.SliceStable(alerts, func(i, j int) bool { return alerts[i].At.After(alerts[j].At) })
	for _, al := range alerts {
		a.Risk = worse(a.Risk, al.Severity)
	}
	if len(alerts) > maxAlertsPerHost {
		alerts = alerts[:maxAlertsPerHost]
	}
	if len(alerts) > 0 {
		a.Details["alerts"] = alerts
	}
	if a.Risk == "" {
		a.Risk = "none"
	}
	return a
}

func testMDE(ctx context.Context, c Conn) (string, error) {
	hc, ctx := mdeClient(ctx, c)
	var body struct {
		Value []mdeMachine `json:"value"`
	}
	if err := do(ctx, hc, "Defender for Endpoint", http.MethodGet, baseOf(c.URL)+"/api/machines?$top=1", nil, nil, &body); err != nil {
		return "", scrubToken(err)
	}
	return "Connected to Defender for Endpoint; the machine list is readable with this app registration.", nil
}

func respondMDE(ctx context.Context, c Conn, id, action, comment string) (string, error) {
	hc, ctx := mdeClient(ctx, c)
	path, body := "/isolate", map[string]any{"Comment": comment, "IsolationType": "Full"}
	if action == ActionRelease {
		path, body = "/unisolate", map[string]any{"Comment": comment}
	}
	b, _ := json.Marshal(body)
	var out struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := do(ctx, hc, "Defender for Endpoint", http.MethodPost,
		baseOf(c.URL)+"/api/machines/"+url.PathEscape(id)+path, nil, bytes.NewReader(b), &out); err != nil {
		return "", scrubToken(err)
	}
	return out.ID, nil
}

// scrubToken drops the token endpoint's URL from an OAuth failure, which
// names the directory, and keeps the reason.
func scrubToken(err error) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && re.Response != nil {
		reason := re.ErrorDescription
		if reason == "" {
			reason = shortReason(re.Body)
		}
		if reason == "" {
			reason = re.ErrorCode
		}
		if i := strings.Index(reason, "\r\n"); i > 0 {
			reason = reason[:i]
		}
		return fmt.Errorf("integrations: the token request was refused (%d): %s", re.Response.StatusCode, reason)
	}
	return err
}

// --- CrowdStrike Falcon --------------------------------------------------------
//
// The Falcon API on the customer's cloud (api.crowdstrike.com, api.us-2,
// api.eu-1, api.laggar.gcw), with an API client: OAuth2 client credentials
// on /oauth2/token. Scopes needed: Hosts read and Alerts read; Hosts write
// only if containment is wanted.
//
// Read: GET /devices/queries/devices/v1 (host ids, paged by offset), then
// POST /devices/entities/devices/v2 in batches for hostname, serial, MAC,
// IP, OS and containment status; GET /alerts/queries/alerts/v2 with
// status:!'closed', then POST /alerts/entities/alerts/v2 for each alert's
// host and severity. Falcon has no per-host risk score in these APIs, so
// risk is the worst open alert's severity.
// Contain: POST /devices/entities/devices-actions/v2?action_name=contain;
// release: action_name=lift_containment.

func falconClient(ctx context.Context, c Conn) (*http.Client, context.Context) {
	base := httpClient(c)
	ctx = context.WithValue(ctx, oauth2.HTTPClient, base)
	cc := &clientcredentials.Config{
		ClientID:     c.Config.ClientID,
		ClientSecret: string(c.Secret),
		TokenURL:     baseOf(c.URL) + "/oauth2/token",
		AuthStyle:    oauth2.AuthStyleInParams,
	}
	hc := cc.Client(ctx)
	hc.Timeout = 60 * time.Second
	return hc, ctx
}

type falconMeta struct {
	Pagination struct {
		Offset any `json:"offset"`
		Limit  int `json:"limit"`
		Total  int `json:"total"`
	} `json:"pagination"`
}

func readCrowdStrike(ctx context.Context, c Conn) ([]Asset, error) {
	hc, ctx := falconClient(ctx, c)
	base := baseOf(c.URL)
	const vendor = "CrowdStrike Falcon"

	var ids []string
	for offset := 0; len(ids) < MaxAssets; {
		var body struct {
			Resources []string   `json:"resources"`
			Meta      falconMeta `json:"meta"`
		}
		u := base + "/devices/queries/devices/v1?limit=5000&offset=" + strconv.Itoa(offset)
		if err := do(ctx, hc, vendor, http.MethodGet, u, nil, nil, &body); err != nil {
			return nil, scrubToken(err)
		}
		ids = append(ids, body.Resources...)
		offset += len(body.Resources)
		if len(body.Resources) == 0 || offset >= body.Meta.Pagination.Total {
			break
		}
	}

	type host struct {
		DeviceID     string `json:"device_id"`
		Hostname     string `json:"hostname"`
		SerialNumber string `json:"serial_number"`
		MACAddress   string `json:"mac_address"`
		LocalIP      string `json:"local_ip"`
		Platform     string `json:"platform_name"`
		OSVersion    string `json:"os_version"`
		Status       string `json:"status"`
	}
	var hosts []host
	for start := 0; start < len(ids); start += 1000 {
		end := min(start+1000, len(ids))
		b, _ := json.Marshal(map[string]any{"ids": ids[start:end]})
		var body struct {
			Resources []host `json:"resources"`
		}
		if err := do(ctx, hc, vendor, http.MethodPost, base+"/devices/entities/devices/v2", nil, bytes.NewReader(b), &body); err != nil {
			return nil, scrubToken(err)
		}
		hosts = append(hosts, body.Resources...)
	}

	alerts := map[string][]Alert{}
	var alertIDs []string
	for offset := 0; len(alertIDs) < 10000; {
		var body struct {
			Resources []string   `json:"resources"`
			Meta      falconMeta `json:"meta"`
		}
		u := base + "/alerts/queries/alerts/v2?limit=1000&offset=" + strconv.Itoa(offset) +
			"&filter=" + url.QueryEscape("status:!'closed'")
		if err := do(ctx, hc, vendor, http.MethodGet, u, nil, nil, &body); err != nil {
			return nil, scrubToken(err)
		}
		alertIDs = append(alertIDs, body.Resources...)
		offset += len(body.Resources)
		if len(body.Resources) == 0 || offset >= body.Meta.Pagination.Total {
			break
		}
	}
	for start := 0; start < len(alertIDs); start += 1000 {
		end := min(start+1000, len(alertIDs))
		b, _ := json.Marshal(map[string]any{"composite_ids": alertIDs[start:end]})
		var body struct {
			Resources []struct {
				CompositeID  string    `json:"composite_id"`
				DisplayName  string    `json:"display_name"`
				Name         string    `json:"name"`
				SeverityName string    `json:"severity_name"`
				Status       string    `json:"status"`
				Created      time.Time `json:"created_timestamp"`
				Device       struct {
					DeviceID string `json:"device_id"`
				} `json:"device"`
			} `json:"resources"`
		}
		if err := do(ctx, hc, vendor, http.MethodPost, base+"/alerts/entities/alerts/v2", nil, bytes.NewReader(b), &body); err != nil {
			return nil, scrubToken(err)
		}
		for _, a := range body.Resources {
			title := a.DisplayName
			if title == "" {
				title = a.Name
			}
			alerts[a.Device.DeviceID] = append(alerts[a.Device.DeviceID], Alert{ID: a.CompositeID, Title: title,
				Severity: normalSeverity(a.SeverityName), Status: a.Status, At: a.Created})
		}
	}

	out := make([]Asset, 0, len(hosts))
	for _, h := range hosts {
		a := Asset{ExternalID: h.DeviceID, Kind: AssetEDRHost, Hostname: h.Hostname, Serial: h.SerialNumber,
			MAC: NormalizeMAC(h.MACAddress), IP: h.LocalIP, OS: strings.TrimSpace(h.Platform + " " + h.OSVersion),
			State: h.Status}
		a = withAlerts(a, alerts[h.DeviceID])
		out = append(out, a)
	}
	return out, nil
}

func testCrowdStrike(ctx context.Context, c Conn) (string, error) {
	hc, ctx := falconClient(ctx, c)
	var body struct {
		Meta falconMeta `json:"meta"`
	}
	if err := do(ctx, hc, "CrowdStrike Falcon", http.MethodGet, baseOf(c.URL)+"/devices/queries/devices/v1?limit=1", nil, nil, &body); err != nil {
		return "", scrubToken(err)
	}
	return fmt.Sprintf("Connected to CrowdStrike Falcon; %d hosts are visible to this API client.", body.Meta.Pagination.Total), nil
}

func respondCrowdStrike(ctx context.Context, c Conn, id, action string) (string, error) {
	hc, ctx := falconClient(ctx, c)
	name := "contain"
	if action == ActionRelease {
		name = "lift_containment"
	}
	b, _ := json.Marshal(map[string]any{"ids": []string{id}})
	var out struct {
		Resources []struct {
			ID string `json:"id"`
		} `json:"resources"`
	}
	if err := do(ctx, hc, "CrowdStrike Falcon", http.MethodPost,
		baseOf(c.URL)+"/devices/entities/devices-actions/v2?action_name="+name, nil, bytes.NewReader(b), &out); err != nil {
		return "", scrubToken(err)
	}
	if len(out.Resources) == 0 {
		return "", fmt.Errorf("integrations: CrowdStrike accepted the request but named no host")
	}
	return out.Resources[0].ID, nil
}

// --- SentinelOne ---------------------------------------------------------------
//
// The management console's API (https://<tenant>.sentinelone.net, or an
// on-premises console), with an API token from a service user. A Viewer
// role reads; disconnecting from the network needs a role with that action.
//
// Read: GET /web/api/v2.1/agents (cursor-paged) for name, serial, network
// interfaces, OS, network status, infected and active threat count; GET
// /web/api/v2.1/threats?resolved=false for open threats by agent. Risk is
// high for an infected agent or a malicious threat, medium for a suspicious
// one. Disconnect: POST /web/api/v2.1/agents/actions/disconnect; reconnect:
// .../connect, both filtered to one agent id.

func s1Header(c Conn) http.Header {
	h := http.Header{}
	h.Set("Authorization", "ApiToken "+string(c.Secret))
	return h
}

func readSentinelOne(ctx context.Context, c Conn) ([]Asset, error) {
	hc := httpClient(c)
	base := baseOf(c.URL)
	h := s1Header(c)
	const vendor = "SentinelOne"

	type agent struct {
		ID            string `json:"id"`
		ComputerName  string `json:"computerName"`
		SerialNumber  string `json:"serialNumber"`
		OSName        string `json:"osName"`
		OSRevision    string `json:"osRevision"`
		NetworkStatus string `json:"networkStatus"`
		Infected      bool   `json:"infected"`
		ActiveThreats int    `json:"activeThreats"`
		LastIP        string `json:"lastIpToMgmt"`
		Interfaces    []struct {
			Physical string   `json:"physical"`
			Inet     []string `json:"inet"`
		} `json:"networkInterfaces"`
	}
	var agents []agent
	cursor := ""
	for page := 0; page < maxPages && len(agents) < MaxAssets; page++ {
		u := base + "/web/api/v2.1/agents?limit=1000"
		if cursor != "" {
			u += "&cursor=" + url.QueryEscape(cursor)
		}
		var body struct {
			Data       []agent `json:"data"`
			Pagination struct {
				NextCursor string `json:"nextCursor"`
			} `json:"pagination"`
		}
		if err := do(ctx, hc, vendor, http.MethodGet, u, h, nil, &body); err != nil {
			return nil, err
		}
		agents = append(agents, body.Data...)
		cursor = body.Pagination.NextCursor
		if cursor == "" {
			break
		}
	}

	alerts := map[string][]Alert{}
	cursor = ""
	for page := 0; page < maxPages; page++ {
		u := base + "/web/api/v2.1/threats?resolved=false&limit=1000"
		if cursor != "" {
			u += "&cursor=" + url.QueryEscape(cursor)
		}
		var body struct {
			Data []struct {
				ID        string `json:"id"`
				AgentInfo struct {
					AgentID string `json:"agentId"`
				} `json:"agentRealtimeInfo"`
				ThreatInfo struct {
					ThreatName      string    `json:"threatName"`
					ConfidenceLevel string    `json:"confidenceLevel"`
					IncidentStatus  string    `json:"incidentStatus"`
					CreatedAt       time.Time `json:"createdAt"`
				} `json:"threatInfo"`
			} `json:"data"`
			Pagination struct {
				NextCursor string `json:"nextCursor"`
			} `json:"pagination"`
		}
		if err := do(ctx, hc, vendor, http.MethodGet, u, h, nil, &body); err != nil {
			return nil, err
		}
		for _, t := range body.Data {
			alerts[t.AgentInfo.AgentID] = append(alerts[t.AgentInfo.AgentID], Alert{ID: t.ID,
				Title: t.ThreatInfo.ThreatName, Severity: normalSeverity(t.ThreatInfo.ConfidenceLevel),
				Status: t.ThreatInfo.IncidentStatus, At: t.ThreatInfo.CreatedAt})
		}
		cursor = body.Pagination.NextCursor
		if cursor == "" {
			break
		}
	}

	out := make([]Asset, 0, len(agents))
	for _, ag := range agents {
		a := Asset{ExternalID: ag.ID, Kind: AssetEDRHost, Hostname: ag.ComputerName, Serial: ag.SerialNumber,
			IP: ag.LastIP, OS: strings.TrimSpace(ag.OSName + " " + ag.OSRevision), State: ag.NetworkStatus}
		for _, nic := range ag.Interfaces {
			if mac := NormalizeMAC(nic.Physical); mac != "" && mac != "00:00:00:00:00:00" {
				a.MAC = mac
				break
			}
		}
		if ag.Infected {
			a.Risk = "high"
		}
		a = withAlerts(a, alerts[ag.ID])
		if a.OpenAlerts < ag.ActiveThreats {
			a.OpenAlerts = ag.ActiveThreats
		}
		out = append(out, a)
	}
	return out, nil
}

func testSentinelOne(ctx context.Context, c Conn) (string, error) {
	var body struct {
		Pagination struct {
			TotalItems int `json:"totalItems"`
		} `json:"pagination"`
	}
	if err := do(ctx, httpClient(c), "SentinelOne", http.MethodGet, baseOf(c.URL)+"/web/api/v2.1/agents?limit=1", s1Header(c), nil, &body); err != nil {
		return "", err
	}
	return fmt.Sprintf("Connected to SentinelOne; %d agents are visible to this API token.", body.Pagination.TotalItems), nil
}

func respondSentinelOne(ctx context.Context, c Conn, id, action string) (string, error) {
	path := "/web/api/v2.1/agents/actions/disconnect"
	if action == ActionRelease {
		path = "/web/api/v2.1/agents/actions/connect"
	}
	b, _ := json.Marshal(map[string]any{"filter": map[string]any{"ids": []string{id}}})
	var out struct {
		Data struct {
			Affected int `json:"affected"`
		} `json:"data"`
	}
	if err := do(ctx, httpClient(c), "SentinelOne", http.MethodPost, baseOf(c.URL)+path, s1Header(c), bytes.NewReader(b), &out); err != nil {
		return "", err
	}
	if out.Data.Affected == 0 {
		return "", fmt.Errorf("integrations: SentinelOne accepted the request but affected no agent")
	}
	return "", nil
}
