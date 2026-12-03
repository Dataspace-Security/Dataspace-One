// Package mdm reads device posture from an MDM the customer already runs.
//
// It reads. The only requests it builds are the Intune managed-device list
// and the Jamf computer inventory. There is no enrol, lock, wipe, or retire
// call in this package, and the HTTP helper refuses any other address.
package mdm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Posture is one computer as the MDM reported it. State is the MDM's own
// word, not a verdict this product invented. Encrypted is nil when the MDM
// did not say.
type Posture struct {
	Hostname  string
	State     string
	OSVersion string
	Encrypted *bool
}

// IntuneReadURL is the Graph read this product uses. The host and path are
// fixed so a saved connection cannot be pointed at another address.
func IntuneReadURL() string {
	return "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$select=deviceName,complianceState,isEncrypted,osVersion&$top=100"
}

// JamfReadURL is the inventory read on the Jamf server the operator named.
// The path is this product's, not the operator's: a wipe or enrol path is
// not accepted.
func JamfReadURL(base string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("mdm: the Jamf server must be an https address with no user name")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("mdm: give the Jamf server, not a path")
	}
	u.Path = "/api/v1/computers-inventory"
	u.RawQuery = "section=GENERAL&section=OPERATING_SYSTEM&page-size=100"
	return u.String(), nil
}

// ReadOnlyURL reports whether raw is one of the two posture reads.
func ReadOnlyURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("mdm: not a posture read")
	}
	switch {
	case strings.EqualFold(u.Host, "graph.microsoft.com") && strings.HasPrefix(u.Path, "/v1.0/deviceManagement/managedDevices"):
		return nil
	case strings.HasPrefix(u.Path, "/api/v1/computers-inventory"):
		return nil
	default:
		return errors.New("mdm: not a posture read")
	}
}

// Client performs GET requests and nothing else.
type Client struct {
	HTTP *http.Client
}

func (c *Client) client() *http.Client {
	if c != nil && c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 20 * time.Second}
}

// Get fetches a posture read. The method is GET. Any other address is refused
// before a connection is opened.
func (c *Client) Get(ctx context.Context, rawURL, token string) ([]byte, error) {
	if err := ReadOnlyURL(rawURL); err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("mdm: no token")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mdm: read returned %s", resp.Status)
	}
	return body, nil
}

// ParseIntune reads a Graph managedDevices page.
func ParseIntune(body []byte) ([]Posture, error) {
	var page struct {
		Value []struct {
			DeviceName      string `json:"deviceName"`
			ComplianceState string `json:"complianceState"`
			IsEncrypted     *bool  `json:"isEncrypted"`
			OSVersion       string `json:"osVersion"`
		} `json:"value"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, errors.New("mdm: Intune response was not a device list")
	}
	out := make([]Posture, 0, len(page.Value))
	for _, d := range page.Value {
		name := strings.TrimSpace(d.DeviceName)
		if name == "" {
			continue
		}
		state := strings.TrimSpace(d.ComplianceState)
		if state == "" {
			state = "reported"
		}
		out = append(out, Posture{Hostname: name, State: state, OSVersion: strings.TrimSpace(d.OSVersion), Encrypted: d.IsEncrypted})
	}
	return out, nil
}

// ParseJamf reads a computers-inventory page. Jamf does not send a
// compliance verdict here, so the state is only the MDM flags it did send.
func ParseJamf(body []byte) ([]Posture, error) {
	var page struct {
		Results []struct {
			General struct {
				Name            string `json:"name"`
				UserApprovedMdm *bool  `json:"userApprovedMdm"`
				Supervised      *bool  `json:"supervised"`
			} `json:"general"`
			OS struct {
				Version string `json:"version"`
			} `json:"operatingSystem"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, errors.New("mdm: Jamf response was not an inventory")
	}
	out := make([]Posture, 0, len(page.Results))
	for _, d := range page.Results {
		name := strings.TrimSpace(d.General.Name)
		if name == "" {
			continue
		}
		var parts []string
		if d.General.UserApprovedMdm != nil {
			if *d.General.UserApprovedMdm {
				parts = append(parts, "user-approved MDM")
			} else {
				parts = append(parts, "not user-approved")
			}
		}
		if d.General.Supervised != nil && *d.General.Supervised {
			parts = append(parts, "supervised")
		}
		state := strings.Join(parts, ", ")
		if state == "" {
			state = "reported"
		}
		out = append(out, Posture{Hostname: name, State: state, OSVersion: strings.TrimSpace(d.OS.Version)})
	}
	return out, nil
}

// Line is the device-page sentence. It quotes the MDM's state and says when
// nothing has been connected or this device was not in the read.
func Line(kind string, connected bool, state, osVersion string, encrypted *bool, read, matched bool) string {
	name := kindName(kind)
	if !connected {
		return "MDM is not connected."
	}
	if !read {
		return name + " is connected. No posture has been read yet."
	}
	if !matched {
		return name + " is connected. This device was not in the last read."
	}
	line := name + " reports " + state + "."
	if osVersion != "" {
		line += " OS " + osVersion + "."
	}
	switch {
	case encrypted == nil:
	case *encrypted:
		line += " Disk encryption on."
	default:
		line += " Disk encryption off."
	}
	return line
}

func kindName(kind string) string {
	switch kind {
	case "intune":
		return "Intune"
	case "jamf":
		return "Jamf"
	default:
		return "MDM"
	}
}
