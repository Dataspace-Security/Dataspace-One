package infrapatch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Fortinet FortiGate: the FortiOS REST API with an API token (a REST API
// administrator's key) in the Authorization header.
type fortiGate struct {
	c     *vendorClient
	token string
}

func (f *fortiGate) get(ctx context.Context, path string) ([]byte, error) {
	return f.c.do(ctx, "GET", path, nil, map[string]string{"Authorization": "Bearer " + f.token, "Accept": "application/json"})
}

func (f *fortiGate) Facts(ctx context.Context) (DeviceFacts, error) {
	b, err := f.get(ctx, "/api/v2/monitor/system/status")
	if err != nil {
		return DeviceFacts{}, err
	}
	var doc struct {
		Version string `json:"version"`
		Serial  string `json:"serial"`
		Results struct {
			Hostname    string `json:"hostname"`
			ModelName   string `json:"model_name"`
			ModelNumber string `json:"model_number"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return DeviceFacts{}, fmt.Errorf("%w: FortiGate status: %v", ErrUnavailable, err)
	}
	return DeviceFacts{Version: strings.TrimPrefix(doc.Version, "v"), Serial: doc.Serial, Hostname: doc.Results.Hostname,
		Model: strings.TrimSpace(doc.Results.ModelName + " " + doc.Results.ModelNumber)}, nil
}

func (f *fortiGate) Backup(ctx context.Context) ([]byte, error) {
	return f.get(ctx, "/api/v2/monitor/system/config/backup?scope=global")
}

func (f *fortiGate) Images(ctx context.Context) ([]Image, error) {
	b, err := f.get(ctx, "/api/v2/monitor/system/firmware")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Results struct {
			Available []struct {
				ID      string `json:"id"`
				Version string `json:"version"`
			} `json:"available"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%w: FortiGate firmware list: %v", ErrUnavailable, err)
	}
	var out []Image
	for _, a := range doc.Results.Available {
		out = append(out, Image{Version: strings.TrimPrefix(a.Version, "v"), ID: a.ID})
	}
	return out, nil
}

// StartUpgrade asks the FortiGate to fetch the image from FortiGuard itself
// (vendor-first: DSS One never holds the image) and install it; the unit
// reboots into it.
func (f *fortiGate) StartUpgrade(ctx context.Context, version string) (string, error) {
	imgs, err := f.Images(ctx)
	if err != nil {
		return "", err
	}
	id := ""
	for _, im := range imgs {
		if im.Version == version {
			id = im.ID
		}
	}
	if id == "" {
		return "", errf(ErrInvalid, "FortiGuard does not offer %s for this unit", version)
	}
	body, _ := json.Marshal(map[string]string{"source": "fortiguard", "filename": id})
	b, err := f.c.do(ctx, "POST", "/api/v2/monitor/system/firmware/upgrade", body,
		map[string]string{"Authorization": "Bearer " + f.token, "Content-Type": "application/json"})
	if err != nil {
		return "", err
	}
	var res struct {
		Status  string `json:"status"`
		Results struct {
			Status string `json:"status"`
		} `json:"results"`
	}
	if json.Unmarshal(b, &res) != nil || res.Status != "success" || (res.Results.Status != "" && res.Results.Status != "success") {
		return "", fmt.Errorf("%w: FortiGate refused the upgrade: %s", ErrUnavailable, clean(string(b), 300))
	}
	return "rebooting", nil
}

// PollUpgrade: the unit is done when it answers with the new version; while
// it reboots it does not answer, which is not a failure.
func (f *fortiGate) PollUpgrade(ctx context.Context, job, version string) (string, bool, error) {
	facts, err := f.Facts(ctx)
	if err != nil {
		return job, false, nil
	}
	return job, facts.Version == version, nil
}

// Palo Alto PAN-OS: the XML API. The key goes in the X-PAN-KEY header and
// the command in a POST body, so neither lands in a URL or a log line.
type panOS struct {
	c   *vendorClient
	key string
}

type panResponse struct {
	Status string `xml:"status,attr"`
	Msg    string `xml:"msg"`
	Result struct {
		// job is either a job id (a download or install answer) or a job's
		// status (show jobs).
		Job struct {
			ID     string `xml:",chardata"`
			Status string `xml:"status"`
			Result string `xml:"result"`
		} `xml:"job"`
		System struct {
			Hostname  string `xml:"hostname"`
			Model     string `xml:"model"`
			Serial    string `xml:"serial"`
			SWVersion string `xml:"sw-version"`
		} `xml:"system"`
		Versions []struct {
			Version    string `xml:"version"`
			Downloaded string `xml:"downloaded"`
		} `xml:"sw-updates>versions>entry"`
	} `xml:"result"`
}

func (p *panOS) call(ctx context.Context, form url.Values) ([]byte, error) {
	return p.c.do(ctx, "POST", "/api/", []byte(form.Encode()),
		map[string]string{"X-PAN-KEY": p.key, "Content-Type": "application/x-www-form-urlencoded"})
}

func (p *panOS) op(ctx context.Context, cmd string) (panResponse, error) {
	b, err := p.call(ctx, url.Values{"type": {"op"}, "cmd": {cmd}})
	if err != nil {
		return panResponse{}, err
	}
	var r panResponse
	if err := xml.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("%w: PAN-OS answer: %v", ErrUnavailable, err)
	}
	if r.Status != "success" {
		return r, fmt.Errorf("%w: PAN-OS: %s", ErrUnavailable, clean(r.Msg, 300))
	}
	return r, nil
}

// panVersionRe keeps a version safe to put inside an XML command.
var (
	panVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+(-h\d+)?$`)
	jobIDRe      = regexp.MustCompile(`^\d{1,12}$`)
)

func basicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

func (p *panOS) Facts(ctx context.Context) (DeviceFacts, error) {
	r, err := p.op(ctx, "<show><system><info></info></system></show>")
	if err != nil {
		return DeviceFacts{}, err
	}
	s := r.Result.System
	return DeviceFacts{Version: s.SWVersion, Model: s.Model, Serial: s.Serial, Hostname: s.Hostname}, nil
}

func (p *panOS) Backup(ctx context.Context) ([]byte, error) {
	return p.call(ctx, url.Values{"type": {"export"}, "category": {"configuration"}})
}

func (p *panOS) Images(ctx context.Context) ([]Image, error) {
	r, err := p.op(ctx, "<request><system><software><check></check></software></system></request>")
	if err != nil {
		return nil, err
	}
	var out []Image
	for _, v := range r.Result.Versions {
		out = append(out, Image{Version: v.Version, Downloaded: v.Downloaded == "yes"})
	}
	return out, nil
}

// StartUpgrade downloads the version from Palo Alto's update server to the
// firewall (the firewall fetches it; DSS One does not). The job reference
// names the phase: download:<job>, install:<job>, restart.
func (p *panOS) StartUpgrade(ctx context.Context, version string) (string, error) {
	if !panVersionRe.MatchString(version) {
		return "", errf(ErrInvalid, "%q is not a PAN-OS version", version)
	}
	r, err := p.op(ctx, "<request><system><software><download><version>"+version+"</version></download></software></system></request>")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(r.Result.Job.ID)
	if id == "" {
		return "", fmt.Errorf("%w: PAN-OS returned no download job", ErrUnavailable)
	}
	return "download:" + id, nil
}

func (p *panOS) jobDone(ctx context.Context, id string) (bool, error) {
	if !jobIDRe.MatchString(id) {
		return false, errf(ErrInvalid, "bad job id")
	}
	r, err := p.op(ctx, "<show><jobs><id>"+id+"</id></jobs></show>")
	if err != nil {
		return false, err
	}
	if r.Result.Job.Status != "FIN" {
		return false, nil
	}
	if r.Result.Job.Result != "OK" {
		return false, fmt.Errorf("%w: PAN-OS job %s ended %s", ErrUnavailable, id, r.Result.Job.Result)
	}
	return true, nil
}

// PollUpgrade walks download -> install -> restart -> version read back.
func (p *panOS) PollUpgrade(ctx context.Context, job, version string) (string, bool, error) {
	phase, id, _ := strings.Cut(job, ":")
	switch phase {
	case "download", "install":
		done, err := p.jobDone(ctx, id)
		if err != nil || !done {
			return job, false, err
		}
		if phase == "download" {
			if !panVersionRe.MatchString(version) {
				return job, false, errf(ErrInvalid, "%q is not a PAN-OS version", version)
			}
			r, err := p.op(ctx, "<request><system><software><install><version>"+version+"</version></install></software></system></request>")
			if err != nil {
				return job, false, err
			}
			return "install:" + strings.TrimSpace(r.Result.Job.ID), false, nil
		}
		if _, err := p.op(ctx, "<request><restart><system></system></restart></request>"); err != nil {
			return job, false, err
		}
		return "restart", false, nil
	case "restart":
		facts, err := p.Facts(ctx)
		if err != nil {
			return job, false, nil // still restarting
		}
		return job, facts.Version == version, nil
	}
	return job, false, errf(ErrInvalid, "unknown PAN-OS job %q", job)
}

// Cisco IOS-XE: RESTCONF for the version and the configuration. There is
// no RESTCONF upgrade path we would trust with a switch stack, so the
// upgrade is a guided manual step and DSS One reads the version back.
type iosXE struct {
	c          *vendorClient
	user, pass string
}

func (x *iosXE) get(ctx context.Context, path string) ([]byte, error) {
	req := map[string]string{"Accept": "application/yang-data+json",
		"Authorization": "Basic " + basicAuth(x.user, x.pass)}
	return x.c.do(ctx, "GET", path, nil, req)
}

var iosVersionRe = regexp.MustCompile(`Version ([0-9][0-9A-Za-z.()]*)`)

func (x *iosXE) Facts(ctx context.Context) (DeviceFacts, error) {
	var f DeviceFacts
	if b, err := x.get(ctx, "/restconf/data/Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware/device-system-data"); err == nil {
		var doc struct {
			Data struct {
				SoftwareVersion string `json:"software-version"`
			} `json:"Cisco-IOS-XE-device-hardware-oper:device-system-data"`
		}
		if json.Unmarshal(b, &doc) == nil {
			if m := iosVersionRe.FindStringSubmatch(doc.Data.SoftwareVersion); m != nil {
				f.Version = m[1]
			}
		}
	}
	if f.Version == "" {
		b, err := x.get(ctx, "/restconf/data/Cisco-IOS-XE-native:native/version")
		if err != nil {
			return f, err
		}
		var doc struct {
			Version string `json:"Cisco-IOS-XE-native:version"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return f, fmt.Errorf("%w: IOS-XE version: %v", ErrUnavailable, err)
		}
		f.Version = doc.Version
	}
	if b, err := x.get(ctx, "/restconf/data/Cisco-IOS-XE-native:native/hostname"); err == nil {
		var doc struct {
			Hostname string `json:"Cisco-IOS-XE-native:hostname"`
		}
		_ = json.Unmarshal(b, &doc)
		f.Hostname = doc.Hostname
	}
	return f, nil
}

func (x *iosXE) Backup(ctx context.Context) ([]byte, error) {
	return x.get(ctx, "/restconf/data/Cisco-IOS-XE-native:native")
}

func (x *iosXE) Images(context.Context) ([]Image, error) { return nil, nil }

func (x *iosXE) StartUpgrade(context.Context, string) (string, error) { return "", ErrManualUpgrade }

func (x *iosXE) PollUpgrade(ctx context.Context, job, version string) (string, bool, error) {
	f, err := x.Facts(ctx)
	if err != nil {
		return job, false, nil
	}
	return job, versionMatches(f.Version, version), nil
}

// versionMatches: the device's version is the target, allowing the device
// to print fewer segments (IOS-XE native "17.9" for 17.9.4a).
func versionMatches(have, want string) bool {
	return have == want || (have != "" && strings.HasPrefix(want, have+"."))
}
