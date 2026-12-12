package infrapatch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

// Target kinds.
const (
	KindFortiGate = "fortigate"
	KindPANOS     = "panos"
	KindIOSXE     = "iosxe"
	KindSSH       = "ssh"
	KindVCenter   = "vcenter"
	KindProxmox   = "proxmox"
)

func productForKind(kind string) string {
	switch kind {
	case KindFortiGate:
		return "fortios"
	case KindPANOS:
		return "panos"
	case KindIOSXE:
		return "iosxe"
	case KindVCenter:
		return "esxi"
	case KindProxmox:
		return "proxmox-ve"
	}
	return "network-other"
}

// DeviceFacts is what a version read finds.
type DeviceFacts struct {
	Version  string `json:"version"`
	Model    string `json:"model"`
	Serial   string `json:"serial"`
	Hostname string `json:"hostname"`
}

// Image is a firmware or software version the vendor offers the device.
type Image struct {
	Version string `json:"version"`
	// ID is the vendor's handle for it (FortiGuard image id); "" when the
	// version itself is the handle.
	ID         string `json:"id,omitempty"`
	Downloaded bool   `json:"downloaded,omitempty"`
}

// NetworkDriver is one network device's vendor API.
type NetworkDriver interface {
	Facts(ctx context.Context) (DeviceFacts, error)
	// Backup returns the running configuration as the vendor exports it.
	Backup(ctx context.Context) ([]byte, error)
	// Images lists versions the vendor offers (empty when it cannot say).
	Images(ctx context.Context) ([]Image, error)
	// StartUpgrade begins installing version. It returns a job reference to
	// poll, or ErrManualUpgrade when the vendor has no API path we trust.
	StartUpgrade(ctx context.Context, version string) (job string, err error)
	// PollUpgrade advances a job: it may start the vendor's next phase
	// (download, install, restart) and return its reference as next. done
	// means the device reports version.
	PollUpgrade(ctx context.Context, job, version string) (next string, done bool, err error)
}

// HypervisorHost is an ESXi host or Proxmox node as the manager reports it.
type HypervisorHost struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Cluster string `json:"cluster,omitempty"`
	Version string `json:"version"`
	State   string `json:"state,omitempty"`
	// Updates is how many package updates the node's repositories offer
	// (Proxmox).
	Updates int `json:"updates,omitempty"`
}

// HypervisorCluster is a vCenter cluster.
type HypervisorCluster struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	DRSEnabled bool   `json:"drs_enabled"`
	HAEnabled  bool   `json:"ha_enabled"`
}

// VCenterAPI is the slice of vCenter REST that hypervisor patching uses.
type VCenterAPI interface {
	Clusters(ctx context.Context) ([]HypervisorCluster, error)
	Hosts(ctx context.Context) ([]HypervisorHost, error)
	// Compliance is the cluster's vLCM image compliance: COMPLIANT,
	// NON_COMPLIANT, INCOMPATIBLE or UNAVAILABLE.
	Compliance(ctx context.Context, cluster string) (string, error)
	// Check runs vLCM's pre-remediation checks; Apply remediates the
	// cluster (vLCM puts each host in maintenance mode, DRS evacuates it,
	// one host at a time). Both return a task id.
	Check(ctx context.Context, cluster string) (string, error)
	Apply(ctx context.Context, cluster string) (string, error)
	// Task is a task's status: done, and an error when it failed.
	Task(ctx context.Context, task string) (done bool, err error)
}

// ProxmoxAPI is the slice of the Proxmox VE API hypervisor patching uses.
type ProxmoxAPI interface {
	Nodes(ctx context.Context) ([]HypervisorHost, error)
	// Guests lists running VMs (qemu) and containers (lxc) on node.
	Guests(ctx context.Context, node string) (vms []int, containers []int, err error)
	// Migrate live-migrates one VM to target; returns the task UPID.
	Migrate(ctx context.Context, node string, vmid int, target string) (string, error)
	// Task is a task's status on node.
	Task(ctx context.Context, node, upid string) (done bool, err error)
}

// DriverFactory opens drivers for a stored target with its opened secret.
type DriverFactory interface {
	Network(t Target, secret []byte) (NetworkDriver, error)
	VCenter(t Target, secret []byte) (VCenterAPI, error)
	Proxmox(t Target, secret []byte) (ProxmoxAPI, error)
}

type realDrivers struct{ reach siem.Reach }

func (d realDrivers) Network(t Target, secret []byte) (NetworkDriver, error) {
	switch t.Kind {
	case KindFortiGate:
		c, err := newVendorClient(d.reach, t)
		if err != nil {
			return nil, err
		}
		return &fortiGate{c: c, token: string(secret)}, nil
	case KindPANOS:
		c, err := newVendorClient(d.reach, t)
		if err != nil {
			return nil, err
		}
		return &panOS{c: c, key: string(secret)}, nil
	case KindIOSXE:
		c, err := newVendorClient(d.reach, t)
		if err != nil {
			return nil, err
		}
		return &iosXE{c: c, user: t.Config.Username, pass: string(secret)}, nil
	case KindSSH:
		return newSSHDevice(d.reach, t, secret)
	}
	return nil, errf(ErrInvalid, "%s is not a network device", t.Kind)
}

func (d realDrivers) VCenter(t Target, secret []byte) (VCenterAPI, error) {
	c, err := newVendorClient(d.reach, t)
	if err != nil {
		return nil, err
	}
	return &vCenter{c: c, user: t.Config.Username, pass: string(secret)}, nil
}

func (d realDrivers) Proxmox(t Target, secret []byte) (ProxmoxAPI, error) {
	c, err := newVendorClient(d.reach, t)
	if err != nil {
		return nil, err
	}
	return &proxmox{c: c, tokenID: t.Config.Username, secret: string(secret)}, nil
}

// vendorClient is HTTPS to one device: dialled through the address policy,
// and verified either by the system roots or by the certificate pinned on
// the target (a device's own self-signed certificate). Never unverified.
type vendorClient struct {
	base string
	http *http.Client
}

// MaxResponse bounds anything read from a device (a configuration export
// is the largest).
const MaxResponse = 32 << 20

func newVendorClient(reach siem.Reach, t Target) (*vendorClient, error) {
	host := t.Address
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}
	if !strings.HasPrefix(host, "https://") {
		return nil, errf(ErrInvalid, "vendor APIs are reached over https only")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if t.caPEM != "" {
		// The connected tool's own CA (an internal certificate authority):
		// the chain is verified against it rather than the system roots.
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(t.caPEM)) {
			return nil, errf(ErrInvalid, "the connected tool's CA certificate is not PEM")
		}
		tlsCfg.RootCAs = pool
	}
	if pin := strings.ToLower(strings.ReplaceAll(t.Config.TLSPinSHA256, ":", "")); pin != "" {
		// The pin replaces chain verification: the device presents exactly
		// the certificate an administrator recorded.
		// A resumed session would skip VerifyPeerCertificate, so none is kept.
		tlsCfg.SessionTicketsDisabled = true
		tlsCfg.ClientSessionCache = nil
		tlsCfg.InsecureSkipVerify = true // #nosec G402 -- replaced by the pin check below
		tlsCfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate presented")
			}
			sum := sha256.Sum256(raw[0])
			if hex.EncodeToString(sum[:]) != pin {
				return errors.New("the device's certificate does not match the pinned one")
			}
			return nil
		}
	}
	dialer := reach.Dialer(15 * time.Second)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 15 * time.Second,
		Proxy:               nil,
	}
	return &vendorClient{base: strings.TrimRight(host, "/"), http: &http.Client{
		Transport: tr, Timeout: 90 * time.Second,
		// A device API that redirects is not followed: credentials go to
		// the address an administrator registered and nowhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// do sends one request and returns the body of a 2xx answer.
func (c *vendorClient) do(ctx context.Context, method, path string, body []byte, hdr map[string]string) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%w: %s %s answered %d", ErrUnavailable, method, path, resp.StatusCode)
	}
	return b, nil
}

// Recovery is a declared recovery method: what to do, step by step, and
// what it cannot do. Automated is true only where DSS One itself can run
// it as a further approved change.
type Recovery struct {
	Method      string   `json:"method"`
	Steps       []string `json:"steps,omitempty"`
	Limitations string   `json:"limitations"`
	Automated   bool     `json:"automated"`
}

// VendorRecovery is what each vendor supports for going back, offered as
// the starting point of a change's declared recovery. Nothing here claims a
// universal rollback: each says what it cannot undo.
func VendorRecovery(kind string) Recovery {
	switch kind {
	case KindFortiGate:
		return Recovery{Method: "Boot the alternate firmware partition, then restore the pre-change configuration backup",
			Steps: []string{
				"From the CLI: execute set-next-reboot secondary (the partition holding the previous image), then execute reboot.",
				"If the configuration did not survive the downgrade, restore the backup DSS One took before the upgrade (System > Configuration > Restore).",
			},
			Limitations: "Only if the alternate partition still holds the previous image (a disk format or a second upgrade overwrites it). A configuration converted by the new firmware may not load on the old one: restore the backup."}
	case KindPANOS:
		return Recovery{Method: "Install the previously installed PAN-OS version (kept on the device) and restart",
			Steps: []string{
				"Device > Software: install the previous version, which PAN-OS keeps on the device, and restart.",
				"PAN-OS loads the configuration saved for that version; restore the pre-change backup if it is not the intended one.",
			},
			Limitations: "A skipped major version cannot be gone back across in one step. HA pairs must be downgraded peer by peer.",
			Automated:   true}
	case KindIOSXE:
		return Recovery{Method: "Roll back the install (install mode) or boot the previous image (bundle mode)",
			Steps: []string{
				"Install mode before commit: install rollback to committed (or install abort).",
				"After commit: install rollback to id <n> using a rollback point from show install rollback.",
				"Bundle mode: point boot system at the previous .bin still in flash and reload.",
			},
			Limitations: "Needs the previous image still in flash and console access if the device does not come back."}
	case KindSSH:
		return Recovery{Method: "Vendor-specific: declare it on the change",
			Limitations: "DSS One does not know this vendor's recovery; it only reads the version and backs up the configuration."}
	case KindVCenter:
		return Recovery{Method: "Boot the previous ESXi image from the alternate boot bank, host by host",
			Steps: []string{
				"At the host's console during boot press Shift+R and choose the previous build (the alternate boot bank).",
				"Exit maintenance mode once the host is back and healthy.",
			},
			Limitations: "Out-of-band console access per host. vLCM cannot remediate a cluster to an older image. The alternate boot bank holds only the one previous build."}
	case KindProxmox:
		return Recovery{Method: "Boot the previous kernel; reinstall earlier package versions where the repository still offers them",
			Steps: []string{
				"Pick the previous kernel in the boot menu or with proxmox-boot-tool kernel pin.",
				"apt install <package>=<previous version> for a package that misbehaves, if still in the repository.",
			},
			Limitations: "A major Proxmox VE upgrade cannot be downgraded. Migrated VMs stay where they were moved until moved back."}
	}
	return Recovery{}
}

// manualUpgradeSteps is the guided workflow for a vendor without a safe
// upgrade API.
func manualUpgradeSteps(kind, version string) []string {
	switch kind {
	case KindIOSXE:
		return []string{
			"Download the IOS-XE " + version + " image from Cisco Software Central and check its published SHA-512.",
			"Copy it to flash: (copy https: or scp: flash:), then verify /sha512 flash:<image> matches.",
			"Install mode: install add file flash:<image> activate commit (the switch reloads). Bundle mode: set boot system to the new .bin, write memory, reload.",
			"Confirm show version reports " + version + "; DSS One reads it back before going on.",
		}
	}
	return []string{
		"Download the " + version + " image from the vendor's support site and check the vendor's published hash.",
		"Install it following the vendor's upgrade guide for this model.",
		"Confirm the device reports " + version + "; DSS One reads it back before going on.",
	}
}
