package protocol

import (
	"net/netip"
	"time"
)

// Active network discovery (PRD 33). The passive observer (NeighborReport)
// only reports what the operating system already knows; an active scan sends
// packets, so it is held to stricter rules than anything else the agent does
// on the network:
//
//   - it is a capability (CapabilityNetworkScan) the workspace owner switches
//     on, AND the device must be designated a scanner by an administrator.
//     Both facts reach the device only in its signed ops document: without
//     OpsSettings.NetworkScan in a document that verifies under the pinned
//     tenant key, nothing is sent;
//   - it only scans subnets an interface of the device is on, only private
//     ranges (RFC 1918 and 100.64.0.0/10), and never more than
//     NetworkScanMaxAddresses (one /22) per run, whatever the interfaces say;
//   - every probe is rate-limited (NetworkScanSettings.RatePerSecond, capped
//     at NetworkScanMaxRate) and the TCP probe is a connect to a handful of
//     management ports, closed as soon as it answers -- nothing is sent over
//     the connection.

// CapabilityNetworkScan is the workspace switch for active network scans.
const CapabilityNetworkScan = "network_scan"

// NetworkScanPath is where a scanner posts a run's result (POST NetworkScanReport).
const NetworkScanPath = "/api/agent/v1/network-scan"

// Network scan limits, shared by the agent (which enforces them) and the
// server (which refuses a report that breaks them).
const (
	// NetworkScanMaxPrefix is the widest subnet scanned: a /22. A device on a
	// wider network scans the /22 around its own address.
	NetworkScanMaxPrefix = 22
	// NetworkScanMaxAddresses bounds one run across every subnet: a /22.
	NetworkScanMaxAddresses = 1024
	// NetworkScanMaxRate is the most probes per second the server will ask for.
	NetworkScanMaxRate = 50
	// NetworkScanDefaultRate is the rate when the owner chose none.
	NetworkScanDefaultRate = 10
	// NetworkScanMinIntervalHours and NetworkScanMaxIntervalHours bound how
	// often a scanner runs.
	NetworkScanMinIntervalHours     = 6
	NetworkScanMaxIntervalHours     = 24 * 30
	NetworkScanDefaultIntervalHours = 24
)

// NetworkScanPorts are the management ports the light TCP probe tries: SSH,
// RPC and SMB (Windows), RDP, WinRM, and AFP (macOS file sharing). An open
// one says a machine is there and hints at its OS; nothing is sent over it.
var NetworkScanPorts = []int{22, 135, 445, 548, 3389, 5985}

// NetworkScanSettings is a designated scanner's assignment, inside the signed
// ops document. Nil there: this device does not scan.
type NetworkScanSettings struct {
	IntervalHours int `json:"interval_hours"`
	RatePerSecond int `json:"rate_per_second"`
	// Ports is what the TCP probe tries; a port outside NetworkScanPorts is
	// ignored by the agent.
	Ports []int `json:"ports"`
}

// ScannedHost is one address that answered: to an echo request, a TCP probe,
// or an ARP request (it is in the neighbour table after the sweep).
type ScannedHost struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	// OpenPorts are the NetworkScanPorts that accepted a connection.
	OpenPorts []int `json:"open_ports,omitempty"`
	// Echo: it answered an ICMP echo request.
	Echo bool `json:"echo,omitempty"`
}

// NetworkScanReport is one run's result.
type NetworkScanReport struct {
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	// Subnets are the CIDR blocks scanned, each at most a /22.
	Subnets []string `json:"subnets"`
	// Probed is how many addresses were tried.
	Probed int           `json:"probed"`
	Hosts  []ScannedHost `json:"hosts"`
	// ICMP says whether echo requests could be sent (they need privileges
	// some platforms withhold); without them only the TCP probe and the
	// neighbour table find machines.
	ICMP bool `json:"icmp"`
	// Error is why the run stopped early, if it did.
	Error string `json:"error,omitempty"`
}

// ScanAllowedPrefix reports whether p may be scanned at all: IPv4, private
// (RFC 1918 or 100.64.0.0/10 carrier-grade NAT), and no wider than a /22.
// Agent and server both apply it.
func ScanAllowedPrefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() < NetworkScanMaxPrefix || p.Bits() > 32 {
		return false
	}
	return PrivateIPv4(p.Addr())
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// PrivateIPv4 is an RFC 1918 or carrier-grade NAT address.
func PrivateIPv4(a netip.Addr) bool {
	return a.Is4() && (a.IsPrivate() || cgnat.Contains(a))
}

// PrefixSize is how many addresses an IPv4 prefix holds.
func PrefixSize(p netip.Prefix) int {
	if !p.Addr().Is4() || p.Bits() < 0 || p.Bits() > 32 {
		return 0
	}
	return 1 << (32 - p.Bits())
}
