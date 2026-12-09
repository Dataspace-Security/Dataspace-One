// Package discovery turns what other systems know about the estate -- a
// directory export, an MDM, cloud accounts, DHCP leases, what agents see on
// their network -- into one list of machines, so the console can say how many
// have no agent (PRD 33).
//
// It reads names and a few attributes (OS, address, department, location).
// It does not connect to the machines it finds, and it does not install
// anything on them: deploying the agent stays the administrator's decision,
// through the tools they already use.
package discovery

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"unicode/utf8"
)

// Asset is one machine as a source describes it.
type Asset struct {
	// SourceRef is the source's own id for the machine (a directory object
	// id, an instance id, a MAC); for a CSV row without one, the hostname.
	SourceRef  string `json:"source_ref"`
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	IPAddress  string `json:"ip_address"`
	MACAddress string `json:"mac_address"`
	Department string `json:"department"`
	Location   string `json:"location"`
}

// HostKey is the matching key for a hostname: the first label, lower case,
// so "FIN-LT-042.corp.example.com", "fin-lt-042" and "FIN-LT-042." are one
// machine -- as the directory, DHCP and the agent each spell it.
func HostKey(hostname string) string {
	h := strings.ToLower(strings.TrimSpace(hostname))
	h = strings.TrimSuffix(h, ".")
	if net.ParseIP(h) != nil {
		return "" // an address is not a name
	}
	if i := strings.IndexByte(h, '.'); i >= 0 {
		h = h[:i]
	}
	return h
}

// NormalizeMAC is a MAC as aa:bb:cc:dd:ee:ff, or "" when it is not one.
func NormalizeMAC(s string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 {
		return ""
	}
	return hw.String()
}

// Clean bounds and normalises an asset before it is stored, and reports
// whether it names a machine at all (a hostname, or failing that a MAC).
func Clean(a Asset) (Asset, bool) {
	cut := func(s string, n int) string {
		s = strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < ' ' || r == 0x7f {
				return -1
			}
			return r
		}, s))
		for len(s) > n {
			_, size := utf8.DecodeLastRuneInString(s)
			s = s[:len(s)-size]
		}
		return s
	}
	a.Hostname = cut(a.Hostname, 255)
	a.OS = cut(a.OS, 100)
	a.Department = cut(a.Department, 200)
	a.Location = cut(a.Location, 200)
	a.MACAddress = NormalizeMAC(a.MACAddress)
	if ip := net.ParseIP(strings.TrimSpace(a.IPAddress)); ip != nil {
		a.IPAddress = ip.String()
	} else {
		a.IPAddress = ""
	}
	a.SourceRef = cut(a.SourceRef, 300)
	if a.SourceRef == "" {
		switch {
		case HostKey(a.Hostname) != "":
			a.SourceRef = HostKey(a.Hostname)
		case a.MACAddress != "":
			a.SourceRef = a.MACAddress
		}
	}
	if HostKey(a.Hostname) == "" && a.MACAddress == "" {
		return a, false
	}
	return a, a.SourceRef != ""
}

// MaxImportRows bounds one import.
const MaxImportRows = 100000

// columns maps header names, as the common exports spell them, to fields.
// Get-ADComputer (Name, DNSHostName, OperatingSystem, IPv4Address,
// CanonicalName), SCCM (Name, Operating System, MAC Addresses), DHCP lease
// exports (Hostname, IP Address, MAC, ClientId) and a CMDB's own columns.
var columns = map[string]string{
	"hostname": "hostname", "host": "hostname", "name": "hostname", "computer": "hostname",
	"computername": "hostname", "dnshostname": "hostname", "devicename": "hostname", "netbiosname": "hostname",
	"os": "os", "operatingsystem": "os", "platform": "os",
	"ip": "ip", "ipaddress": "ip", "ipv4address": "ip", "address": "ip",
	"mac": "mac", "macaddress": "mac", "macaddresses": "mac", "clientid": "mac",
	"department": "department", "dept": "department", "ou": "department", "businessunit": "department",
	"location": "location", "site": "location", "office": "location", "city": "location",
	"id": "ref", "objectguid": "ref", "sid": "ref", "serial": "ref", "serialnumber": "ref", "assettag": "ref",
}

func headerKey(h string) string {
	h = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))
	return strings.NewReplacer(" ", "", "_", "", "-", "").Replace(h)
}

// ParseCSV reads an inventory export: a header row naming at least a
// hostname or MAC column, then one machine per row. Unknown columns are
// ignored. Rows that name no machine are skipped and counted.
func ParseCSV(r io.Reader) (assets []Asset, skipped int, err error) {
	body, err := io.ReadAll(io.LimitReader(r, 64<<20+1))
	if err != nil {
		return nil, 0, err
	}
	if len(body) > 64<<20 {
		return nil, 0, errors.New("discovery: the file is larger than 64 MB")
	}
	cr := csv.NewReader(bytes.NewReader(body))
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	if sniffSemicolon(body) {
		cr.Comma = ';'
	}
	header, err := cr.Read()
	if err != nil {
		return nil, 0, errors.New("discovery: the file has no header row")
	}
	field := make([]string, len(header))
	hasName := false
	for i, h := range header {
		field[i] = columns[headerKey(h)]
		if field[i] == "hostname" || field[i] == "mac" {
			hasName = true
		}
	}
	// DNSHostName beats Name when an AD export has both: it is the FQDN, and
	// the key is the same.
	if !hasName {
		return nil, 0, errors.New("discovery: no hostname or MAC column in the header (expected one of hostname, name, dnshostname, mac)")
	}
	for line := 2; ; line++ {
		rec, rerr := cr.Read()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, skipped, fmt.Errorf("discovery: line %d: %v", line, rerr)
		}
		var a Asset
		for i, v := range rec {
			if i >= len(field) {
				break
			}
			switch field[i] {
			case "hostname":
				if a.Hostname == "" || strings.Contains(v, ".") {
					a.Hostname = v
				}
			case "os":
				a.OS = v
			case "ip":
				if a.IPAddress == "" {
					a.IPAddress = firstOf(v)
				}
			case "mac":
				if a.MACAddress == "" {
					a.MACAddress = firstOf(v)
				}
			case "department":
				a.Department = v
			case "location":
				a.Location = v
			case "ref":
				a.SourceRef = v
			}
		}
		c, ok := Clean(a)
		if !ok {
			skipped++
			continue
		}
		assets = append(assets, c)
		if len(assets) > MaxImportRows {
			return nil, skipped, fmt.Errorf("discovery: more than %d machines in one import", MaxImportRows)
		}
	}
	return Dedupe(assets), skipped, nil
}

// firstOf takes the first of a multi-valued cell ("a, b" or "a;b" or "{a b}").
func firstOf(v string) string {
	v = strings.Trim(strings.TrimSpace(v), "{}")
	if i := strings.IndexAny(v, ",; "); i >= 0 {
		v = v[:i]
	}
	return v
}

func sniffSemicolon(body []byte) bool {
	line := body
	if i := bytes.IndexByte(body, '\n'); i >= 0 {
		line = body[:i]
	}
	return bytes.Count(line, []byte(";")) > bytes.Count(line, []byte(","))
}

// Dedupe keeps the last row for each SourceRef.
func Dedupe(in []Asset) []Asset {
	idx := make(map[string]int, len(in))
	out := make([]Asset, 0, len(in))
	for _, a := range in {
		if i, ok := idx[a.SourceRef]; ok {
			out[i] = a
			continue
		}
		idx[a.SourceRef] = len(out)
		out = append(out, a)
	}
	return out
}

// OSFamily groups an OS string for the coverage breakdown.
func OSFamily(os string) string {
	o := strings.ToLower(os)
	switch {
	case strings.Contains(o, "windows") && strings.Contains(o, "server"):
		return "Windows Server"
	case strings.Contains(o, "windows"):
		return "Windows"
	case strings.Contains(o, "darwin"), strings.Contains(o, "mac"):
		return "macOS"
	case strings.Contains(o, "linux"), strings.Contains(o, "ubuntu"), strings.Contains(o, "red hat"),
		strings.Contains(o, "rhel"), strings.Contains(o, "debian"), strings.Contains(o, "centos"),
		strings.Contains(o, "suse"), strings.Contains(o, "amazon"):
		return "Linux"
	case strings.Contains(o, "ios"), strings.Contains(o, "ipados"), strings.Contains(o, "android"):
		return "Mobile"
	case o == "":
		return "Unknown"
	}
	return "Other"
}
