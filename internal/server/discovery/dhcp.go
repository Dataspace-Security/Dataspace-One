package discovery

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"
)

// DHCP lease files (PRD 33). The DHCP server knows every machine that asked
// for an address, agent or not, which makes its leases the cheapest complete
// list a network has. Three shapes are read, whichever is uploaded:
//
//   - ISC dhcpd's leases file (/var/lib/dhcp/dhcpd.leases): "lease <ip> {
//     ... }" blocks, the last block for an address being the current one;
//   - Windows DHCP Server's Export-DhcpServer -Leases XML;
//   - a CSV (Get-DhcpServerv4Lease | Export-Csv), through ParseCSV.
//
// Only active leases count: a free, expired or abandoned lease is a machine
// that was here, not one that is.

// MaxDHCPBytes bounds an upload.
const MaxDHCPBytes = 64 << 20

// DHCP formats ParseDHCP recognises.
const (
	DHCPFormatISC     = "isc"
	DHCPFormatWindows = "windows"
	DHCPFormatCSV     = "csv"
)

// ParseDHCP reads a lease file in any of the three shapes and says which it
// was. Leases naming no machine (no hostname and no MAC) are skipped and
// counted.
func ParseDHCP(r io.Reader) (assets []Asset, skipped int, format string, err error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxDHCPBytes+1))
	if err != nil {
		return nil, 0, "", err
	}
	if len(body) > MaxDHCPBytes {
		return nil, 0, "", errors.New("discovery: the file is larger than 64 MB")
	}
	body = toUTF8(body)
	trimmed := bytes.TrimSpace(body)
	switch {
	case bytes.HasPrefix(trimmed, []byte("<")):
		a, s, err := ParseWindowsDHCPExport(bytes.NewReader(body))
		return a, s, DHCPFormatWindows, err
	case looksISC(trimmed):
		a, s, err := ParseISCLeases(bytes.NewReader(body))
		return a, s, DHCPFormatISC, err
	default:
		a, s, err := ParseCSV(bytes.NewReader(body))
		return a, s, DHCPFormatCSV, err
	}
}

// toUTF8 turns a UTF-16 file (PowerShell's default for some exports) into
// UTF-8, and drops a UTF-8 byte-order mark.
func toUTF8(b []byte) []byte {
	if len(b) >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF)) {
		le := b[0] == 0xFF
		b = b[2:]
		u := make([]uint16, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			if le {
				u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
			} else {
				u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
			}
		}
		return []byte(string(utf16.Decode(u)))
	}
	return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
}

func looksISC(b []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for i := 0; sc.Scan() && i < 200; i++ {
		l := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(l, "lease ") && strings.HasSuffix(l, "{") {
			return true
		}
	}
	return false
}

// ParseISCLeases reads ISC dhcpd's leases file. dhcpd appends a new block
// whenever a lease changes, so the last block for an address wins.
func ParseISCLeases(r io.Reader) ([]Asset, int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	type lease struct {
		ip, mac, host, state string
	}
	latest := map[string]lease{}
	var order []string
	var cur *lease
	line := 0
	for sc.Scan() {
		line++
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if cur == nil {
			if strings.HasPrefix(l, "lease ") && strings.HasSuffix(l, "{") {
				ip := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(l, "lease "), "{"))
				cur = &lease{ip: ip}
			}
			continue // server-duid, authoring-byte-order, failover blocks
		}
		if l == "}" {
			if _, ok := latest[cur.ip]; !ok {
				order = append(order, cur.ip)
			}
			latest[cur.ip] = *cur
			cur = nil
			continue
		}
		// A statement ends at its semicolon; anything after is a comment.
		stmt := l
		if i := strings.IndexByte(l, ';'); i >= 0 {
			stmt = l[:i]
		}
		switch {
		case strings.HasPrefix(stmt, "hardware ethernet "):
			cur.mac = strings.TrimSpace(strings.TrimPrefix(stmt, "hardware ethernet "))
		case strings.HasPrefix(stmt, "client-hostname "):
			cur.host = strings.Trim(strings.TrimSpace(strings.TrimPrefix(stmt, "client-hostname ")), `"`)
		case strings.HasPrefix(stmt, "binding state "):
			cur.state = strings.TrimSpace(strings.TrimPrefix(stmt, "binding state "))
		}
		if len(order) > MaxImportRows {
			return nil, 0, fmt.Errorf("discovery: more than %d leases in one file", MaxImportRows)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, fmt.Errorf("discovery: line %d: %v", line, err)
	}
	var out []Asset
	skipped := 0
	for _, ip := range order {
		l := latest[ip]
		// Old dhcpd versions write no binding state; a lease block then is
		// a lease in force.
		if l.state != "" && l.state != "active" {
			skipped++
			continue
		}
		a, ok := Clean(Asset{SourceRef: NormalizeMAC(l.mac), Hostname: l.host, IPAddress: l.ip, MACAddress: l.mac})
		if !ok {
			skipped++
			continue
		}
		out = append(out, a)
	}
	return Dedupe(out), skipped, nil
}

// windowsLease is one <Lease> of Export-DhcpServer's XML.
type windowsLease struct {
	IPAddress    string `xml:"IPAddress"`
	ClientID     string `xml:"ClientId"`
	HostName     string `xml:"HostName"`
	AddressState string `xml:"AddressState"`
}

// ParseWindowsDHCPExport reads Export-DhcpServer -Leases XML. Only the
// <Lease> elements matter, wherever they sit (IPv4 scopes; IPv6 leases have
// a DUID, not a MAC, and are read by name alone).
func ParseWindowsDHCPExport(r io.Reader) ([]Asset, int, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = false
	// The export declares UTF-16 or UTF-8; the bytes are UTF-8 by now.
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var out []Asset
	skipped, leases := 0, 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, skipped, errors.New("discovery: the file is not a readable Export-DhcpServer XML")
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Lease" {
			continue
		}
		var l windowsLease
		if err := dec.DecodeElement(&l, &se); err != nil {
			return nil, skipped, errors.New("discovery: a lease in the file is not readable")
		}
		leases++
		if leases > MaxImportRows {
			return nil, skipped, fmt.Errorf("discovery: more than %d leases in one file", MaxImportRows)
		}
		// Active, and the reservation states a machine holding one is in.
		if s := strings.ToLower(strings.TrimSpace(l.AddressState)); s != "" && !strings.HasPrefix(s, "active") &&
			!strings.HasPrefix(s, "activereservation") {
			skipped++
			continue
		}
		mac := NormalizeMAC(l.ClientID)
		a, ok := Clean(Asset{SourceRef: mac, Hostname: l.HostName, IPAddress: l.IPAddress, MACAddress: mac})
		if !ok {
			skipped++
			continue
		}
		out = append(out, a)
	}
	if leases == 0 {
		return nil, 0, errors.New("discovery: no <Lease> elements in the file (export with Export-DhcpServer -Leases)")
	}
	return Dedupe(out), skipped, nil
}
