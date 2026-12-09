package appcontrol

import (
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Listening ports and connections, for server dependency mapping. Only a
// device the server tagged as a server is asked for them (the ops
// document's HostReport.Network). What is kept: the ports this machine
// listens on, and the remote address and port of each established
// connection it opened (to a port it does not itself listen on). Not kept:
// connections to it, byte counts, anything from the payload.

// sockRow is one parsed socket.
type sockRow struct {
	localIP    string
	localPort  int
	remoteIP   string
	remotePort int
	listen     bool
	estab      bool
}

// Summarise turns socket rows into listeners and outbound connections.
func summarise(rows []sockRow) ([]protocol.Listener, []protocol.Connection) {
	listening := map[int]bool{}
	var ls []protocol.Listener
	seenL := map[string]bool{}
	for _, r := range rows {
		if !r.listen {
			continue
		}
		listening[r.localPort] = true
		k := r.localIP + "|" + strconv.Itoa(r.localPort)
		if seenL[k] {
			continue
		}
		seenL[k] = true
		ls = append(ls, protocol.Listener{Port: r.localPort, Address: r.localIP})
	}
	seenC := map[string]bool{}
	var cs []protocol.Connection
	for _, r := range rows {
		if !r.estab || listening[r.localPort] {
			continue
		}
		ip := net.ParseIP(r.remoteIP)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		k := r.remoteIP + "|" + strconv.Itoa(r.remotePort)
		if seenC[k] {
			continue
		}
		seenC[k] = true
		cs = append(cs, protocol.Connection{RemoteIP: r.remoteIP, RemotePort: r.remotePort})
	}
	sort.Slice(ls, func(i, j int) bool { return ls[i].Port < ls[j].Port })
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].RemoteIP != cs[j].RemoteIP {
			return cs[i].RemoteIP < cs[j].RemoteIP
		}
		return cs[i].RemotePort < cs[j].RemotePort
	})
	if len(ls) > protocol.HostReportMaxListeners {
		ls = ls[:protocol.HostReportMaxListeners]
	}
	if len(cs) > protocol.HostReportMaxConnections {
		cs = cs[:protocol.HostReportMaxConnections]
	}
	return ls, cs
}

// ParseProcNetTCP reads /proc/net/tcp or /proc/net/tcp6.
func ParseProcNetTCP(content string) []sockRow {
	var out []sockRow
	for i, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 4 {
			continue
		}
		lip, lport, ok1 := procAddr(f[1])
		rip, rport, ok2 := procAddr(f[2])
		if !ok1 || !ok2 {
			continue
		}
		out = append(out, sockRow{localIP: lip, localPort: lport, remoteIP: rip, remotePort: rport,
			listen: f[3] == "0A", estab: f[3] == "01"})
	}
	return out
}

// procAddr decodes "0100007F:1F90": the address in host (little-endian)
// 32-bit words, the port in big-endian hex.
func procAddr(s string) (string, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", 0, false
	}
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return "", 0, false
	}
	ip := make(net.IP, len(b))
	for w := 0; w < len(b); w += 4 {
		ip[w], ip[w+1], ip[w+2], ip[w+3] = b[w+3], b[w+2], b[w+1], b[w]
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.String(), int(port), true
}

// ParseNetstat reads `netstat -ano -p tcp` (Windows) or `netstat -an -p tcp`
// (macOS) output.
func ParseNetstat(out string) []sockRow {
	var rows []sockRow
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		proto := strings.ToLower(f[0])
		if !strings.HasPrefix(proto, "tcp") {
			continue
		}
		// Windows: Proto Local Foreign State PID. macOS: Proto Recv-Q
		// Send-Q Local Foreign (state).
		local, remote, state := f[1], f[2], f[3]
		if len(f) >= 6 && !strings.Contains(f[1], ":") && !strings.Contains(f[1], ".") {
			local, remote, state = f[3], f[4], f[5]
		}
		lip, lport, ok1 := netstatAddr(local)
		rip, rport, ok2 := netstatAddr(remote)
		if !ok1 {
			continue
		}
		st := strings.ToUpper(state)
		rows = append(rows, sockRow{localIP: lip, localPort: lport, remoteIP: rip, remotePort: rport,
			listen: st == "LISTEN" || st == "LISTENING", estab: ok2 && st == "ESTABLISHED"})
	}
	return rows
}

// netstatAddr splits "10.0.0.5:443", "[::1]:443", "*:*" (Windows) or
// "10.0.0.5.443", "*.22" (macOS).
func netstatAddr(s string) (string, int, bool) {
	if h, p, err := net.SplitHostPort(s); err == nil {
		port, err := strconv.Atoi(p)
		if err != nil {
			return "", 0, false
		}
		return normHost(h), port, true
	}
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil {
		return "", 0, false
	}
	return normHost(s[:i]), port, true
}

func normHost(h string) string {
	h = strings.Trim(h, "[]")
	if h == "*" {
		return "0.0.0.0"
	}
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	return h
}
