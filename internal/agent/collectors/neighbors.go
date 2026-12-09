package collectors

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Neighbors reads what this machine's operating system already knows of its
// local network -- the IPv4 ARP table -- and names each address by reverse
// DNS where one answers quickly. Passive: nothing is sent to the neighbours
// themselves, so it cannot trip an intrusion sensor or be mistaken for a
// scan (PRD 33, network discovery from a designated agent).
func Neighbors(ctx context.Context) ([]protocol.Neighbor, error) {
	out, err := NeighborTable(ctx)
	if err != nil {
		return nil, err
	}
	nameNeighbors(ctx, out)
	return out, nil
}

// NeighborTable is the operating system's IPv4 neighbour table, unnamed: the
// active scanner (internal/agent/netscan) reads it after its sweep, when
// every address it probed has been ARP-resolved, and names only what it keeps.
func NeighborTable(ctx context.Context) ([]protocol.Neighbor, error) {
	var out []protocol.Neighbor
	switch runtime.GOOS {
	case "linux":
		f, err := os.Open("/proc/net/arp")
		if err != nil {
			return nil, err
		}
		defer f.Close()
		out = ParseProcNetARP(f)
	case "windows":
		raw, err := commandOutput(ctx, "arp", "-a")
		if err != nil {
			return nil, err
		}
		out = ParseWindowsARP(raw)
	case "darwin", "freebsd":
		raw, err := commandOutput(ctx, "arp", "-an")
		if err != nil {
			return nil, err
		}
		out = ParseBSDARP(raw)
	}
	return out, nil
}

func commandOutput(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).Output() // #nosec G204 -- fixed neighbour-table commands
	return string(b), err
}

// ParseProcNetARP reads Linux's /proc/net/arp: complete entries (flags 0x2).
func ParseProcNetARP(r interface{ Read([]byte) (int, error) }) []protocol.Neighbor {
	var out []protocol.Neighbor
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue // header
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[2] == "0x0" {
			continue
		}
		out = append(out, protocol.Neighbor{IP: f[0], MAC: f[3]})
	}
	return out
}

var windowsARPLine = regexp.MustCompile(`^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(dynamic|static)`)

// ParseWindowsARP reads `arp -a` on Windows.
func ParseWindowsARP(raw string) []protocol.Neighbor {
	var out []protocol.Neighbor
	for _, line := range strings.Split(raw, "\n") {
		if m := windowsARPLine.FindStringSubmatch(line); m != nil {
			out = append(out, protocol.Neighbor{IP: m[1], MAC: m[2]})
		}
	}
	return out
}

var bsdARPLine = regexp.MustCompile(`\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+) `)

// ParseBSDARP reads `arp -an` on macOS and the BSDs; "(incomplete)" entries
// have no MAC and are skipped.
func ParseBSDARP(raw string) []protocol.Neighbor {
	var out []protocol.Neighbor
	for _, line := range strings.Split(raw, "\n") {
		if m := bsdARPLine.FindStringSubmatch(line); m != nil {
			out = append(out, protocol.Neighbor{IP: m[1], MAC: padMAC(m[2])})
		}
	}
	return out
}

// padMAC turns macOS's "a:b:c:d:e:f" into "0a:0b:...".
func padMAC(m string) string {
	parts := strings.Split(m, ":")
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.Join(parts, ":")
}

// maxNamed bounds the reverse lookups one read makes.
const maxNamed = 256

// nameNeighbors fills Hostname by reverse DNS, a second each, in order, for
// at most maxNamed entries: a slow resolver costs a slow report, never a
// stuck agent.
func nameNeighbors(ctx context.Context, ns []protocol.Neighbor) {
	for i := range ns {
		if i >= maxNamed || ctx.Err() != nil {
			return
		}
		lctx, cancel := context.WithTimeout(ctx, time.Second)
		names, err := net.DefaultResolver.LookupAddr(lctx, ns[i].IP)
		cancel()
		if err == nil && len(names) > 0 {
			ns[i].Hostname = strings.TrimSuffix(names[0], ".")
		}
	}
}
