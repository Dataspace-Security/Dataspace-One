package netscan

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// System is the real network.
func System() Network { return systemNet{} }

type systemNet struct{}

func (systemNet) Interfaces() ([]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipn.IP.To4()
			if ip4 == nil {
				continue
			}
			bits, _ := ipn.Mask.Size()
			addr, _ := netip.AddrFromSlice(ip4)
			out = append(out, netip.PrefixFrom(addr, bits))
		}
	}
	return out, nil
}

// echoID identifies this process's echo requests on a raw socket, where
// every ICMP reply to the machine arrives.
var (
	echoID  = randomID()
	echoSeq atomic.Uint32
)

func randomID() int {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint16(b[:]))
}

// Echo sends one echo request. The agent runs as root or SYSTEM, so a raw
// ICMP socket is the usual path; where that is refused, Linux and macOS
// offer unprivileged ICMP datagram sockets. Neither: ErrNoICMP.
func (systemNet) Echo(ctx context.Context, addr netip.Addr, timeout time.Duration) (bool, error) {
	network, listen := "ip4:icmp", "0.0.0.0"
	c, err := icmp.ListenPacket(network, listen)
	if err != nil && runtime.GOOS != "windows" {
		network = "udp4"
		c, err = icmp.ListenPacket(network, listen)
	}
	if err != nil {
		return false, ErrNoICMP
	}
	defer c.Close()
	seq := int(echoSeq.Add(1) & 0xffff)
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: echoID, Seq: seq, Data: []byte("dssone-discovery")}}
	b, err := msg.Marshal(nil)
	if err != nil {
		return false, err
	}
	var dst net.Addr = &net.IPAddr{IP: addr.AsSlice()}
	if network == "udp4" {
		dst = &net.UDPAddr{IP: addr.AsSlice()}
	}
	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)
	if _, err := c.WriteTo(b, dst); err != nil {
		return false, nil // unreachable from here: not an ICMP problem
	}
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return false, nil // the deadline
		}
		if !sameHost(from, addr) {
			continue
		}
		m, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); ok && (network == "udp4" || (e.ID == echoID && e.Seq == seq)) {
			return true, nil
		}
	}
}

func sameHost(from net.Addr, want netip.Addr) bool {
	var ip net.IP
	switch a := from.(type) {
	case *net.IPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	}
	got, ok := netip.AddrFromSlice(ip)
	return ok && got.Unmap() == want
}

func (systemNet) Dial(ctx context.Context, addr netip.Addr, port int, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (systemNet) Neighbors(ctx context.Context) (map[netip.Addr]string, error) {
	ns, err := collectors.NeighborTable(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[netip.Addr]string, len(ns))
	for _, n := range ns {
		a, err := netip.ParseAddr(n.IP)
		if err != nil {
			continue
		}
		hw, err := net.ParseMAC(n.MAC)
		if err != nil || len(hw) != 6 {
			continue
		}
		out[a] = hw.String()
	}
	return out, nil
}

func (systemNet) LookupAddr(ctx context.Context, addr netip.Addr) string {
	lctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(lctx, addr.String())
	if err != nil || len(names) == 0 {
		return ""
	}
	return names[0]
}
