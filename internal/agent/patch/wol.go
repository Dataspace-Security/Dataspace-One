package agent

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Wake-on-LAN (PRD 35). The server asks an awake agent on the same IPv4
// network as a sleeping machine to broadcast the magic packet there. The
// packet is 6 bytes of 0xFF and the target's hardware address 16 times, sent
// by UDP to the network's directed broadcast address (port 9, "discard").
//
// What this agent checks before it sends anything:
//   - the broadcast address is the directed broadcast of one of this
//     machine's own IPv4 networks, so a command cannot make it send packets
//     to another network or a unicast host;
//   - at most protocol.MaxWakeMACs addresses, each a real 48-bit address;
//   - only port 7 or 9 (the two the standard uses).
//
// The server only ever names addresses that the workspace's own devices
// reported, so the agent is never a tool for waking someone else's machines.

// MagicPacket builds the packet for one hardware address.
func MagicPacket(mac string) ([]byte, error) {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return nil, fmt.Errorf("not a 48-bit hardware address: %q", mac)
	}
	pkt := bytes.Repeat([]byte{0xFF}, 6)
	for range 16 {
		pkt = append(pkt, hw...)
	}
	return pkt, nil
}

// WakeSender sends one UDP datagram to addr ("ip:port").
type WakeSender func(addr string, payload []byte) error

// systemNICs lists this machine's interfaces with a hardware address and
// their IPv4 networks.
func systemNICs() []protocol.PatchNIC {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []protocol.PatchNIC
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) != 6 {
			continue
		}
		addrs, _ := ifc.Addrs()
		cidr := ""
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLinkLocalUnicast() {
				cidr = ipn.String()
				break
			}
		}
		out = append(out, protocol.PatchNIC{MAC: ifc.HardwareAddr.String(), CIDR: cidr})
		if len(out) == 16 {
			break
		}
	}
	return out
}

func (m *Manager) nics() []protocol.PatchNIC {
	if m.opt.NICs != nil {
		return m.opt.NICs()
	}
	return systemNICs()
}

// SendWake validates the server's request against this machine's own
// networks and sends the packets. It returns how many it sent.
func SendWake(p protocol.WakeOnLANPayload, own []protocol.PatchNIC, send WakeSender) (int, error) {
	if len(p.MACs) == 0 || len(p.MACs) > protocol.MaxWakeMACs {
		return 0, fmt.Errorf("a wake names 1 to %d addresses", protocol.MaxWakeMACs)
	}
	port := p.Port
	if port == 0 {
		port = 9
	}
	if port != 7 && port != 9 {
		return 0, errors.New("a wake is sent to port 7 or 9 only")
	}
	ok := false
	for _, n := range own {
		if b, err := protocol.DirectedBroadcast(n.CIDR); err == nil && b == p.Broadcast {
			ok = true
			break
		}
	}
	if !ok {
		return 0, fmt.Errorf("%s is not the broadcast address of a network this device is on", p.Broadcast)
	}
	pkts := make([][]byte, 0, len(p.MACs))
	for _, mac := range p.MACs {
		pkt, err := MagicPacket(mac)
		if err != nil {
			return 0, err
		}
		pkts = append(pkts, pkt)
	}
	addr := net.JoinHostPort(p.Broadcast, strconv.Itoa(port))
	sent := 0
	for _, pkt := range pkts {
		// Three times: a magic packet is one unacknowledged datagram.
		for range 3 {
			if err := send(addr, pkt); err != nil {
				return sent, err
			}
		}
		sent++
	}
	return sent, nil
}

// UDPWakeSender sends with a broadcast-enabled UDP socket.
func UDPWakeSender(addr string, payload []byte) error {
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp4", nil, ua)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := enableBroadcast(conn); err != nil {
		return err
	}
	_, err = conn.Write(payload)
	return err
}

// SystemNICs is systemNICs for the agent glue.
func SystemNICs() []protocol.PatchNIC { return systemNICs() }
