package devicefacts

import (
	"net"
	"strings"
)

// iface is the part of a network interface primaryIP looks at.
type iface struct {
	Name  string
	Up    bool
	Loop  bool
	Addrs []net.IP
}

// primaryIP picks the device's primary local address from its interfaces:
// the first IPv4 address of an interface that is up, not a loopback and not
// an obvious virtual bridge, preferring private ranges (the address a
// colleague would look the machine up by) over public and link-local ones.
// Empty when there is none.
func primaryIP(ifs []iface) string {
	var private, public, linkLocal string
	for _, f := range ifs {
		if !f.Up || f.Loop || virtualIface(f.Name) {
			continue
		}
		for _, ip := range f.Addrs {
			v4 := ip.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsUnspecified() {
				continue
			}
			switch {
			case v4.IsLinkLocalUnicast():
				if linkLocal == "" {
					linkLocal = v4.String()
				}
			case v4.IsPrivate():
				if private == "" {
					private = v4.String()
				}
			default:
				if public == "" {
					public = v4.String()
				}
			}
		}
	}
	switch {
	case private != "":
		return private
	case public != "":
		return public
	}
	return linkLocal
}

// virtualIface reports interfaces that carry a container or VM bridge
// rather than the machine's own network.
func virtualIface(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "cni", "flannel", "lxc", "tun", "tap", "utun", "zt"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// localIP reads this machine's interfaces.
func localIP() string {
	sys, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var ifs []iface
	for _, s := range sys {
		f := iface{Name: s.Name, Up: s.Flags&net.FlagUp != 0, Loop: s.Flags&net.FlagLoopback != 0}
		addrs, err := s.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				f.Addrs = append(f.Addrs, n.IP)
			}
		}
		ifs = append(ifs, f)
	}
	return primaryIP(ifs)
}
