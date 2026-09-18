package siem

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Reach decides which addresses a destination may connect to.
//
// The split is not an oversight. In the multi-tenant service a tenant
// administrator's webhook URL is attacker-controlled input to *our*
// infrastructure: a URL pointing at 169.254.169.254 reads the cloud instance
// metadata service, and one pointing at 10.x reaches whatever else we run.
// In the customer-hosted edition the SIEM is legitimately on a private network
// -- that is where every bank's SOC lives -- and refusing private addresses
// there would make the feature unusable.
//
// So the policy follows the deployment, and the deployment is already a flag
// (-tenancy multi|single).
type Reach int

const (
	// ReachPublic allows only globally routable addresses. The multi-tenant
	// default.
	ReachPublic Reach = iota
	// ReachPrivate additionally allows RFC 1918 and unique-local addresses, for
	// the customer-hosted edition.
	ReachPrivate
)

func ReachFor(tenancy string) Reach {
	if tenancy == "single" {
		return ReachPrivate
	}
	return ReachPublic
}

// Blocked reports why an address may not be used, or nil.
//
// Link-local, multicast, and the unspecified address are refused under both
// policies: 169.254.169.254 is a cloud-credential oracle wherever it appears,
// and none of the rest is a SIEM.
//
// Loopback is refused only on the multi-tenant policy. There it means "some
// other service in our own deployment", reachable by anyone who can type a URL
// into a settings page. In the customer-hosted edition the whole deployment is
// the customer's, the administrator configuring the webhook already owns the
// machine, and a collector running as a sidecar on the same host is an ordinary
// topology -- refusing it would be security theatre against the person the
// software belongs to.
func (r Reach) Blocked(ip netip.Addr) error {
	switch {
	case !ip.IsValid():
		return fmt.Errorf("siem: not an IP address")
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		// Covers 169.254.0.0/16, and therefore the metadata service.
		return fmt.Errorf("siem: %s is link-local", ip)
	case ip.IsUnspecified():
		return fmt.Errorf("siem: %s is the unspecified address", ip)
	case ip.IsMulticast():
		return fmt.Errorf("siem: %s is multicast", ip)
	case ip.IsInterfaceLocalMulticast():
		return fmt.Errorf("siem: %s is interface-local", ip)
	case ip.IsLoopback() && r == ReachPublic:
		return fmt.Errorf("siem: %s is a loopback address", ip)
	}

	// IPv4-mapped IPv6 (::ffff:10.0.0.1) is the classic way past a naive
	// check: it is not private by the IPv6 rules and is entirely private once
	// unwrapped.
	if ip.Is4In6() {
		ip = ip.Unmap()
	}

	if r == ReachPrivate {
		return nil
	}
	if ip.IsPrivate() {
		return fmt.Errorf("siem: %s is a private address, which this deployment does not allow", ip)
	}
	// Reserved ranges Go does not classify: carrier-grade NAT, and the
	// documentation and benchmark blocks that sometimes route inside a network.
	if ip.Is4() {
		b := ip.As4()
		switch {
		case b[0] == 100 && b[1] >= 64 && b[1] <= 127:
			return fmt.Errorf("siem: %s is carrier-grade NAT space", ip)
		case b[0] == 192 && b[1] == 0 && b[2] == 0:
			return fmt.Errorf("siem: %s is IETF protocol assignment space", ip)
		case b[0] >= 240:
			return fmt.Errorf("siem: %s is reserved", ip)
		}
	}
	return nil
}

// Dialer returns a net.Dialer whose control hook rejects a blocked address.
//
// Checked in Control, not before the dial. Resolving the host first and
// connecting second is a DNS rebinding hole: the name resolves to a public
// address for the check and to 127.0.0.1 a millisecond later for the
// connection. Control runs after the address is chosen and before the socket
// connects, on the address actually being used, which is the only point where
// the check cannot be raced.
func (r Reach) Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("siem: unparseable address %q", address)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("siem: %q is not an IP address", host)
			}
			return r.Blocked(ip)
		},
	}
}

// DialContext is the hook an http.Transport wants.
func (r Reach) DialContext(timeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	d := r.Dialer(timeout)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Only TCP. A destination URL is not a way to make the control plane
		// speak arbitrary protocols to arbitrary ports.
		switch network {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, fmt.Errorf("siem: refusing to dial %q", network)
		}
		return d.DialContext(ctx, network, addr)
	}
}
