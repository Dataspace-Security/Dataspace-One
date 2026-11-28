package api

import (
	"net/netip"
	"testing"
)

// clientIPFor is a pure function of the peer, the forwarded hops and the
// trusted ranges, so its whole contract fits in a table: who is believed,
// and when the header is not read at all.
func TestClientIPFor(t *testing.T) {
	lb, err := ParseTrustedProxies("10.0.0.0/8, 192.0.2.1, 2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		remote    string
		forwarded []string
		trusted   []netip.Prefix
		want      string
	}{
		{"no proxies trusted: the peer is the client and the header is ignored",
			"203.0.113.9:4242", []string{"198.51.100.7"}, nil, "203.0.113.9"},
		{"peer outside the trusted ranges: header ignored",
			"203.0.113.9:4242", []string{"198.51.100.7, 10.1.1.1"}, lb, "203.0.113.9"},
		{"trusted peer, one hop: that hop",
			"10.1.1.1:443", []string{"198.51.100.7"}, lb, "198.51.100.7"},
		{"trusted peer, chain of proxies: rightmost hop that is not ours",
			"10.1.1.1:443", []string{"1.2.3.4, 198.51.100.7, 10.2.2.2"}, lb, "198.51.100.7"},
		{"client-written hops to the left are not believed",
			"10.1.1.1:443", []string{"8.8.8.8, 9.9.9.9, 198.51.100.7"}, lb, "198.51.100.7"},
		{"several headers read as one list in order",
			"10.1.1.1:443", []string{"8.8.8.8", "198.51.100.7, 10.3.3.3"}, lb, "198.51.100.7"},
		{"every hop is a trusted proxy: the peer",
			"10.1.1.1:443", []string{"10.5.5.5, 10.6.6.6"}, lb, "10.1.1.1"},
		{"trusted peer, no header: the peer",
			"10.1.1.1:443", nil, lb, "10.1.1.1"},
		{"trusted peer, empty header: the peer",
			"10.1.1.1:443", []string{""}, lb, "10.1.1.1"},
		{"a single address is trusted as a /32",
			"192.0.2.1:1234", []string{"198.51.100.7"}, lb, "198.51.100.7"},
		{"its neighbour is not",
			"192.0.2.2:1234", []string{"198.51.100.7"}, lb, "192.0.2.2"},
		{"IPv6 peer with a port keeps the literal whole",
			"[2001:db8::1]:443", []string{"2001:db8:1::2, 198.51.100.7"}, lb, "198.51.100.7"},
		{"IPv6 client behind a trusted v4 proxy",
			"10.1.1.1:443", []string{"2001:db9::9"}, lb, "2001:db9::9"},
		{"IPv6 client in a trusted v6 range is a proxy, so the one before it",
			"10.1.1.1:443", []string{"203.0.113.5, 2001:db8::7"}, lb, "203.0.113.5"},
		{"a hop that is not an address is the client it claims to be",
			"10.1.1.1:443", []string{"test-abc"}, lb, "test-abc"},
		{"4-in-6 peer matches its v4 range",
			"[::ffff:10.1.1.1]:443", []string{"198.51.100.7"}, lb, "198.51.100.7"},
		{"peer without a port",
			"203.0.113.9", []string{"198.51.100.7"}, lb, "203.0.113.9"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := clientIPFor(c.remote, c.forwarded, c.trusted); got != c.want {
				t.Errorf("clientIPFor(%q, %q) = %q, want %q", c.remote, c.forwarded, got, c.want)
			}
		})
	}
}

// resolveClientIPView is the same rule with the parts that the IP
// allow-list's save path has to explain: which address is used, whether the
// peer was a configured proxy, and whether a header that was not read even
// reached the server.
func TestResolveClientIPView(t *testing.T) {
	lb, err := ParseTrustedProxies("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		remote    string
		forwarded []string
		trusted   []netip.Prefix
		want      clientIPView
	}{
		{"header present, peer untrusted: the peer is the client and the header is unread",
			"203.0.113.9:4242", []string{"198.51.100.7"}, nil,
			clientIPView{ip: "203.0.113.9", peer: "203.0.113.9", trusted: false, forwarded: true}},
		{"header present, peer untrusted even with ranges configured",
			"203.0.113.9:4242", []string{"198.51.100.7"}, lb,
			clientIPView{ip: "203.0.113.9", peer: "203.0.113.9", trusted: false, forwarded: true}},
		{"no header, peer untrusted: nothing to flag",
			"203.0.113.9:4242", nil, nil,
			clientIPView{ip: "203.0.113.9", peer: "203.0.113.9", trusted: false, forwarded: false}},
		{"header present, peer trusted: the hop is the client, nothing to flag",
			"10.1.1.1:443", []string{"198.51.100.7"}, lb,
			clientIPView{ip: "198.51.100.7", peer: "10.1.1.1", trusted: true, forwarded: true}},
		{"peer trusted, no header: nothing to flag",
			"10.1.1.1:443", nil, lb,
			clientIPView{ip: "10.1.1.1", peer: "10.1.1.1", trusted: true, forwarded: false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := resolveClientIPView(c.remote, c.forwarded, c.trusted); got != c.want {
				t.Errorf("resolveClientIPView(%q, %q) = %+v, want %+v", c.remote, c.forwarded, got, c.want)
			}
		})
	}
}

func TestParseTrustedProxies(t *testing.T) {
	got, err := ParseTrustedProxies(" 10.0.0.0/8 ,192.0.2.1,, ::1 , 2001:db8::1/64")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "192.0.2.1/32", "::1/128", "2001:db8::/64"}
	if len(got) != len(want) {
		t.Fatalf("parsed %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("[%d] = %s, want %s", i, got[i], want[i])
		}
	}
	if empty, err := ParseTrustedProxies(""); err != nil || len(empty) != 0 {
		t.Errorf("empty spec = %v, %v; want none and no error", empty, err)
	}
	for _, bad := range []string{"load-balancer", "10.0.0.0/33", "10.0.0/8"} {
		if _, err := ParseTrustedProxies(bad); err == nil {
			t.Errorf("%q parsed; want an error so a typo is a startup failure, not silent distrust", bad)
		}
	}
}
