package pac

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"time"
)

// The standard PAC helper functions (the ones Netscape defined and every
// browser ships), plus Microsoft's IPv6 "Ex" variants that Windows PAC files
// sometimes use. Nothing else is reachable from a script.
var builtins map[string]value

func init() {
	builtins = map[string]value{
		"isPlainHostName":     builtin(isPlainHostName),
		"dnsDomainIs":         builtin(dnsDomainIs),
		"localHostOrDomainIs": builtin(localHostOrDomainIs),
		"isResolvable":        builtin(isResolvable),
		"isResolvableEx":      builtin(isResolvable),
		"isInNet":             builtin(isInNet),
		"isInNetEx":           builtin(isInNetEx),
		"dnsResolve":          builtin(dnsResolve),
		"dnsResolveEx":        builtin(dnsResolveEx),
		"myIpAddress":         builtin(myIPAddress),
		"myIpAddressEx":       builtin(myIPAddress),
		"dnsDomainLevels":     builtin(dnsDomainLevels),
		"shExpMatch":          builtin(shExpMatch),
		"weekdayRange":        builtin(weekdayRange),
		"dateRange":           builtin(dateRange),
		"timeRange":           builtin(timeRange),
		"convert_addr":        builtin(convertAddr),
		// alert() is how PAC authors debug; it has nowhere to go here.
		"alert": builtin(func(*machine, []value) (value, error) { return undefined, nil }),
	}
}

func isPlainHostName(_ *machine, a []value) (value, error) {
	return !strings.Contains(argStr(a, 0), "."), nil
}

func dnsDomainIs(_ *machine, a []value) (value, error) {
	return strings.HasSuffix(strings.ToLower(argStr(a, 0)), strings.ToLower(argStr(a, 1))), nil
}

func localHostOrDomainIs(_ *machine, a []value) (value, error) {
	host, full := strings.ToLower(argStr(a, 0)), strings.ToLower(argStr(a, 1))
	if host == full {
		return true, nil
	}
	return !strings.Contains(host, ".") && strings.HasPrefix(full, host+"."), nil
}

func dnsDomainLevels(_ *machine, a []value) (value, error) {
	return float64(strings.Count(argStr(a, 0), ".")), nil
}

// lookup resolves host (or parses it when it is already an address), with
// the per-lookup timeout and within the evaluation's context.
func (m *machine) lookup(host string) []net.IP {
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return []net.IP{ip}
	}
	if host == "" || len(host) > 253 {
		return nil
	}
	parent := m.env.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, DNSTimeout)
	defer cancel()
	resolve := m.env.LookupIP
	if resolve == nil {
		resolve = func(ctx context.Context, h string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", h)
		}
	}
	ips, err := resolve(ctx, host)
	if err != nil {
		return nil
	}
	return ips
}

func firstV4(ips []net.IP) net.IP {
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	return nil
}

func isResolvable(m *machine, a []value) (value, error) {
	return len(m.lookup(argStr(a, 0))) > 0, nil
}

func dnsResolve(m *machine, a []value) (value, error) {
	if ip := firstV4(m.lookup(argStr(a, 0))); ip != nil {
		return ip.String(), nil
	}
	return nil, nil
}

func dnsResolveEx(m *machine, a []value) (value, error) {
	var out []string
	for _, ip := range m.lookup(argStr(a, 0)) {
		out = append(out, ip.String())
	}
	return strings.Join(out, ";"), nil
}

// isInNet(host, "10.0.0.0", "255.0.0.0"): host is resolved first when it is
// a name, as the standard says.
func isInNet(m *machine, a []value) (value, error) {
	ip := firstV4(m.lookup(argStr(a, 0)))
	pat := net.ParseIP(argStr(a, 1)).To4()
	mask := net.ParseIP(argStr(a, 2)).To4()
	if ip == nil || pat == nil || mask == nil {
		return false, nil
	}
	return ip.Mask(net.IPMask(mask)).Equal(pat.Mask(net.IPMask(mask))), nil
}

// isInNetEx(host, "10.0.0.0/8") or an IPv6 prefix.
func isInNetEx(m *machine, a []value) (value, error) {
	_, n, err := net.ParseCIDR(argStr(a, 1))
	if err != nil {
		return false, nil
	}
	for _, ip := range m.lookup(argStr(a, 0)) {
		if n.Contains(ip) {
			return true, nil
		}
	}
	return false, nil
}

func myIPAddress(m *machine, _ []value) (value, error) {
	if m.env.MyIP != nil {
		if s := m.env.MyIP(); s != "" {
			return s, nil
		}
	}
	return outboundIP(), nil
}

// outboundIP is the address of the interface that would carry traffic to the
// internet. A UDP "connection" sends nothing; it only asks the kernel for a
// route.
func outboundIP() string {
	c, err := net.Dial("udp4", "192.0.2.1:53") // TEST-NET-1: routed, never answered
	if err != nil {
		return "127.0.0.1"
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
		return ua.IP.String()
	}
	return "127.0.0.1"
}

func convertAddr(_ *machine, a []value) (value, error) {
	ip := net.ParseIP(argStr(a, 0)).To4()
	if ip == nil {
		return float64(0), nil
	}
	return float64(binary.BigEndian.Uint32(ip)), nil
}

// shExpMatch is a shell glob: * matches any run of characters (including
// dots and slashes), ? one character, everything else itself. Written as the
// usual two-pointer match so a pattern like "*a*a*a*a*b" cannot make it
// exponential.
func shExpMatch(_ *machine, a []value) (value, error) {
	return globMatch(argStr(a, 0), argStr(a, 1)), nil
}

func globMatch(s, p string) bool {
	si, pi := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			si++
			pi++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func (m *machine) now() time.Time {
	if m.env.Now != nil {
		return m.env.Now()
	}
	return time.Now()
}

// gmtArgs strips a trailing "GMT" argument and returns the time to compare
// against: UTC with it, local time without.
func (m *machine) gmtArgs(a []value) ([]value, time.Time) {
	t := m.now()
	if n := len(a); n > 0 {
		if s, ok := a[n-1].(string); ok && strings.EqualFold(s, "GMT") {
			return a[:n-1], t.UTC()
		}
	}
	return a, t.Local()
}

var weekdays = map[string]int{"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6}

// inRange is lo <= v <= hi, wrapping around when lo > hi (FRI..MON, 22..6).
func inRange(v, lo, hi int) bool {
	if lo <= hi {
		return lo <= v && v <= hi
	}
	return v >= lo || v <= hi
}

func weekdayRange(m *machine, a []value) (value, error) {
	a, t := m.gmtArgs(a)
	if len(a) == 0 {
		return false, nil
	}
	lo, ok := weekdays[strings.ToUpper(toString(a[0]))]
	if !ok {
		return false, nil
	}
	hi := lo
	if len(a) > 1 {
		if hi, ok = weekdays[strings.ToUpper(toString(a[1]))]; !ok {
			return false, nil
		}
	}
	return inRange(int(t.Weekday()), lo, hi), nil
}

// timeRange(hour), (h1, h2), (h1, m1, h2, m2) or (h1, m1, s1, h2, m2, s2),
// optionally ending in "GMT". A range includes its start and excludes its
// end (timeRange(9, 17) is 09:00:00 up to 16:59:59), wrapping past midnight
// when the start is later than the end.
func timeRange(m *machine, a []value) (value, error) {
	a, t := m.gmtArgs(a)
	n := make([]int, len(a))
	for i, v := range a {
		n[i] = int(toNumber(v))
	}
	now := t.Hour()*3600 + t.Minute()*60 + t.Second()
	var lo, hi int
	switch len(n) {
	case 1:
		return t.Hour() == n[0], nil
	case 2:
		lo, hi = n[0]*3600, n[1]*3600
	case 4:
		lo, hi = n[0]*3600+n[1]*60, n[2]*3600+n[3]*60
	case 6:
		lo, hi = n[0]*3600+n[1]*60+n[2], n[3]*3600+n[4]*60+n[5]
	default:
		return false, nil
	}
	if lo <= hi {
		return lo <= now && now < hi, nil
	}
	return now >= lo || now < hi, nil
}

var months = map[string]int{"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
	"JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12}

// dateRange takes days (1-31), month names (JAN..DEC) and four-digit years,
// either one value or a start and an end of the same shape:
// dateRange(1), dateRange("JAN", "MAR"), dateRange(1, "JUN", 15, "AUG"),
// dateRange(1, "JUN", 2026, 15, "AUG", 2026), optionally ending in "GMT".
// Inclusive at both ends.
func dateRange(m *machine, a []value) (value, error) {
	a, t := m.gmtArgs(a)
	type part struct{ day, month, year int }
	read := func(vs []value) (part, bool) {
		var p part
		for _, v := range vs {
			if s, ok := v.(string); ok {
				if mo, ok := months[strings.ToUpper(s)]; ok && p.month == 0 {
					p.month = mo
					continue
				}
				f, err := strconv.Atoi(s)
				if err != nil {
					return p, false
				}
				v = float64(f)
			}
			x := int(toNumber(v))
			switch {
			case x >= 1 && x <= 31 && p.day == 0:
				p.day = x
			case x > 31 && p.year == 0:
				p.year = x
			default:
				return p, false
			}
		}
		return p, true
	}
	var lo, hi part
	var ok bool
	switch len(a) {
	case 1, 2, 3:
		if len(a) == 2 {
			// Two values of the same kind are a range; a day and a month
			// (or a month and a year) are one date.
			l, ok1 := read(a[:1])
			h, ok2 := read(a[1:])
			if ok1 && ok2 && (l.day > 0) == (h.day > 0) && (l.month > 0) == (h.month > 0) {
				lo, hi = l, h
				break
			}
		}
		if lo, ok = read(a); !ok {
			return false, nil
		}
		hi = lo
	case 4, 6:
		var ok1, ok2 bool
		lo, ok1 = read(a[:len(a)/2])
		hi, ok2 = read(a[len(a)/2:])
		if !ok1 || !ok2 {
			return false, nil
		}
	default:
		return false, nil
	}
	// Compare only the fields the range names, most significant first.
	key := func(day, month, year int) int {
		k := 0
		if lo.year > 0 {
			k = year * 10000
		}
		if lo.month > 0 {
			k += month * 100
		}
		if lo.day > 0 {
			k += day
		}
		return k
	}
	now := key(t.Day(), int(t.Month()), t.Year())
	l := key(lo.day, lo.month, lo.year)
	h := key(hi.day, hi.month, hi.year)
	if lo.year > 0 {
		return l <= now && now <= h, nil
	}
	return inRange(now, l, h), nil
}
