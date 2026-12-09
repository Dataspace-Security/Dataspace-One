package policy

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Context conditions (PRD 3.2): when, where from, by whom at what risk, on
// what kind of machine, and whose file.
//
// Every fact these leaves read is decided on the endpoint or delivered to it
// ahead of time, never asked for at decision time, so a device off the
// network still evaluates them:
//
//   - time and business hours: the device's own clock in its own time zone,
//     against the workspace's business hours carried in the signed bundle;
//   - network: whether the device is on the corporate network, worked out by
//     the agent from its own interfaces against the corporate subnets, DNS
//     suffixes and VPN interface names in the signed bundle (CorporateNetwork);
//   - location: the site of the corporate subnet the device is on, or the
//     device's own site from its record, and that site's country -- never GPS;
//   - risk: the user's risk band, from the server's existing risk scores,
//     delivered per device in the signed ops document;
//   - compliance: disk encryption, agent health and patch age as the server
//     knows them, delivered the same way as a set of flags;
//   - owner: the file's owner as the operating system records it.
//
// Fail-closed semantics are the evaluator's usual ones (see failclosed.go and
// ApplicationSel.matches): a fact the endpoint does not have is unknown, and
// unknown satisfies no leaf -- neither "on the corporate network" nor "off
// it". A rule meant to stop the unknown case too is written with a not
// ("not on the corporate network"), exactly as destination.encrypted is. And
// on budget expiry, FailClosedPossible treats every context leaf as possibly
// matching, because none of them can be judged without the operation.

// TimeSel matches on the device-local time of the operation.
//
// BusinessHours, when set, is true for "inside the workspace's business hours"
// and false for "outside them"; a bundle that carries no business hours makes
// both unknown, so neither matches. Windows are the rule's own windows, any
// one of which matches. Both set means both must hold.
type TimeSel struct {
	BusinessHours *bool        `json:"business_hours,omitempty"`
	Windows       []TimeWindow `json:"windows,omitempty"`
}

// TimeWindow is a weekly window in device-local time. Days are "mon" to
// "sun" (empty means every day) and name the day the window starts on. Start
// and End are "HH:MM", 24-hour; End is exclusive. An End before Start runs
// past midnight into the next day ("22:00"-"06:00"), and Start equal to End
// is the whole day.
type TimeWindow struct {
	Days  []string `json:"days,omitempty"`
	Start string   `json:"start"`
	End   string   `json:"end"`
}

// BusinessHours is the workspace's working week (Bundle.BusinessHours). The
// endpoint reads it in its own time zone. Timezone is the IANA zone used only
// when the device's zone is not known -- in the simulator, for an event from
// an agent that did not report one.
type BusinessHours struct {
	Days     []string `json:"days"`
	Start    string   `json:"start"`
	End      string   `json:"end"`
	Timezone string   `json:"timezone,omitempty"`
}

// NetworkSel matches on whether the device is on the corporate network:
// Corporate true for on it, false for off it. Unknown -- a bundle with no
// corporate network configured, or an agent that could not tell -- matches
// neither.
type NetworkSel struct {
	Corporate *bool `json:"corporate,omitempty"`
}

// LocationSel matches the device's site (by name) or that site's country (ISO
// 3166-1 alpha-2). Either list matching is enough. A device with no known site
// matches nothing.
type LocationSel struct {
	Sites     []string `json:"sites,omitempty"`
	Countries []string `json:"countries,omitempty"`
}

// RiskSel matches when the acting user's risk band is MinBand or higher
// (low < medium < high < critical, risk.Band's vocabulary).
type RiskSel struct {
	MinBand string `json:"min_band"`
}

// ComplianceSel matches on the device's compliance flags. With Compliant true
// it matches a device that passes every listed check; with false, one that
// fails any of them. A check the server has no fact for is unknown and counts
// for neither.
type ComplianceSel struct {
	Checks    []string `json:"checks"`
	Compliant *bool    `json:"compliant,omitempty"`
}

// OwnerSel matches the owner of the file the operation is about, as the
// operating system records it: DOMAIN\name on Windows, the login name on
// Linux and macOS. Users are compared the way subject.users are
// (IdentityMatches), so an address matches DOMAIN\name where the workspace
// mapped the domain, and a Linux login is written as the login. Groups names
// directory groups -- the workspace's departments -- and is expanded into
// their members at compile time, like subject.groups. No file, or an owner
// the OS would not say, matches nothing.
type OwnerSel struct {
	Users  []string `json:"users,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// The vocabularies the API validates against.
var (
	// RiskBands is risk.Band's vocabulary, lowest first.
	RiskBands = []string{"low", "medium", "high", "critical"}
	// ComplianceChecks are the facts the server delivers (DeviceContext).
	ComplianceChecks = []string{ComplianceDiskEncryption, ComplianceAgentHealthy, ComplianceOSPatched}
	// WeekDays are TimeWindow.Days' vocabulary, Monday first.
	WeekDays = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
)

// Compliance check names.
const (
	ComplianceDiskEncryption = "disk_encryption"
	ComplianceAgentHealthy   = "agent_healthy"
	ComplianceOSPatched      = "os_patched"
)

// hasContext reports whether c is a context leaf.
func (c Condition) hasContext() bool {
	return c.Time != nil || c.Network != nil || c.Location != nil ||
		c.Risk != nil || c.Compliance != nil || c.Owner != nil
}

// evalContext evaluates a context leaf, in the same field order
// conditionSingleFieldPerNode names them.
func (c Condition) evalContext(in Input) bool {
	switch {
	case c.Time != nil:
		return c.Time.matches(in)
	case c.Network != nil:
		return c.Network.Corporate != nil && in.CorporateNetwork != nil &&
			*c.Network.Corporate == *in.CorporateNetwork
	case c.Location != nil:
		return containsFold(c.Location.Sites, in.Site) || containsFold(c.Location.Countries, in.Country)
	case c.Risk != nil:
		have, want := RiskBandRank(in.UserRisk), RiskBandRank(c.Risk.MinBand)
		return have > 0 && want > 0 && have >= want
	case c.Compliance != nil:
		return c.Compliance.matches(in)
	case c.Owner != nil:
		return usersMatch(c.Owner.Users, in.FileOwner, in.identityDomains)
	}
	return false
}

// RiskBandRank is 1 for low to 4 for critical, 0 for anything else.
func RiskBandRank(band string) int {
	return slices.Index(RiskBands, strings.ToLower(strings.TrimSpace(band))) + 1
}

func (s ComplianceSel) matches(in Input) bool {
	if s.Compliant == nil || len(s.Checks) == 0 {
		return false
	}
	if *s.Compliant {
		for _, c := range s.Checks {
			if ok, known := in.Compliance[c]; !known || !ok {
				return false
			}
		}
		return true
	}
	for _, c := range s.Checks {
		if ok, known := in.Compliance[c]; known && !ok {
			return true
		}
	}
	return false
}

func (t TimeSel) matches(in Input) bool {
	if t.BusinessHours == nil && len(t.Windows) == 0 {
		return false
	}
	local, ok := in.localTime()
	if !ok {
		return false
	}
	if t.BusinessHours != nil {
		bh := in.businessHours
		if bh == nil {
			return false
		}
		if bh.window().contains(local) != *t.BusinessHours {
			return false
		}
	}
	if len(t.Windows) > 0 {
		hit := false
		for _, w := range t.Windows {
			if w.contains(local) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// localTime is the operation's time on the device's wall clock: in its own
// zone when the agent said, else in the business hours' fallback zone; unknown
// when neither is available or the operation has no time.
func (in Input) localTime() (time.Time, bool) {
	if in.At.IsZero() {
		return time.Time{}, false
	}
	if in.LocalZone != nil {
		return in.At.In(in.LocalZone), true
	}
	if in.businessHours != nil && in.businessHours.Timezone != "" {
		if loc, err := time.LoadLocation(in.businessHours.Timezone); err == nil {
			return in.At.In(loc), true
		}
	}
	return time.Time{}, false
}

func (b BusinessHours) window() TimeWindow {
	return TimeWindow{Days: b.Days, Start: b.Start, End: b.End}
}

// contains reports whether local falls in the window. A malformed time never
// matches.
func (w TimeWindow) contains(local time.Time) bool {
	start, ok1 := ParseClock(w.Start)
	end, ok2 := ParseClock(w.End)
	if !ok1 || !ok2 {
		return false
	}
	minute := local.Hour()*60 + local.Minute()
	day := weekDay(local.Weekday())
	prev := weekDay((local.Weekday() + 6) % 7)
	on := func(d string) bool { return len(w.Days) == 0 || containsFold(w.Days, d) }
	switch {
	case start == end:
		return on(day)
	case start < end:
		return on(day) && minute >= start && minute < end
	default:
		// Overnight: the part after start belongs to today's window, the
		// part before end to yesterday's.
		return (on(day) && minute >= start) || (on(prev) && minute < end)
	}
}

func weekDay(d time.Weekday) string {
	// time.Sunday is 0; WeekDays starts on Monday.
	return WeekDays[(int(d)+6)%7]
}

// ParseClock reads "HH:MM" (24-hour) as minutes after midnight.
func ParseClock(s string) (int, bool) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok || len(h) != 2 || len(m) != 2 {
		return 0, false
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, false
	}
	return hh*60 + mm, true
}

// TimeEpoch says, for every time leaf in the bundle's enabled policies, whether
// it holds at in -- one character each. The agent's verdict cache keys leave
// Input.At out, so without this a verdict cached at 17:59 inside business
// hours would be served at 18:01 outside them. Empty when no policy has a time
// leaf, so a bundle without one keeps its cache keys exactly as before.
func (b *Bundle) TimeEpoch(in Input) string {
	if b == nil {
		return ""
	}
	in.businessHours = b.BusinessHours
	var out []byte
	for i := range b.Policies {
		if !b.Policies[i].Enabled {
			continue
		}
		walkConditions(&b.Policies[i].Match, func(c *Condition) {
			if c.Time == nil {
				return
			}
			if c.Time.matches(in) {
				out = append(out, '1')
			} else {
				out = append(out, '0')
			}
		})
	}
	return string(out)
}

// UsesContext reports which per-operation facts the bundle's enabled policies
// read, so the agent can skip the ones no rule needs: looking up a file's
// owner costs a system call per decision.
func (b *Bundle) UsesContext() (owner bool) {
	if b == nil {
		return false
	}
	for i := range b.Policies {
		if !b.Policies[i].Enabled {
			continue
		}
		walkConditions(&b.Policies[i].Match, func(c *Condition) {
			if c.Owner != nil {
				owner = true
			}
		})
	}
	return owner
}

// --- Corporate network ----------------------------------------------------

// CorporateNetwork is how the endpoint recognises the corporate network
// (Bundle.CorporateNetwork). The device is on it when any of its addresses is
// in one of Subnets, any of its DNS search suffixes is one of DNSSuffixes, or
// an interface whose name starts with one of VPNInterfaces is up.
type CorporateNetwork struct {
	Subnets       []CorporateSubnet `json:"subnets,omitempty"`
	DNSSuffixes   []string          `json:"dns_suffixes,omitempty"`
	VPNInterfaces []string          `json:"vpn_interfaces,omitempty"`
}

// CorporateSubnet is one corporate address range, optionally at a named site
// in a country (ISO 3166-1 alpha-2): a device with an address in it is on the
// corporate network and, for a location condition, at that site.
type CorporateSubnet struct {
	CIDR    string `json:"cidr"`
	Site    string `json:"site,omitempty"`
	Country string `json:"country,omitempty"`
}

// NetworkFacts is what the agent reads about its own network.
type NetworkFacts struct {
	Addrs       []netip.Addr
	Interfaces  []string // names of interfaces that are up
	DNSSuffixes []string
}

// Empty reports whether nothing is configured: the endpoint cannot tell.
func (n *CorporateNetwork) Empty() bool {
	return n == nil || (len(n.Subnets) == 0 && len(n.DNSSuffixes) == 0 && len(n.VPNInterfaces) == 0)
}

// Decide says whether facts put the device on the corporate network, and the
// site and country of the subnet it matched (empty when the match was by DNS
// suffix or VPN, or the subnet names no site). nil when nothing is configured.
func (n *CorporateNetwork) Decide(f NetworkFacts) (on *bool, site, country string) {
	if n.Empty() {
		return nil, "", ""
	}
	yes, no := true, false
	for _, s := range n.Subnets {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(s.CIDR))
		if err != nil {
			continue
		}
		for _, a := range f.Addrs {
			if prefix.Contains(a.Unmap()) {
				return &yes, s.Site, s.Country
			}
		}
	}
	for _, want := range n.DNSSuffixes {
		want = strings.Trim(strings.ToLower(strings.TrimSpace(want)), ".")
		for _, have := range f.DNSSuffixes {
			have = strings.Trim(strings.ToLower(strings.TrimSpace(have)), ".")
			if want != "" && (have == want || strings.HasSuffix(have, "."+want)) {
				return &yes, "", ""
			}
		}
	}
	for _, prefix := range n.VPNInterfaces {
		prefix = strings.ToLower(strings.TrimSpace(prefix))
		for _, name := range f.Interfaces {
			if prefix != "" && strings.HasPrefix(strings.ToLower(name), prefix) {
				return &yes, "", ""
			}
		}
	}
	return &no, "", ""
}

// DeviceContext is what the server tells one device about itself and its
// users for the context conditions, inside the signed ops document
// (protocol.OpsSettings.Context): its site and country from the device
// record, its users' risk bands, and its compliance flags.
type DeviceContext struct {
	Site    string `json:"site,omitempty"`
	Country string `json:"country,omitempty"`
	// UserRisk is the risk band of each person seen acting on this device,
	// keyed by the user as the agent reports them. Only this device's users:
	// the bands of the rest of the workspace are none of its business. A
	// user absent from a delivered map has no scored incidents and is "low".
	UserRisk map[string]string `json:"user_risk,omitempty"`
	// RiskKnown is true when the server delivered the bands at all.
	RiskKnown bool `json:"risk_known,omitempty"`
	// Compliance holds a flag for each check the server has a fact for.
	Compliance map[string]bool `json:"compliance,omitempty"`
	// ComputedAt is when the server read the facts.
	ComputedAt time.Time `json:"computed_at,omitempty"`
}

// RiskOf is the band for user, "" when unknown.
func (d DeviceContext) RiskOf(user string, domains IdentityDomains) string {
	if !d.RiskKnown || user == "" {
		return ""
	}
	for u, band := range d.UserRisk {
		if IdentityMatches(u, user, domains) {
			return band
		}
	}
	return "low"
}

// --- Scheduled activation (PRD 3.1) --------------------------------------

// ActiveAt reports whether the policy's schedule covers t: from ActiveFrom
// (inclusive) until ActiveUntil (exclusive). A policy with no schedule is
// always active. A scheduled policy is inactive at an unknown time.
func (p Policy) ActiveAt(t time.Time) bool {
	if p.ActiveFrom == nil && p.ActiveUntil == nil {
		return true
	}
	if t.IsZero() {
		return false
	}
	if p.ActiveFrom != nil && t.Before(*p.ActiveFrom) {
		return false
	}
	if p.ActiveUntil != nil && !t.Before(*p.ActiveUntil) {
		return false
	}
	return true
}

// scheduleDeadlines are the instants the schedule changes the policy's state.
func (p Policy) scheduleDeadlines() []time.Time {
	var out []time.Time
	if p.ActiveFrom != nil {
		out = append(out, *p.ActiveFrom)
	}
	if p.ActiveUntil != nil {
		out = append(out, *p.ActiveUntil)
	}
	return out
}

// ScheduleState names where a schedule stands at now, for the console:
// "scheduled" before it starts, "expired" after it ends, "active" in between,
// "" for a policy with no schedule.
func ScheduleState(from, until *time.Time, now time.Time) string {
	switch {
	case from == nil && until == nil:
		return ""
	case from != nil && now.Before(*from):
		return "scheduled"
	case until != nil && !now.Before(*until):
		return "expired"
	default:
		return "active"
	}
}

// ReferencedOwnerGroups lists the directory groups named in owner selectors.
func ReferencedOwnerGroups(p Policy) []string {
	var out []string
	walkConditions(&p.Match, func(c *Condition) {
		if c.Owner != nil {
			out = appendUnique(out, c.Owner.Groups...)
		}
	})
	return out
}

// ExpandOwnerGroups replaces owner group references with their members.
func ExpandOwnerGroups(p *Policy, members map[string][]string) {
	walkConditions(&p.Match, func(c *Condition) {
		if c.Owner == nil || len(c.Owner.Groups) == 0 {
			return
		}
		for _, g := range c.Owner.Groups {
			c.Owner.Users = appendUnique(c.Owner.Users, members[g]...)
		}
		c.Owner.Groups = nil
	})
}

// writeContextFingerprint adds the context facts to Input.CacheFingerprint.
// LocalZone is not here: the time leaves are keyed by Bundle.TimeEpoch.
func writeContextFingerprint(write func(string), in Input) {
	switch {
	case in.CorporateNetwork == nil:
		write("corporate:unknown")
	default:
		write("corporate:" + strconv.FormatBool(*in.CorporateNetwork))
	}
	write(in.Site)
	write(in.Country)
	write(in.UserRisk)
	keys := make([]string, 0, len(in.Compliance))
	for k := range in.Compliance {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	write(strconv.Itoa(len(keys)))
	for _, k := range keys {
		write(k + "=" + strconv.FormatBool(in.Compliance[k]))
	}
	write(in.FileOwner)
}

func init() {
	// The context facts are part of the situation a verdict depends on
	// (TestEveryInputFieldIsClassified); LocalZone is time, handled like At.
	fingerprintedFields = append(fingerprintedFields,
		"CorporateNetwork", "Site", "Country", "UserRisk", "Compliance", "FileOwner")
	contentDerivedFields = append(contentDerivedFields, "LocalZone")
	bundleDerivedFields = append(bundleDerivedFields, "businessHours")
}
