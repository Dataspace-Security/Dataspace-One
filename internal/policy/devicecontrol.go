package policy

// Device-control rules: "this kind of device, or this one device, may be
// used like this".
//
// # Why they are ordinary policies
//
// Everything a device-control rule needs was already in the model: the usb
// channel and the "removable" destination kind, usb_vids / usb_pids /
// serials, and Condition.Operation to tell a write from a read. So a rule is
// stored as an ordinary policy whose document also carries the small form it
// was written in (PolicyDocument.DeviceControl). The server compiles the
// form into Match and Action on every save (DeviceRule.Compile), and from
// there the rule is a policy like any other: it gets versions, stages
// (Simulate first), publish and rollout, the bundle simulator, the audit
// trail, policies-as-code export -- none of which a separate table would
// have had without being built a second time.
//
// # Precedence
//
// The evaluator is strictest-wins across policies (eval.go), so an Allow can
// never beat a Block on its own. Device control needs the opposite for the
// devices an administrator has named -- "block all USB storage, except the
// encrypted sticks IT issued" -- and the ordinary answer, an Exception,
// scopes by person or endpoint, not by the device being written to.
//
// So device-control rules are ordered among themselves, and the first rule
// that matches a device decides for it: a device matched by an earlier rule
// is taken out of every later one. The order is the policies' own eval_order
// (ties by id, as Evaluate sorts). ApplyDeviceControlOrder does this at bundle
// compile time -- and the simulator does it the same way -- by adding
// "and not any earlier rule's device" to each rule's match, so the endpoint
// runs the ordinary evaluator and needs to know nothing about it.
//
// Two consequences, both deliberate and both tested:
//
//   - Only a rule that is enforcing (stage enforce) takes devices away from
//     the rules after it. A rule still in Simulate or Notify does not change
//     what the fleet enforces, so it cannot exempt anything yet; an "Allow
//     this stick" rule starts working when it is moved to enforce.
//   - The precedence is among device-control rules only. A content policy --
//     "block Aadhaar numbers to USB" -- still applies to an allowed stick:
//     allowing a device says the device is approved, not that anything may
//     be copied to it.

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// DeviceRule is a device-control rule as an administrator writes it.
type DeviceRule struct {
	Match  DeviceMatch  `json:"match"`
	Action DeviceAction `json:"action"`
	// DeviceGroup scopes the rule to one device group, by id. Empty applies
	// it to every device.
	DeviceGroup string `json:"device_group,omitempty"`
	// User scopes the rule to one person: the signed-in user the endpoint
	// reports (the event's actor), compared case-insensitively. Device
	// scopes it to one computer, by its device id. At most one of
	// DeviceGroup, User and Device is set; none applies the rule to every
	// device. Both compile to selectors every agent already evaluates
	// (Condition.Subject and Condition.Device), so no agent upgrade is
	// needed for them.
	User   string `json:"user,omitempty"`
	Device string `json:"device,omitempty"`
	// Message is what the person who is stopped is told. Empty uses a
	// default that names the rule and says what to do.
	Message string `json:"message,omitempty"`
	// ExpiresAt, when set, is the moment the rule stops applying. It is
	// compiled into the rule's scope as a Condition.Before, so it is the
	// endpoint that stops applying it, at that moment on its own clock (never
	// earlier than the control plane last told it: internal/agent/decision's
	// clock.go) -- not the next publish, though a publish after it leaves the
	// rule out -- and a later rule that it took devices away
	// from gets them back at the same moment (ApplyDeviceControlOrder
	// excludes the scope, expiry included). Nil: the rule does not expire.
	// Only an allow may carry one (Validate says why).
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// DeviceMatch is which devices a rule is about. Exactly one way of naming
// them, chosen by Kind.
type DeviceMatch struct {
	Kind DeviceMatchKind `json:"kind"`
	// Class is set when Kind is DeviceMatchClass.
	Class DeviceClass `json:"class,omitempty"`
	// VID and PID are four hex digits. PID is optional: a VID alone names
	// every product of one vendor.
	VID string `json:"vid,omitempty"`
	PID string `json:"pid,omitempty"`
	// Serial is the device's hardware serial.
	Serial string `json:"serial,omitempty"`
}

// DeviceMatchKind is how a rule names its devices.
type DeviceMatchKind string

const (
	DeviceMatchAnyRemovable DeviceMatchKind = "any_removable"
	DeviceMatchClass        DeviceMatchKind = "class"
	DeviceMatchVIDPID       DeviceMatchKind = "vid_pid"
	DeviceMatchSerial       DeviceMatchKind = "serial"
)

// DeviceClass is a kind of device.
type DeviceClass string

const (
	// DeviceClassMassStorage is a USB stick or disk. Today it is exactly
	// "any removable storage": the agent sees removable storage as a mounted
	// volume, and every mounted removable volume is mass storage.
	DeviceClassMassStorage DeviceClass = "mass_storage"
	// DeviceClassPrinter is printing, the print channel.
	DeviceClassPrinter DeviceClass = "printer"
	// DeviceClassPhone is a phone or camera over MTP/PTP. No agent sees it:
	// it is not a mounted volume on Windows (WPD) or Linux (gvfs/FUSE), and
	// there is no macOS agent. Refused rather than stored to never fire.
	DeviceClassPhone DeviceClass = "phone"
	// DeviceClassBluetooth is a Bluetooth file transfer, the bluetooth
	// channel: blocked before the file is read on Linux, recorded on Windows
	// and macOS (internal/agent/appsample). Allow or block only.
	DeviceClassBluetooth DeviceClass = "bluetooth"
)

// DeviceAction is what a rule does to the devices it matches.
type DeviceAction string

const (
	// DeviceAllow lets the device be used, and takes it out of every later
	// device-control rule.
	DeviceAllow DeviceAction = "allow"
	// DeviceReadOnly blocks writes and lets reads through.
	DeviceReadOnly DeviceAction = "read_only"
	// DeviceBlock blocks every use of the device, reads included.
	DeviceBlock DeviceAction = "block"
	// DeviceEncryptedOnly blocks writes unless the volume is encrypted, and
	// lets reads through. A volume whose encryption cannot be established is
	// treated as not encrypted: an allow-encrypted-only rule that let an
	// unknown volume through would let every hardware-encrypted or
	// unrecognised stick through with it.
	DeviceEncryptedOnly DeviceAction = "encrypted_only"
)

// WriteOperations are the collector operations that put data onto a device
// (internal/agent/collector's Op* values): what a read-only rule blocks. A
// rename or a delete changes what is on the device, so a read-only device
// refuses those too.
var WriteOperations = []string{"create", "modify", "file_copy", "rename", "delete", "write"}

const (
	maxDeviceSerial  = 128
	maxDeviceUser    = 256
	maxDeviceMessage = 300
)

// Validate refuses a rule the endpoint could not act on, with a message that
// says why and what to write instead.
func (r DeviceRule) Validate() error {
	switch r.Action {
	case DeviceAllow, DeviceReadOnly, DeviceBlock, DeviceEncryptedOnly:
	case "":
		return errors.New("device_control.action is required: allow, read_only, block or encrypted_only")
	default:
		return fmt.Errorf("device_control.action: %q is not an action; use allow, read_only, block or encrypted_only", r.Action)
	}
	m := r.Match
	switch m.Kind {
	case DeviceMatchAnyRemovable:
	case DeviceMatchClass:
		switch m.Class {
		case DeviceClassMassStorage:
		case DeviceClassPrinter:
			if r.Action == DeviceReadOnly || r.Action == DeviceEncryptedOnly {
				return errors.New("device_control: a printer has nothing to read and no volume to " +
					"encrypt, so read_only and encrypted_only mean nothing for it; use allow or block")
			}
		case DeviceClassPhone:
			return errors.New("device_control.match.class: phones and cameras (MTP/PTP) are not " +
				"seen by the agent on any system yet -- they do not mount as a volume -- so the " +
				"rule could never fire")
		case DeviceClassBluetooth:
			if r.Action == DeviceReadOnly || r.Action == DeviceEncryptedOnly {
				return errors.New("device_control: a Bluetooth transfer has no volume to read or " +
					"encrypt, so read_only and encrypted_only mean nothing for it; use allow or block")
			}
		case "":
			return errors.New("device_control.match.class is required for a class match")
		default:
			return fmt.Errorf("device_control.match.class: %q is not a device class; use "+
				"mass_storage, printer or bluetooth", m.Class)
		}
	case DeviceMatchVIDPID:
		if NormaliseUSBID(m.VID) == "" {
			return fmt.Errorf("device_control.match.vid: %q is not a USB vendor id; write four "+
				"hex digits, like 0781", m.VID)
		}
		if m.PID != "" && NormaliseUSBID(m.PID) == "" {
			return fmt.Errorf("device_control.match.pid: %q is not a USB product id; write four "+
				"hex digits, like 5583, or leave it empty for every product", m.PID)
		}
	case DeviceMatchSerial:
		s := m.Serial
		if strings.TrimSpace(s) == "" {
			return errors.New("device_control.match.serial is required for a serial match")
		}
		if strings.TrimSpace(s) != s {
			return fmt.Errorf("device_control.match.serial: %q has leading or trailing spaces", s)
		}
		if len(s) > maxDeviceSerial {
			return fmt.Errorf("device_control.match.serial is longer than %d characters", maxDeviceSerial)
		}
		for _, ch := range s {
			if ch < 0x20 || ch == 0x7f {
				return errors.New("device_control.match.serial contains a control character")
			}
		}
		if strings.Contains(s, "&") {
			// Windows writes a port-derived instance id with an "&" when
			// the device reports no serial (collectors.deviceSerial); the
			// agent never reports one, so a rule on it identifies a USB
			// socket, not a stick, and could never fire.
			return errors.New("device_control.match.serial: a value with \"&\" is a Windows port " +
				"instance id, not a device serial; the device reports no serial, so match it by " +
				"vendor and product id instead")
		}
	case "":
		return errors.New("device_control.match.kind is required: any_removable, class, vid_pid or serial")
	default:
		return fmt.Errorf("device_control.match.kind: %q is not a match; use any_removable, class, "+
			"vid_pid or serial", m.Kind)
	}
	scopes := 0
	for _, v := range []string{r.DeviceGroup, r.User, r.Device} {
		if v != "" {
			scopes++
		}
	}
	if scopes > 1 {
		return errors.New("device_control: scope the rule to a device group, a person or one device -- " +
			"not more than one; leave all three out for every device")
	}
	if r.Device != "" && !looksLikeUUID(r.Device) {
		return fmt.Errorf("device_control.device: %q is not a device id", r.Device)
	}
	if r.User != "" {
		if strings.TrimSpace(r.User) != r.User {
			return fmt.Errorf("device_control.user: %q has leading or trailing spaces", r.User)
		}
		if len(r.User) > maxDeviceUser {
			return fmt.Errorf("device_control.user is longer than %d characters", maxDeviceUser)
		}
		for _, ch := range r.User {
			if ch < 0x20 || ch == 0x7f {
				return errors.New("device_control.user contains a control character")
			}
		}
	}
	if r.DeviceGroup != "" && !looksLikeUUID(r.DeviceGroup) {
		return fmt.Errorf("device_control.device_group: %q is not a device group id", r.DeviceGroup)
	}
	if len(r.Message) > maxDeviceMessage {
		return fmt.Errorf("device_control.message is longer than %d characters", maxDeviceMessage)
	}
	if r.ExpiresAt != nil && r.ExpiresAt.IsZero() {
		return errors.New("device_control.expires_at is not a time; leave it out for a rule that does not expire")
	}
	if r.ExpiresAt != nil && r.Action != DeviceAllow {
		// The expiry compiles to a Condition.Before in the rule's scope, and
		// an agent that predates that node reads it as matching nothing. For
		// an allow that is the safe side: it exempts nothing. For anything
		// that restricts a device it means the rule never applies on that
		// agent at all -- "block USB until Friday" would block nothing.
		return fmt.Errorf("device_control.expires_at: only an allow rule can expire, and this "+
			"one is %s. An agent too old to read an expiry would never apply a %s rule that "+
			"carries one, so on those devices it would stop nothing. Leave expires_at out, and "+
			"change or remove the rule when it should end", r.Action, r.Action)
	}
	return nil
}

// Scope is the condition that says "this rule is about this device": the
// channel, the device's identity and the device group, without the
// operation or encryption tests. It is what a later rule excludes when this
// one comes first (ApplyDeviceControlOrder).
func (r DeviceRule) Scope() Condition {
	var all []Condition
	m := r.Match
	if m.Kind == DeviceMatchClass && m.Class == DeviceClassPrinter {
		all = append(all, Condition{Channel: []Channel{Print}})
	} else if m.Kind == DeviceMatchClass && m.Class == DeviceClassBluetooth {
		all = append(all, Condition{Channel: []Channel{Bluetooth}})
	} else {
		all = append(all, Condition{Channel: []Channel{USB}})
		switch m.Kind {
		case DeviceMatchVIDPID:
			// Two leaves, not one selector: DestinationSel's fields are an
			// any-of, so {usb_vids, usb_pids} in one selector would mean
			// "this vendor, or any vendor's product with this number".
			all = append(all, Condition{Destination: &DestinationSel{USBVIDs: []string{NormaliseUSBID(m.VID)}}})
			if m.PID != "" {
				all = append(all, Condition{Destination: &DestinationSel{USBPIDs: []string{NormaliseUSBID(m.PID)}}})
			}
		case DeviceMatchSerial:
			all = append(all, Condition{Destination: &DestinationSel{Serials: []string{m.Serial}}})
		default:
			all = append(all, Condition{Destination: &DestinationSel{Kinds: []string{"removable"}}})
		}
	}
	if r.DeviceGroup != "" {
		all = append(all, Condition{Device: &DeviceSel{Groups: []string{r.DeviceGroup}}})
	}
	if r.Device != "" {
		all = append(all, Condition{Device: &DeviceSel{IDs: []string{r.Device}}})
	}
	if r.User != "" {
		all = append(all, Condition{Subject: &Subject{Users: []string{r.User}}})
	}
	if r.ExpiresAt != nil {
		// Part of the scope, not of the action: once it passes, the rule is
		// not about this device any more, so it neither decides for it nor
		// keeps it from the rules after it.
		at := r.ExpiresAt.UTC()
		all = append(all, Condition{Before: &at})
	}
	return Condition{All: all}
}

// Compile turns the rule into the policy document the server stores: its
// own match and action, and the rule itself so it can be read back. name is
// the policy's name, used in the default message.
func (r DeviceRule) Compile(name string) (PolicyDocument, error) {
	if err := r.Validate(); err != nil {
		return PolicyDocument{}, err
	}
	if r.Match.Kind == DeviceMatchVIDPID {
		r.Match.VID = NormaliseUSBID(r.Match.VID)
		if r.Match.PID != "" {
			r.Match.PID = NormaliseUSBID(r.Match.PID)
		}
	}
	match := r.Scope()
	action := Action{Verdict: Block, NotifyUser: true, CaptureEvidence: EvidenceNone, Message: r.Message}
	switch r.Action {
	case DeviceAllow:
		action = Action{Verdict: Allow, CaptureEvidence: EvidenceNone}
	case DeviceBlock:
		if action.Message == "" {
			action.Message = fmt.Sprintf("This device is blocked by the %q device rule.", name)
		}
	case DeviceReadOnly:
		match.All = append(match.All, Condition{Operation: slices.Clone(WriteOperations)})
		if action.Message == "" {
			action.Message = fmt.Sprintf("This device is read-only under the %q device rule: "+
				"you can open files on it, but not copy or change files on it.", name)
		}
	case DeviceEncryptedOnly:
		yes := true
		match.All = append(match.All,
			Condition{Operation: slices.Clone(WriteOperations)},
			Condition{Not: &Condition{Destination: &DestinationSel{Encrypted: &yes}}},
		)
		if action.Message == "" {
			action.Message = fmt.Sprintf("Only encrypted drives can be written to under the %q "+
				"device rule. Use a drive encrypted with BitLocker To Go, LUKS or encrypted APFS, "+
				"or ask IT for an approved one.", name)
		}
	}
	rule := r
	return PolicyDocument{Match: match, Action: action, DeviceControl: &rule}, nil
}

// ApplyDeviceControlOrder makes the first matching device-control rule decide
// for a device, in place. rules maps a policy's ID to the rule it was written
// as; policies not in the map are left alone.
//
// Rules are taken in evaluation order (Order, then ID -- Evaluate's own
// sort). Each rule's match gains "and not the device of any earlier
// enforcing rule". See the package comment above for why only enforcing
// rules (Stage empty, as ApplyStage compiles enforce) exempt.
func ApplyDeviceControlOrder(policies []Policy, rules map[string]DeviceRule) {
	if len(rules) == 0 {
		return
	}
	idx := make([]int, 0, len(rules))
	for i, p := range policies {
		if _, ok := rules[p.ID]; ok && p.Enabled {
			idx = append(idx, i)
		}
	}
	sort.SliceStable(idx, func(a, b int) bool {
		pa, pb := policies[idx[a]], policies[idx[b]]
		if pa.Order != pb.Order {
			return pa.Order < pb.Order
		}
		return pa.ID < pb.ID
	})
	var earlier []Condition
	for _, i := range idx {
		p := &policies[i]
		if len(earlier) > 0 {
			p.Match = Condition{All: []Condition{
				p.Match,
				{Not: &Condition{Any: slices.Clone(earlier)}},
			}}
		}
		if p.Stage == "" {
			earlier = append(earlier, rules[p.ID].Scope())
		}
	}
}

// matchesEncrypted applies destination.encrypted as a qualifier on top of
// the rest of the selector, the way matchesAccount applies the account. An
// endpoint that could not tell (nil) matches neither true nor false.
func (d DestinationSel) matchesEncrypted(in Input) bool {
	if d.Encrypted == nil {
		return d.matchesAccount(in)
	}
	if in.Destination.Encrypted == nil || *in.Destination.Encrypted != *d.Encrypted {
		return false
	}
	rest := d
	rest.Encrypted = nil
	if rest.matchesAccount(in) {
		return true
	}
	return !destinationHasTarget(rest)
}

// --- Device groups ----------------------------------------------------------

// ReferencedDeviceGroups lists the device-group ids a policy names, in its
// match and its exceptions, for the server to resolve to members.
func ReferencedDeviceGroups(p Policy) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d *DeviceSel) {
		if d == nil {
			return
		}
		for _, g := range d.Groups {
			if !seen[g] {
				seen[g] = true
				out = append(out, g)
			}
		}
	}
	walkConditions(&p.Match, func(c *Condition) { add(c.Device) })
	for i := range p.Exceptions {
		add(&p.Exceptions[i].Device)
	}
	return out
}

// ReferencedDeviceIDs lists the device ids a condition names (a
// device-control rule scoped to one computer, or any device.ids selector),
// for the server to check they are the tenant's own devices.
func ReferencedDeviceIDs(c Condition) []string {
	seen := map[string]bool{}
	var out []string
	walkConditions(&c, func(cc *Condition) {
		if cc.Device == nil {
			return
		}
		for _, id := range cc.Device.IDs {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	})
	return out
}

// ExpandDeviceGroups replaces each device-group reference in a policy with
// the group's current members' ids, in place. A group absent from members
// (deleted, or empty) contributes nothing, so a selector that named only it
// matches no device: the same fail-open stance a deleted destination group
// takes. The endpoint never sees a group reference.
func ExpandDeviceGroups(p *Policy, members map[string][]string) {
	expand := func(d *DeviceSel) {
		if d == nil || len(d.Groups) == 0 {
			return
		}
		for _, g := range d.Groups {
			d.IDs = appendUnique(d.IDs, members[g]...)
		}
		d.Groups = nil
	}
	walkConditions(&p.Match, func(c *Condition) { expand(c.Device) })
	for i := range p.Exceptions {
		expand(&p.Exceptions[i].Device)
	}
}

// walkConditions visits every node of a condition tree.
func walkConditions(c *Condition, visit func(*Condition)) {
	visit(c)
	for i := range c.All {
		walkConditions(&c.All[i], visit)
	}
	for i := range c.Any {
		walkConditions(&c.Any[i], visit)
	}
	if c.Not != nil {
		walkConditions(c.Not, visit)
	}
}

// NormaliseUSBID returns a four-digit hex id in lowercase, without "0x", or
// empty when s is not one. It produces what protocol.NormaliseUSBID produces
// for what the agent reports, and also accepts the "0x" prefix and spaces an
// administrator types; kept here rather than importing the wire package into
// the evaluator for one function.
func NormaliseUSBID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "0x")
	if len(s) != 4 {
		return ""
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return s
}

func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}
