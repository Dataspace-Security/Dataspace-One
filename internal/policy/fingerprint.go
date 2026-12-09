package policy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strconv"
)

// CacheFingerprint identifies everything about an evaluation except the bytes
// being evaluated.
//
// It exists so that a decision cache can be keyed on "this content, in this
// situation" without the caller having to enumerate what "situation" means. The
// enumeration lives here, beside Input and beside the matchers that read it,
// because the previous arrangement -- the agent's cache picking three fields it
// believed were sufficient -- was wrong in a way that took a real policy to
// expose: destination *kind* was in the key and destination *domain* was not,
// so a file uploaded to the corporate tenant and then to personal webmail
// differed in nothing the key could see, and the second upload was handed the
// first one's verdict. That is an exfiltration path opened by a cache.
//
// Two fields are deliberately excluded:
//
//   - Everything content-derived (Label, LabelRank, Counts, Confidence,
//     Datasets). A caller combines this fingerprint with a hash of the content
//     itself; including them here would be hashing the same thing twice.
//   - At, which the evaluator reads only to decide whether something with an
//     end -- a policy exception, a "before", an override, a grant -- has
//     ended. Including it would put a timestamp in every key and make the
//     cache useless. The decision loop keys instead on how many of the
//     bundle's Deadlines have passed and on the override and grant epochs, so
//     an end is a cache miss.
//
// TestEveryInputFieldIsClassified fails if a field is added to Input and not
// placed in one of those two groups, so this comment cannot quietly go stale.
func (in Input) CacheFingerprint() string {
	h := sha256.New()

	// Length-prefixed, so that no two different field sequences can produce the
	// same byte stream -- {"a", "bc"} and {"ab", "c"} must not collide.
	write := func(s string) {
		var n [8]byte
		binary.LittleEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	writeAll := func(ss []string) {
		write(strconv.Itoa(len(ss)))
		for _, s := range ss {
			write(s)
		}
	}

	write(string(in.Channel))
	write(in.Operation)

	write(in.User)
	writeAll(in.Groups)
	write(in.Department)

	write(in.DeviceID)
	writeAll(in.DeviceTags)
	write(in.OS)

	write(in.Destination.Kind)
	write(in.Destination.Domain)
	write(in.Destination.USBVID)
	write(in.Destination.USBPID)
	write(in.Destination.Serial)
	write(in.Destination.Account)
	switch {
	case in.Destination.Encrypted == nil:
		write("encrypted:unknown")
	default:
		write("encrypted:" + strconv.FormatBool(*in.Destination.Encrypted))
	}
	writeAll(in.Destination.Recipients)
	writeAll(in.SourceDomains)

	write(in.Process)
	write(in.Publisher)
	// Three states, three distinct hashes. "Nobody checked" must not fingerprint
	// the same as "checked, and unsigned": the evaluator treats them differently,
	// so a shared key would serve a decision made under one as the answer for
	// the other.
	switch {
	case in.Signed == nil:
		write("signature:unknown")
	case *in.Signed:
		write("signature:" + strconv.FormatBool(true))
	default:
		write("signature:" + strconv.FormatBool(false))
	}

	// The true type follows from the content, but whether it is disguised
	// follows from the name too: the same bytes as report.xlsx and as
	// holiday.jpg must not share a verdict. Both are written, three states
	// for disguised as for the signature.
	write(in.TrueType)
	switch {
	case in.Disguised == nil:
		write("disguised:unknown")
	default:
		write("disguised:" + strconv.FormatBool(*in.Disguised))
	}
	writeContextFingerprint(write, in)

	// The same document sent to two printers, or printed as the person's
	// first and their five-hundredth page of the day, can be decided
	// differently (PrintSel).
	write(in.Print.Printer)
	write("virtual:" + strconv.FormatBool(in.Print.Virtual))
	write(strconv.Itoa(in.Print.Pages))
	write(strconv.Itoa(in.Print.PagesToday))

	return hex.EncodeToString(h.Sum(nil))
}

// fingerprintedFields, contentDerivedFields and bundleDerivedFields name every
// field of Input, split by whether CacheFingerprint covers it. They exist for the test that checks the
// split is exhaustive; nothing else reads them.
var (
	fingerprintedFields = []string{
		"Channel", "Operation",
		"User", "Groups", "Department",
		"DeviceID", "DeviceTags", "OS",
		"Destination",
		"Process", "Publisher", "Signed",
		"SourceDomains",
		"TrueType", "Disguised",
		"Print",
	}
	contentDerivedFields = []string{
		"Label", "LabelRank", "Counts", "Confidence", "Datasets", "Fingerprints",
		// At is not content-derived; it is excluded for the reason given above.
		"At",
	}
	// bundleDerivedFields are set by Evaluate from the bundle, never by the
	// caller, so they belong to the bundle rather than the situation: the
	// decision cache already keys on the bundle version (agent/decision
	// cacheKey.bundleVersion).
	// MCPProcesses is the bundle's own list (agent/decision input), so it is
	// covered by the same bundle-version key.
	bundleDerivedFields = []string{"identityDomains", "MCPProcesses"}
)
