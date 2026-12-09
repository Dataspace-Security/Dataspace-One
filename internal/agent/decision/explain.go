package decision

import (
	"net/url"
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/origin"
	"github.com/dataspace-security/dssone/internal/coaching"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
)

// sourceDomainsOf is origin.SourceDomains, a variable so a test can stand in
// for a platform's file marks without writing an alternate data stream.
var sourceDomainsOf = origin.SourceDomains

// enrich fills what the evaluator reads and no collector reports: the
// account kind signed in to a destination site, and where a file on disk
// came from.
//
// The account is classified here, against the bundle being evaluated, not
// in the browser host: the corporate domains are tenant configuration that
// rides the signed bundle, and the extension -- which only reports what the
// page showed it -- is never told them.
//
// The origin is read only for a file the loop will read from disk. Inline
// content (a paste, a prompt, a browser upload) has no file to carry a mark,
// and a collector that already filled it is believed.
func enrich(bundle *policy.Bundle, obs collector.Observation) collector.Observation {
	var corporate []string
	if bundle != nil {
		corporate = bundle.CorporateDomains
	}
	// A collector may already know the account kind from the client's own
	// configuration (a OneDrive "Business1" or "Personal" account); what the
	// corporate domains say about the account's domain, when they can say
	// anything, takes precedence over it.
	if account := policy.ClassifyAccount(
		obs.Destination.AccountDomain, obs.Destination.AccountConsumer, corporate); account != "" ||
		obs.Destination.AccountDomain != "" || obs.Destination.AccountConsumer {
		obs.Destination.Account = account
	}

	// An email's destination is its recipients: internal when every one of
	// them is the organisation's own, external otherwise. The sending
	// mailbox's domain stands in for the organisation's while none are
	// configured.
	if obs.Channel == collector.ChannelEmail {
		r := policy.ClassifyRecipients(obs.Destination.Recipients, obs.Destination.AccountDomain, corporate)
		obs.Destination.Kind = r.Kind
		obs.Destination.Recipients, obs.Destination.Account = r.Domains, r.Account
		if r.First != "" {
			obs.Destination.Domain = r.First
		}
	}

	if len(obs.Object.SourceDomains) == 0 && len(obs.Inline) == 0 && obs.Object.Path != "" &&
		obs.Channel != collector.ChannelFIM {
		obs.Object.SourceDomains = sourceDomainsOf(obs.Object.Path)
	}
	return obs
}

// maxDataTypes bounds how many kinds of data a prompt names. A person reads
// the first two or three; a list of nine reads as noise.
const maxDataTypes = 3

// explain says, in words a person reads, what the deciding policy was about.
//
// The data types are the detectors the policy itself names that were
// actually found -- "Aadhaar number", not every pattern the scan happened to
// hit. A policy that names none (a label rule, a dataset rule) falls back to
// what was found, most frequent first. Exact-match and fingerprint hits are
// named generically: the dataset's or document's own name is the tenant's
// vocabulary, not the user's.
func explain(d policy.Decision, found detection.Result,
	datasets map[string]policy.DatasetHit, fingerprints map[string]policy.FingerprintHit) Explanation {
	if !d.Matched {
		return Explanation{}
	}
	var types, used []string
	for _, id := range d.Detectors {
		if found.Counts[id] > 0 {
			types = append(types, detection.PlainName(id))
			used = append(used, id)
		}
	}
	if len(types) == 0 {
		ids := make([]string, 0, len(found.Counts))
		for id, n := range found.Counts {
			if n > 0 {
				ids = append(ids, id)
			}
		}
		sort.Slice(ids, func(i, j int) bool {
			if found.Counts[ids[i]] != found.Counts[ids[j]] {
				return found.Counts[ids[i]] > found.Counts[ids[j]]
			}
			return ids[i] < ids[j]
		})
		for _, id := range ids {
			types = append(types, detection.PlainName(id))
		}
		used = ids
	}
	if len(datasets) > 0 {
		types = append(types, "records from your organisation's own data")
	}
	if len(fingerprints) > 0 {
		types = append(types, "content from a protected document")
	}
	if len(types) > maxDataTypes {
		types = types[:maxDataTypes]
	}
	return Explanation{
		PolicyID:       d.PolicyID,
		PolicyName:     d.PolicyName,
		DataTypes:      types,
		Instead:        d.Instead,
		ApprovedAITool: d.ApprovedAITool,
		Translations:   d.Translations,
		PolicyLink:     d.PolicyLink,
		detectors:      used,
	}
}

// coachingTopics chooses the coaching notes for an explained decision: one
// about the data the policy was about, one about where it was going. See
// internal/coaching. obs is the enriched observation, so the account kind
// is known.
func coachingTopics(ex Explanation, obs collector.Observation, ownData bool) []string {
	if ex.PolicyID == "" {
		return nil
	}
	return coaching.Topics(ex.detectors, ownData, coaching.Situation{
		Channel:         obs.Channel,
		PersonalAccount: obs.Destination.Account == policy.AccountPersonal,
	})
}

// coachingNotes fills chosen topics in from the bundle's coaching settings:
// none when the tenant switched coaching off, the tenant's wording where it
// has its own.
func coachingNotes(bundle *policy.Bundle, topics []string) []coaching.Note {
	var off bool
	var overrides map[string]coaching.Override
	if bundle != nil && bundle.Coaching != nil {
		off, overrides = bundle.Coaching.Off, bundle.Coaching.Overrides
	}
	return coaching.Resolve(topics, off, overrides)
}

// branding is the bundle's product name and colour, if they are safe to
// render: a name of plain printable text (no markup characters), at most 60
// characters, and a colour written #rrggbb. Anything else is dropped and
// the prompt keeps its own wording and colour.
func branding(bundle *policy.Bundle) (name, color string) {
	if bundle == nil || bundle.Branding == nil {
		return "", ""
	}
	name = strings.TrimSpace(bundle.Branding.ProductName)
	if len([]rune(name)) > 60 || strings.ContainsAny(name, "<>&\"'`") {
		name = ""
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			name = ""
			break
		}
	}
	color = strings.ToLower(strings.TrimSpace(bundle.Branding.Color))
	if len(color) != 7 || color[0] != '#' || strings.Trim(color[1:], "0123456789abcdef") != "" {
		color = ""
	}
	return name, color
}

// noticeURL is the bundle's employee-notice link, if it is one the panel may
// render: https, or http only to this machine (a development control plane).
// Anything else -- a javascript: or data: URL, credentials in the URL, a
// plain-http remote host -- is dropped rather than handed to a page to show.
func noticeURL(bundle *policy.Bundle) string {
	if bundle == nil || bundle.NoticeURL == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(bundle.NoticeURL))
	if err != nil || u.Host == "" || u.User != nil {
		return ""
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return ""
		}
	default:
		return ""
	}
	return u.String()
}
