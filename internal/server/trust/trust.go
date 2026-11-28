// Package trust loads and checks the data behind the public trust page.
//
// The page is what a buyer's security reviewer reads before signing: where
// data is hosted, which regulations the product maps to, who the
// sub-processors are, what the product never collects, which certifications
// exist (and which do not yet), and the security bulletin. All of it is
// operator-maintained text in docs/trust/*.json, embedded in the binary, so a
// change is an edit and a deploy, never code.
//
// Because the page makes claims to people deciding whether to trust us, the
// loader is strict. Unknown fields are refused (a typo would otherwise drop a
// line silently), every certification status comes from a fixed vocabulary
// whose wording is set here rather than in the data, a "complete"
// certification must name its evidence, and the bulletin is append-only:
// identifiers and dates only ever increase down the file, so an advisory
// cannot be slipped in above, or quietly removed from between, its
// neighbours without the tests noticing the order break.
package trust

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The three files, by name, inside the directory the loader is given.
const (
	PageFile          = "trust.json"
	SubprocessorsFile = "subprocessors.json"
	AdvisoriesFile    = "advisories.json"
)

const dateLayout = "2006-01-02"

// Data is everything the trust page shows, as loaded from the three files.
type Data struct {
	// UpdatedAt is when an operator last reviewed trust.json (YYYY-MM-DD).
	UpdatedAt         string          `json:"updated_at"`
	Contact           Contact         `json:"contact"`
	Hosting           Hosting         `json:"hosting"`
	ComplianceMapping Mapping         `json:"compliance_mapping"`
	Documents         []Document      `json:"documents"`
	NeverCollect      []NeverItem     `json:"never_collect"`
	Certifications    []Certification `json:"certifications"`
	// SubprocessorsReviewed is when the sub-processor list was last checked.
	SubprocessorsReviewed string         `json:"-"`
	Subprocessors         []Subprocessor `json:"-"`
	Advisories            []Advisory     `json:"-"`
}

type Contact struct {
	// SecurityEmail is where a reviewer sends questions and reports.
	SecurityEmail string `json:"security_email"`
	// DisclosureURL is the vulnerability disclosure policy, if published.
	DisclosureURL string `json:"disclosure_url"`
}

type Hosting struct {
	Statement string   `json:"statement"`
	Details   []string `json:"details"`
}

type Mapping struct {
	Summary string `json:"summary"`
	// URL is a published copy of the full mapping; empty until there is one.
	URL string `json:"url"`
}

// Document is a link a reviewer asks for: the DPA, the security whitepaper.
// An empty URL is a placeholder and renders as "not published yet".
type Document struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	URL   string `json:"url"`
	Note  string `json:"note"`
}

// NeverItem is one thing the product does not collect, with where that is
// established, so a reviewer can check rather than take our word.
type NeverItem struct {
	Item   string `json:"item"`
	Detail string `json:"detail"`
	Source string `json:"source"`
}

// Certification statuses. The wording is fixed here, not in the data, so the
// page cannot be edited into claiming more than a status means.
const (
	CertNotStarted      = "not_started"
	CertWindowNotOpened = "audit_window_not_opened"
	CertInProgress      = "in_progress"
	CertComplete        = "complete"
)

var certLabels = map[string]string{
	CertNotStarted:      "Not started",
	CertWindowNotOpened: "Audit window not yet opened",
	CertInProgress:      "In progress",
	CertComplete:        "Complete",
}

// StatusLabel is the fixed wording for a certification status.
func StatusLabel(status string) string { return certLabels[status] }

type Certification struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	// AsOf is when the status was last confirmed (YYYY-MM-DD).
	AsOf string `json:"as_of"`
	// EvidenceURL is the report, certificate or letter. Required for
	// "complete": a completed audit nobody can see is not one to claim.
	EvidenceURL string `json:"evidence_url"`
}

// Subprocessor is a third party that processes customer data for the hosted
// service. Draft entries are kept in the file for the operator to confirm and
// are never shown publicly.
type Subprocessor struct {
	Name     string `json:"name"`
	Purpose  string `json:"purpose"`
	Data     string `json:"data"`
	Location string `json:"location"`
	Since    string `json:"since"`
	URL      string `json:"url"`
	Draft    bool   `json:"draft"`
}

// Advisory severities, worst first.
var severities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "informational": true,
}

// Advisory is one security bulletin entry. Its ID is its permanent address.
type Advisory struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Published string   `json:"published"`
	Updated   string   `json:"updated"`
	Severity  string   `json:"severity"`
	CVEs      []string `json:"cves"`
	Affected  string   `json:"affected"`
	FixedIn   string   `json:"fixed_in"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	// ActionRequired says what a customer must do; empty means nothing.
	ActionRequired string `json:"action_required"`
	Credit         string `json:"credit"`
	// Withdrawn keeps a retracted advisory at its address with the reason,
	// rather than deleting it: links to it must keep working.
	Withdrawn       bool   `json:"withdrawn"`
	WithdrawnReason string `json:"withdrawn_reason"`
}

// AdvisoryIDPattern is the shape of an advisory identifier:
// DSSONE-SA-<year>-<three-digit sequence>.
var AdvisoryIDPattern = regexp.MustCompile(`^DSSONE-SA-(\d{4})-(\d{3})$`)

var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

type subprocessorsFile struct {
	Reviewed      string         `json:"reviewed"`
	Subprocessors []Subprocessor `json:"subprocessors"`
}

type advisoriesFile struct {
	Advisories []Advisory `json:"advisories"`
}

// Load reads the three files from fsys and checks them. Any problem is an
// error naming the file and the entry: the page is never rendered from data
// that did not pass.
func Load(fsys fs.FS) (Data, error) {
	var d Data
	if err := decode(fsys, PageFile, &d); err != nil {
		return Data{}, err
	}
	var subs subprocessorsFile
	if err := decode(fsys, SubprocessorsFile, &subs); err != nil {
		return Data{}, err
	}
	var advs advisoriesFile
	if err := decode(fsys, AdvisoriesFile, &advs); err != nil {
		return Data{}, err
	}
	d.SubprocessorsReviewed, d.Subprocessors, d.Advisories = subs.Reviewed, subs.Subprocessors, advs.Advisories
	if err := d.check(); err != nil {
		return Data{}, err
	}
	return d, nil
}

func decode(fsys fs.FS, name string, v any) error {
	raw, err := fs.ReadFile(fsys, name)
	if err != nil {
		return fmt.Errorf("trust: read %s: %w", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("trust: %s: %w", name, err)
	}
	if dec.More() {
		return fmt.Errorf("trust: %s: more than one JSON value", name)
	}
	return nil
}

func (d Data) check() error {
	var errs []string
	bad := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }

	checkDate := func(where, v string, required bool) {
		if v == "" {
			if required {
				bad("%s: date is required", where)
			}
			return
		}
		if _, err := time.Parse(dateLayout, v); err != nil {
			bad("%s: %q is not a YYYY-MM-DD date", where, v)
		}
	}
	checkURL := func(where, v string) {
		if v != "" && !validLink(v) {
			bad("%s: %q must be an https:// URL or a path starting with /", where, v)
		}
	}
	required := func(where, v string) {
		if strings.TrimSpace(v) == "" {
			bad("%s is empty", where)
		}
	}

	checkDate(PageFile+" updated_at", d.UpdatedAt, true)
	if e := d.Contact.SecurityEmail; e != "" && (!strings.Contains(e, "@") || strings.ContainsAny(e, " <>\"")) {
		bad("%s contact.security_email %q is not an address", PageFile, e)
	}
	checkURL(PageFile+" contact.disclosure_url", d.Contact.DisclosureURL)
	required(PageFile+" hosting.statement", d.Hosting.Statement)
	required(PageFile+" compliance_mapping.summary", d.ComplianceMapping.Summary)
	checkURL(PageFile+" compliance_mapping.url", d.ComplianceMapping.URL)

	docIDs := map[string]bool{}
	for i, doc := range d.Documents {
		where := fmt.Sprintf("%s documents[%d]", PageFile, i)
		required(where+".id", doc.ID)
		required(where+".title", doc.Title)
		if docIDs[doc.ID] {
			bad("%s: duplicate id %q", where, doc.ID)
		}
		docIDs[doc.ID] = true
		checkURL(where+".url", doc.URL)
	}
	if len(d.NeverCollect) == 0 {
		bad("%s never_collect is empty", PageFile)
	}
	for i, n := range d.NeverCollect {
		where := fmt.Sprintf("%s never_collect[%d]", PageFile, i)
		required(where+".item", n.Item)
		required(where+".source", n.Source)
	}
	if len(d.Certifications) == 0 {
		bad("%s certifications is empty", PageFile)
	}
	for i, c := range d.Certifications {
		where := fmt.Sprintf("%s certifications[%d] (%s)", PageFile, i, c.Name)
		required(where+".name", c.Name)
		if _, ok := certLabels[c.Status]; !ok {
			bad("%s: status %q is not one of not_started, audit_window_not_opened, in_progress, complete", where, c.Status)
		}
		checkDate(where+".as_of", c.AsOf, true)
		checkURL(where+".evidence_url", c.EvidenceURL)
		if c.Status == CertComplete && c.EvidenceURL == "" {
			bad("%s: a complete certification must link its evidence", where)
		}
	}

	checkDate(SubprocessorsFile+" reviewed", d.SubprocessorsReviewed, true)
	for i, s := range d.Subprocessors {
		where := fmt.Sprintf("%s subprocessors[%d] (%s)", SubprocessorsFile, i, s.Name)
		required(where+".name", s.Name)
		required(where+".purpose", s.Purpose)
		required(where+".data", s.Data)
		required(where+".location", s.Location)
		checkDate(where+".since", s.Since, false)
		checkURL(where+".url", s.URL)
	}

	// The bulletin is append-only: every entry's id and published date are
	// at least its predecessor's, so a new advisory can only go at the end.
	seen := map[string]bool{}
	prevID, prevPublished := "", ""
	for i, a := range d.Advisories {
		where := fmt.Sprintf("%s advisories[%d] (%s)", AdvisoriesFile, i, a.ID)
		m := AdvisoryIDPattern.FindStringSubmatch(a.ID)
		if m == nil {
			bad("%s: id must look like DSSONE-SA-2026-001", where)
		}
		if seen[a.ID] {
			bad("%s: duplicate id", where)
		}
		seen[a.ID] = true
		required(where+".title", a.Title)
		required(where+".summary", a.Summary)
		required(where+".affected", a.Affected)
		if !severities[a.Severity] {
			bad("%s: severity %q is not one of critical, high, medium, low, informational", where, a.Severity)
		}
		checkDate(where+".published", a.Published, true)
		checkDate(where+".updated", a.Updated, false)
		if a.Updated != "" && a.Updated < a.Published {
			bad("%s: updated %s is before published %s", where, a.Updated, a.Published)
		}
		if m != nil && a.Published != "" && !strings.HasPrefix(a.Published, m[1]) {
			bad("%s: the id's year does not match published %s", where, a.Published)
		}
		for _, c := range a.CVEs {
			if !cvePattern.MatchString(c) {
				bad("%s: %q is not a CVE id", where, c)
			}
		}
		if a.Withdrawn && strings.TrimSpace(a.WithdrawnReason) == "" {
			bad("%s: a withdrawn advisory must say why", where)
		}
		if prevID != "" && a.ID <= prevID {
			bad("%s: ids must increase down the file (after %s); new advisories go at the end", where, prevID)
		}
		if prevPublished != "" && a.Published < prevPublished {
			bad("%s: published %s is before the previous advisory's %s; new advisories go at the end", where, a.Published, prevPublished)
		}
		prevID, prevPublished = a.ID, a.Published
	}

	if len(errs) > 0 {
		return fmt.Errorf("trust: %s", strings.Join(errs, "; "))
	}
	return nil
}

// validLink accepts an absolute https URL or a site-relative path. Anything
// else (javascript:, data:, plain http) is refused before it reaches a page.
func validLink(v string) bool {
	if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") {
		return !strings.ContainsAny(v, " \"<>")
	}
	u, err := url.Parse(v)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// PublicSubprocessors is the list as shown publicly: drafts left out.
func (d Data) PublicSubprocessors() []Subprocessor {
	out := []Subprocessor{}
	for _, s := range d.Subprocessors {
		if !s.Draft {
			out = append(out, s)
		}
	}
	return out
}

// Advisory finds one bulletin entry by id.
func (d Data) Advisory(id string) (Advisory, bool) {
	for _, a := range d.Advisories {
		if a.ID == id {
			return a, true
		}
	}
	return Advisory{}, false
}

// AdvisoryPath is an advisory's permanent address on the public site.
func AdvisoryPath(id string) string { return "/public/trust/advisories/" + id }
