package api

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

// Named destination groups: the curated lists an administrator maintains in
// one place and references from many policies by name.
//
// A group is a set of host patterns with a type tag and an account kind --
// "GenAI services", "personal webmail", a company allow-list of sanctioned
// destinations. The group is stored in one place (migration 0099) and
// expanded into each policy's destination selector when the bundle is
// compiled (internal/server/bundle), so a rule that names a group stays
// correct when the list is maintained: the next publish carries the new list
// to every endpoint. The endpoint runs the ordinary domain and kind matchers
// and never sees a group, so a device that predates the feature is
// unaffected.
//
// Two console aids live here too. The URL tester answers "which of my groups
// cover this URL?" with the exact host matcher the endpoint runs
// (policy.DomainMatches), so an administrator sees whether a rule will catch
// a destination before publishing. And a group only ever leaves on its own:
// a delete is refused while an enabled policy names it, because that rule
// would expand to nothing and silently stop matching.

// destinationGroupRequest is the create and the edit body. Slug is the name
// policies carry; Name is the label the console shows. ExpectedUpdatedAt is
// the edit's precondition: the updated_at the console read the list at.
type destinationGroupRequest struct {
	Slug              string     `json:"slug"`
	Name              string     `json:"name"`
	Domains           []string   `json:"domains"`
	Kind              string     `json:"kind"`
	AccountKind       string     `json:"account_kind"`
	ExpectedUpdatedAt *time.Time `json:"expected_updated_at,omitempty"`
}

// destinationGroupSlugRE mirrors 0099's check constraint so a malformed slug
// is a 400 with a readable answer rather than a database error.
var destinationGroupSlugRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,62}$`)

// destinationLabelRE is one DNS label: letters, digits and inner hyphens.
var destinationLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// destinationHostPattern checks one host pattern the way the endpoint can
// match it (policy.DomainMatches): an exact host name, a "*." wildcard over
// a domain, or an exact IP address. It answers the normalised pattern, or an
// error that says what is wrong in words an administrator can act on.
//
// A single-label name ("intranet", "a") is refused: it is almost always a
// typo or a word split out of a sentence, and it would match any internal
// host of that name. A CIDR range is refused because the matcher compares
// hosts exactly and would never match it. A space is refused rather than
// split on, so "not a host!!" is one bad entry, not three hosts.
func destinationHostPattern(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", errors.New("a host is empty")
	}
	if len(d) > 253 {
		return "", fmt.Errorf("%q is longer than a host name can be (253 characters)", truncateForError(d))
	}
	if strings.ContainsAny(d, " \t\r\n") {
		return "", fmt.Errorf("%q has a space in it; enter one host per line", truncateForError(d))
	}
	if strings.Contains(d, "/") {
		if _, _, err := net.ParseCIDR(d); err == nil {
			return "", fmt.Errorf("%q is an address range; ranges are not matched, so list each address", d)
		}
		return "", fmt.Errorf("%q is not a host name; enter just the host, such as files.example.com", truncateForError(d))
	}
	if ip := net.ParseIP(strings.Trim(d, "[]")); ip != nil {
		return ip.String(), nil
	}
	for _, r := range d {
		if r > 127 {
			return "", fmt.Errorf("%q has non-ASCII letters; enter its xn-- (punycode) form", truncateForError(d))
		}
	}
	name, wildcard := strings.CutPrefix(d, "*.")
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		if wildcard {
			return "", fmt.Errorf("%q would cover a whole top-level domain; name a domain such as *.example.com", d)
		}
		return "", fmt.Errorf("%q is not a full host name; use a name with a dot, such as files.example.com", truncateForError(d))
	}
	for _, l := range labels {
		if !destinationLabelRE.MatchString(l) {
			return "", fmt.Errorf("%q is not a valid host name: use letters, digits, hyphens and dots, or *.example.com for every subdomain", truncateForError(d))
		}
	}
	if tld := labels[len(labels)-1]; strings.Trim(tld, "0123456789") == "" {
		return "", fmt.Errorf("%q is neither a host name nor an IP address", truncateForError(d))
	}
	return d, nil
}

// truncateForError keeps a pasted paragraph out of an error message.
func truncateForError(s string) string {
	if utf8.RuneCountInString(s) <= 60 {
		return s
	}
	return string([]rune(s)[:57]) + "..."
}

// destinationGroupFromRequest validates a create or edit body and answers
// the group to store, or a readable 400 message.
func destinationGroupFromRequest(req destinationGroupRequest) (store.DestinationGroup, string) {
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if !destinationGroupSlugRE.MatchString(slug) {
		return store.DestinationGroup{}, "slug: 2-63 lower-case letters, digits, - or _, starting with a letter"
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 80 {
		return store.DestinationGroup{}, "name: 1-80 characters"
	}
	// A repeat is a typo and is dropped; a blank entry matches nothing
	// (policy.domainMatch) and is dropped too. Anything else must be a host
	// the endpoint can match, or the whole save is refused and says which.
	domains := make([]string, 0, len(req.Domains))
	seen := map[string]bool{}
	for _, raw := range req.Domains {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		d, err := destinationHostPattern(raw)
		if err != nil {
			return store.DestinationGroup{}, "domains: " + err.Error()
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		domains = append(domains, d)
	}
	kind := req.Kind
	if kind != "" && !slices.Contains(policy.DestinationKinds, kind) {
		return store.DestinationGroup{}, "kind: one of " + strings.Join(policy.DestinationKinds, ", ") + ", or empty"
	}
	accountKind := req.AccountKind
	if accountKind == "" {
		accountKind = "mixed"
	}
	if accountKind != "personal" && accountKind != "corporate" && accountKind != "mixed" {
		return store.DestinationGroup{}, "account_kind: personal, corporate or mixed"
	}
	if len(domains) == 0 && kind == "" {
		return store.DestinationGroup{}, "a group matches on its host patterns, a kind, or both -- not neither"
	}
	return store.DestinationGroup{Slug: slug, Name: name, Domains: domains, Kind: kind, AccountKind: accountKind}, ""
}

// writeDestinationGroupExists answers a create (or a rename) whose slug or
// name another list already has: 409, naming the list so the console can
// offer to open it instead.
func writeDestinationGroupExists(w http.ResponseWriter, r *http.Request, existing store.DestinationGroup) {
	writeErrorCode(w, r, http.StatusConflict, "destination_group_exists",
		fmt.Sprintf("A list named %q already exists; open it instead.", existing.Name),
		map[string]any{"existing": existing})
}

// handleListDestinationGroups lists the tenant's groups.
//
// GET /api/v1/destination-groups
func (s *Server) handleListDestinationGroups(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	groups, err := s.db.ListDestinationGroups(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"groups": groups})
}

// handleCreateDestinationGroup creates a new group. A slug or name that is
// already taken is a 409 that names the existing list: create never
// replaces, so "New list" with a name in use cannot overwrite the hosts
// every policy naming that list relies on.
//
// POST /api/v1/destination-groups
func (s *Server) handleCreateDestinationGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	var req destinationGroupRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	g, msg := destinationGroupFromRequest(req)
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	g.TenantID, g.CreatedBy = p.TenantID, &p.UserID

	group, err := s.db.CreateDestinationGroup(r.Context(), g)
	var exists *store.ErrDestinationGroupExists
	if errors.As(err, &exists) {
		writeDestinationGroupExists(w, r, exists.Existing)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "destination_group.create", "destination_group", group.Slug, map[string]any{
		"name": group.Name, "domains": len(group.Domains), "kind": group.Kind,
		"account_kind": group.AccountKind,
	})
	writeJSON(w, r, http.StatusCreated, map[string]any{"group": group})
}

// handleUpdateDestinationGroup replaces an existing group, matched by the
// slug in the path: the explicit edit path, and the only one that replaces.
// expected_updated_at is required -- the updated_at the caller read the list
// at -- and a list changed since then is a 409 carrying the current list,
// so two administrators editing one list never lose each other's hosts.
//
// PUT /api/v1/destination-groups/{slug}
func (s *Server) handleUpdateDestinationGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	var req destinationGroupRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	pathSlug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	if req.Slug == "" {
		req.Slug = pathSlug
	}
	if strings.ToLower(strings.TrimSpace(req.Slug)) != pathSlug {
		writeError(w, r, http.StatusBadRequest, "slug: a list's slug cannot be changed; create a new list instead")
		return
	}
	if req.ExpectedUpdatedAt == nil {
		writeError(w, r, http.StatusBadRequest,
			"expected_updated_at: send the updated_at you read the list at, so a change made since is not overwritten")
		return
	}
	g, msg := destinationGroupFromRequest(req)
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	g.TenantID = p.TenantID

	before, err := s.db.GetDestinationGroup(r.Context(), p.TenantID, g.Slug)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	group, err := s.db.UpdateDestinationGroup(r.Context(), g, req.ExpectedUpdatedAt)
	var stale *store.ErrDestinationGroupStale
	if errors.As(err, &stale) {
		writeErrorCode(w, r, http.StatusConflict, "destination_group_stale",
			fmt.Sprintf("Someone else changed %q after you opened it. Nothing was saved; the list has been reloaded, so make your change again.", stale.Current.Name),
			map[string]any{"current": stale.Current})
		return
	}
	var exists *store.ErrDestinationGroupExists
	if errors.As(err, &exists) {
		writeDestinationGroupExists(w, r, exists.Existing)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	added, removed := diffHosts(before.Domains, group.Domains)
	detail := map[string]any{
		"name": group.Name, "domains": len(group.Domains), "kind": group.Kind,
		"account_kind": group.AccountKind,
	}
	if len(added) > 0 {
		detail["added"] = added
	}
	if len(removed) > 0 {
		detail["removed"] = removed
	}
	if before.Name != group.Name {
		detail["renamed_from"] = before.Name
	}
	s.auditOn(r, p, "destination_group.put", "destination_group", group.Slug, detail)
	writeJSON(w, r, http.StatusOK, map[string]any{"group": group})
}

// diffHosts answers which patterns an edit added and removed, for the audit
// row: "who took chatgpt.com off the GenAI list" is the question it answers.
func diffHosts(before, after []string) (added, removed []string) {
	for _, d := range after {
		if !slices.Contains(before, d) {
			added = append(added, d)
		}
	}
	for _, d := range before {
		if !slices.Contains(after, d) {
			removed = append(removed, d)
		}
	}
	return added, removed
}

// handleDeleteDestinationGroup removes a group, refusing while an enabled
// policy names it: the rule would expand to nothing and silently stop
// matching, the same 409 shape dataset and fingerprint deletes answer.
//
// DELETE /api/v1/destination-groups/{slug}
func (s *Server) handleDeleteDestinationGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))

	using, err := s.db.EnabledPoliciesNamingGroup(r.Context(), p.TenantID, slug)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(using) > 0 {
		writeError(w, r, http.StatusConflict, inUseMessage("destination group", slug, using))
		return
	}
	if err := s.db.DeleteDestinationGroup(r.Context(), p.TenantID, slug); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "destination_group.delete", "destination_group", slug, nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": slug})
}

// handleTestDestinationURL answers "which of my groups cover this URL?"
//
// GET /api/v1/destination-groups/test?url=<url or host>
//
// The answer is computed with the endpoint's own host matcher
// (policy.DomainMatches), not a looser one: a tester that disagreed with the
// evaluator would tell an administrator a group catches a destination the
// fleet would let through, which is the tool doing the one thing it must not
// do. Every group comes back, matched or not, so the console can light up
// the hits and say which patterns made them.
func (s *Server) handleTestDestinationURL(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	host, err := hostForTest(r.URL.Query().Get("url"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	groups, err := s.db.ListDestinationGroups(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	type testRow struct {
		Slug      string   `json:"slug"`
		Name      string   `json:"name"`
		Matched   bool     `json:"matched"`
		ByPattern []string `json:"by_pattern,omitempty"`
	}
	rows := make([]testRow, 0, len(groups))
	for _, g := range groups {
		row := testRow{Slug: g.Slug, Name: g.Name}
		for _, d := range g.Domains {
			if policy.DomainMatches(d, host) {
				row.Matched = true
				row.ByPattern = append(row.ByPattern, d)
			}
		}
		rows = append(rows, row)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"url": r.URL.Query().Get("url"), "host": host, "groups": rows,
	})
}

// hostForTest pulls the host out of a pasted URL or bare host.
//
// "https://chat.openai.com/ask" and "chat.openai.com:8443" both yield
// chat.openai.com: host matching is by host, not endpoint, so the port is
// dropped. Anything that is not an absolute URL is read as a bare host --
// the tester's whole point is pasting what the admin saw. An empty input is
// refused rather than matched against "", which would let "*.example.com"
// answer a question nobody asked.
func hostForTest(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("url: nothing was entered")
	}
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, ':'); i >= 0 {
		rest = rest[:i]
	}
	host := strings.ToLower(strings.TrimSpace(rest))
	if host == "" {
		return "", errors.New("url: no host found")
	}
	return host, nil
}
