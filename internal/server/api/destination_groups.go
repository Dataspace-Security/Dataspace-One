package api

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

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

// destinationGroupRequest is the create-or-replace body. Slug is the name
// policies carry; Name is the label the console shows.
type destinationGroupRequest struct {
	Slug        string   `json:"slug"`
	Name        string   `json:"name"`
	Domains     []string `json:"domains"`
	Kind        string   `json:"kind"`
	AccountKind string   `json:"account_kind"`
}

// destinationGroupSlugRE mirrors 0099's check constraint so a malformed slug
// is a 400 with a readable answer rather than a database error.
var destinationGroupSlugRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,62}$`)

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

// handlePutDestinationGroup creates or replaces a group, matched by slug.
//
// PUT /api/v1/destination-groups
func (s *Server) handlePutDestinationGroup(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}

	var req destinationGroupRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}

	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if !destinationGroupSlugRE.MatchString(slug) {
		writeError(w, r, http.StatusBadRequest,
			"slug: 2-63 lower-case letters, digits, - or _, starting with a letter")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 80 {
		writeError(w, r, http.StatusBadRequest, "name: 1-80 characters")
		return
	}
	// A pattern list with a blank or a repeat in it is a typo, and an empty
	// pattern matches nothing anyway (policy.domainMatch), so both are
	// dropped rather than stored.
	domains := make([]string, 0, len(req.Domains))
	seen := map[string]bool{}
	for _, d := range req.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		domains = append(domains, d)
	}
	kind := req.Kind
	if kind != "" && !slices.Contains(policy.DestinationKinds, kind) {
		writeError(w, r, http.StatusBadRequest, "kind: one of "+
			strings.Join(policy.DestinationKinds, ", ")+", or empty")
		return
	}
	accountKind := req.AccountKind
	if accountKind == "" {
		accountKind = "mixed"
	}
	if accountKind != "personal" && accountKind != "corporate" && accountKind != "mixed" {
		writeError(w, r, http.StatusBadRequest, "account_kind: personal, corporate or mixed")
		return
	}
	if len(domains) == 0 && kind == "" {
		writeError(w, r, http.StatusBadRequest,
			"a group matches on its host patterns, a kind, or both -- not neither")
		return
	}

	group, err := s.db.PutDestinationGroup(r.Context(), store.DestinationGroup{
		TenantID: p.TenantID, Slug: slug, Name: name,
		Domains: domains, Kind: kind, AccountKind: accountKind, CreatedBy: &p.UserID,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "destination_group.put", "destination_group", group.Slug, map[string]any{
		"name": group.Name, "domains": len(group.Domains), "kind": group.Kind,
		"account_kind": group.AccountKind,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"group": group})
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
