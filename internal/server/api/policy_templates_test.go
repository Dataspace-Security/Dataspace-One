package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

// The template catalogue's endpoint, through the fixture: the route is
// registered, it is a read every role may take, and the answer the gallery
// is built from has the shape the console's lib/api client decodes. The
// catalogue's own rules -- every document passes the policy validator, every
// name is in the built-in vocabulary, the country filter keeps only the
// scoped pack -- run without a database, in
// policy_templates_validation_test.go.

type templateDoc struct {
	Match  map[string]any `json:"match"`
	Action struct {
		Verdict string `json:"verdict"`
	} `json:"action"`
}

// getTemplates runs the endpoint and decodes the packs.
func getTemplates(t *testing.T, f *fixture, target, token string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, target, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s as %s: %d %s", target, token, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

// templatePacks indexes the response's packs by id.
func templatePacks(t *testing.T, body map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	raw, _ := body["packs"].([]any)
	if raw == nil {
		t.Fatalf("no packs in %v", body)
	}
	for _, p := range raw {
		pack := p.(map[string]any)
		out[pack["id"].(string)] = pack
	}
	return out
}

// The unfiltered read: the DPDP pack leads, every pack reports a count that
// is its own, and the total is the sum of them -- the number the gallery's
// header shows.
func TestPolicyTemplatesEndpointReportsTheCatalogue(t *testing.T) {
	f := newFixture(t)

	body := getTemplates(t, f, "/api/v1/policy-templates", "token-a")
	packs := templatePacks(t, body)

	// The catalogue's first pack is the country one, and it leads the
	// answer: the console renders the packs in the order the server sent.
	rawPacks, _ := body["packs"].([]any)
	if len(rawPacks) == 0 {
		t.Fatal("the unfiltered catalogue has no packs")
	}
	if first := rawPacks[0].(map[string]any)["id"]; first != "dpdp" {
		t.Errorf("the first pack is %v, want the DPDP pack first", first)
	}
	if dpdp := packs["dpdp"]; dpdp["country"] != "india" {
		t.Errorf("the DPDP pack's country = %v, want india", dpdp["country"])
	}

	// Count is the number of templates the filter kept, and the sum of the
	// packs' own counts: the two numbers must agree, or the gallery's
	// header and its cards disagree with each other.
	kept := 0
	for _, p := range packs {
		tpls, _ := p["templates"].([]any)
		if p["count"] != float64(len(tpls)) {
			t.Errorf("pack %v reports count %v but carries %d templates",
				p["id"], p["count"], len(tpls))
		}
		kept += len(tpls)
	}
	if int(body["count"].(float64)) != kept {
		t.Errorf("count = %v, want the packs' total %d", body["count"], kept)
	}
	if int(body["count"].(float64)) < 50 {
		t.Errorf("the catalogue carries %d templates, want at least 50", int(body["count"].(float64)))
	}

	// The countries list is what the console's filter control is built
	// from: every entry the catalogue has, nothing it does not.
	countries, _ := body["countries"].([]any)
	if len(countries) == 0 {
		t.Error("the catalogue reports no country")
	}
	for _, c := range countries {
		if c.(string) != "india" {
			t.Errorf("countries has %v, which the catalogue does not carry", c)
		}
	}
}

// Every template's document is one the editor can pre-fill: it decodes, it
// carries a verdict, and its match is not empty. A document that would be
// refused at publish time is a catalogue bug, not the gallery's.
func TestPolicyTemplateDocumentsArePreFillsTheEditorCanTake(t *testing.T) {
	f := newFixture(t)
	body := getTemplates(t, f, "/api/v1/policy-templates", "token-a")

	for _, p := range templatePacks(t, body) {
		for _, raw := range p["templates"].([]any) {
			tpl := raw.(map[string]any)
			doc, ok := tpl["document"].(map[string]any)
			if !ok {
				t.Errorf("template %v has no document", tpl["id"])
				continue
			}
			var decoded templateDoc
			if err := json.Unmarshal(mustMarshal(t, doc), &decoded); err != nil {
				t.Errorf("template %v's document does not decode: %v", tpl["id"], err)
				continue
			}
			if decoded.Action.Verdict == "" {
				t.Errorf("template %v's document has no verdict", tpl["id"])
			}
			if decoded.Match == nil || len(decoded.Match) == 0 {
				t.Errorf("template %v's document has an empty match", tpl["id"])
			}
		}
	}
}

// The country filter narrows to the market: india keeps the DPDP pack and
// nothing else, and a market the catalogue has no pack for keeps nothing --
// the answer is an empty catalogue, not an error.
func TestPolicyTemplateCountryFilterKeepsOnlyTheMarket(t *testing.T) {
	f := newFixture(t)

	india := getTemplates(t, f, "/api/v1/policy-templates?country=india", "token-a")
	packs := templatePacks(t, india)
	if _, ok := packs["dpdp"]; !ok {
		t.Error("the india filter dropped the DPDP pack")
	}
	if len(packs) != 1 {
		t.Errorf("the india filter keeps %d packs, want only the DPDP one: %v",
			len(packs), packs)
	}
	if int(india["count"].(float64)) == 0 {
		t.Error("the india filter kept no template")
	}

	// Upper case is the same filter: the console's control may send either.
	same := getTemplates(t, f, "/api/v1/policy-templates?country=INDIA", "token-a")
	if int(same["count"].(float64)) != int(india["count"].(float64)) {
		t.Error("the country filter is not case-insensitive")
	}

	empty := getTemplates(t, f, "/api/v1/policy-templates?country=us", "token-a")
	if int(empty["count"].(float64)) != 0 {
		t.Error("a market with no pack kept templates")
	}
	if rawPacks, _ := empty["packs"].([]any); rawPacks != nil && len(rawPacks) != 0 {
		t.Error("a market with no pack answered with packs")
	}
}

// A read is a read: every role takes it, an anonymous caller does not, and
// two tenants read the same catalogue, because it is the product's content,
// not one tenant's state.
func TestPolicyTemplatesAreReadableByEveryRole(t *testing.T) {
	f := newFixture(t)

	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor", "token-b"} {
		if rec := f.do(t, http.MethodGet, "/api/v1/policy-templates", token); rec.Code != http.StatusOK {
			t.Errorf("%s got %d, want 200: %s", token, rec.Code, rec.Body)
		}
	}
	if rec := f.do(t, http.MethodGet, "/api/v1/policy-templates", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("anonymous got %d, want 401", rec.Code)
	}

	// The same answer, on both tenants.
	a := getTemplates(t, f, "/api/v1/policy-templates", "token-a")
	b := getTemplates(t, f, "/api/v1/policy-templates", "token-b")
	if int(a["count"].(float64)) != int(b["count"].(float64)) {
		t.Error("the catalogue differs between tenants")
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}
