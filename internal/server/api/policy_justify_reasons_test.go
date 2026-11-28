package api

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
)

// action.reasons: the choices a Justify prompt offers. Exercised through
// validate directly, like the other publish-time refusals, because none of
// them needs a database.

func justifyRequest(verdict policy.Verdict, reasons ...string) policyRequest {
	req := policyDocument(policy.Condition{Channel: []policy.Channel{policy.BrowserUpload}}, verdict)
	req.Document.Action.Reasons = reasons
	return req
}

func TestJustifyReasonsAreAccepted(t *testing.T) {
	err := justifyRequest(policy.Justify,
		"Business need, approved by manager",
		"Sending to the customer it belongs to",
		"False positive",
		"Other (explain)",
	).validate()
	if err != nil {
		t.Fatalf("a justify rule with four ordinary reasons was refused: %v", err)
	}
}

func TestNoReasonsIsAcceptedOnEveryVerdict(t *testing.T) {
	for _, v := range []policy.Verdict{policy.Log, policy.Warn, policy.Justify, policy.Block} {
		if err := justifyRequest(v).validate(); err != nil {
			t.Errorf("%s with no reasons was refused: %v", v, err)
		}
	}
}

func TestJustifyReasonsAreRefused(t *testing.T) {
	long := strings.Repeat("x", maxJustifyReasonBytes+1)
	many := make([]string, maxJustifyReasons+1)
	for i := range many {
		many[i] = "Reason " + string(rune('A'+i))
	}
	cases := map[string]struct {
		req  policyRequest
		want string
	}{
		"on a block verdict": {justifyRequest(policy.Block, "Business need"), "only a justify verdict"},
		"on a warn verdict":  {justifyRequest(policy.Warn, "Business need"), "only a justify verdict"},
		"blank":              {justifyRequest(policy.Justify, "  "), "blank"},
		"padded":             {justifyRequest(policy.Justify, " Business need"), "spaces"},
		"too long":           {justifyRequest(policy.Justify, long), "longer than"},
		"too many":           {justifyRequest(policy.Justify, many...), "at most"},
		"duplicate by case":  {justifyRequest(policy.Justify, "False positive", "false positive"), "twice"},
		"control character":  {justifyRequest(policy.Justify, "Business\nneed"), "control character"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := c.req.validate()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want one mentioning %q", err, c.want)
			}
		})
	}
}
