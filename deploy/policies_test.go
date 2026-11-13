package deploy_test

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// examples/policies.json is the operator-facing starter set: the four rules a
// fresh deployment ships with. It is checked here rather than by hand,
// because a policy that decodes but names a value the evaluator's closed
// vocabularies do not contain compiles, signs, ships and can never fire --
// exactly the drift deploy_test.go already guards against for the compose
// manifests. The check is mechanical and type-based: the file must decode
// into the evaluator's own wire type, []policy.Policy, and every channel,
// operation, kind, verdict, severity and evidence mode it names must be one
// the evaluator knows.

var examplePolicies = []string{
	"DLP-POL-01-Email-OneDrive-DetectOnly",
	"DLP-POL-02-Block-Web-ShadowIT",
	"DLP-POL-03-Block-USB-Writes",
	"DLP-POL-04-Block-Phone-Bluetooth",
}

func TestExamplePoliciesDecodeAgainstTheEvaluatorType(t *testing.T) {
	raw, err := os.ReadFile("examples/policies.json")
	if err != nil {
		t.Fatalf("read examples/policies.json: %v", err)
	}

	var ps []policy.Policy
	if err := json.Unmarshal(raw, &ps); err != nil {
		t.Fatalf("examples/policies.json no longer decodes into []policy.Policy: %v", err)
	}
	if len(ps) != len(examplePolicies) {
		t.Fatalf("got %d example policies, want %d", len(ps), len(examplePolicies))
	}

	for i, p := range ps {
		if p.Name != examplePolicies[i] {
			t.Errorf("policy %d is %q, expected position %d to be %q", i, p.Name, i, examplePolicies[i])
		}
		checkExamplePolicy(t, p)
	}
}

func checkExamplePolicy(t *testing.T, p policy.Policy) {
	t.Helper()

	// Severity is stored on the policies table, not in the document, but the
	// file carries it so an importer can build the table row from the same
	// source; it must stay in the set the API accepts.
	if p.Severity != "low" && p.Severity != "medium" && p.Severity != "high" && p.Severity != "critical" {
		t.Errorf("%s: severity %q is not low, medium, high or critical", p.Name, p.Severity)
	}

	// The verdicts the evaluator's verdictRank accepts; encrypt has a schema
	// slot but no endpoint machinery, so the API refuses it and the example
	// set must not name it either.
	validVerdict := map[policy.Verdict]bool{
		policy.Allow: true, policy.Log: true, policy.Warn: true,
		policy.Justify: true, policy.Approve: true,
		policy.Block: true, policy.Quarantine: true,
	}
	if !validVerdict[p.Action.Verdict] {
		t.Errorf("%s: verdict %q is not one the API accepts", p.Name, p.Action.Verdict)
	}

	// full capture is refused at publish time; an operator copy-pasting this
	// file into the console must not hit a 400 on the starter set.
	switch p.Action.CaptureEvidence {
	case "", policy.EvidenceNone, policy.EvidenceRedacted:
	case policy.EvidenceFull:
		t.Errorf("%s: capture_evidence full is not available; use redacted", p.Name)
	default:
		t.Errorf("%s: capture_evidence %q is not none or redacted", p.Name, p.Action.CaptureEvidence)
	}

	checkExampleCondition(t, p.Match, p.Name)
}

func checkExampleCondition(t *testing.T, c policy.Condition, name string) {
	t.Helper()

	for _, sub := range c.All {
		checkExampleCondition(t, sub, name)
	}
	for _, sub := range c.Any {
		checkExampleCondition(t, sub, name)
	}
	if c.Not != nil {
		checkExampleCondition(t, *c.Not, name)
	}

	// The closed channel vocabulary; the API refuses anything outside it, so
	// the example set must not contain one either.
	validChannel := map[policy.Channel]bool{
		policy.USB: true, policy.Print: true, policy.Clipboard: true,
		policy.BrowserUpload: true, policy.Email: true, policy.CloudSync: true,
		policy.NetworkShare: true, policy.Archive: true, policy.Screenshot: true,
		policy.AIPrompt: true, policy.AIResponse: true, policy.FIM: true,
	}
	for _, ch := range c.Channel {
		if !validChannel[ch] {
			t.Errorf("%s: channel %q is not a channel the agent reports", name, ch)
		}
	}

	// Operations are free-form on the wire but only match anything when they
	// are a literal collector.Op* value; the example set must stay inside
	// that vocabulary.
	ops := []string{
		collector.OpCreate, collector.OpModify, collector.OpCopy,
		collector.OpRename, collector.OpDelete, collector.OpRead,
		collector.OpCopyOut, collector.OpPrint, collector.OpMount,
		collector.OpUpload, collector.OpPrompt, collector.OpPasteOut,
		collector.OpResponse, collector.OpIntegrityChanged,
		collector.OpIntegrityDeleted,
	}
	for _, op := range c.Operation {
		if !slices.Contains(ops, op) {
			t.Errorf("%s: operation %q is not a collector.Op* value", name, op)
		}
	}

	if d := c.Destination; d != nil {
		for _, k := range d.Kinds {
			if !slices.Contains(policy.DestinationKinds, k) {
				t.Errorf("%s: destination kind %q is not a kind the risk model knows; "+
					"a rule naming it matches nothing", name, k)
			}
		}
		for _, pat := range d.Domains {
			// domainMatch (internal/policy/eval.go) supports a single leading
			// "*." wildcard and exact hosts. A "*wetransfer.com" from the
			// original spec matched no host ever, because the evaluator
			// would compare it literally; guard against that form coming
			// back into the starter set.
			if strings.Contains(pat, "*") && !strings.HasPrefix(pat, "*.") {
				t.Errorf("%s: domain pattern %q is not literal and does not use the "+
					"supported '*.' prefix form; it would match nothing", name, pat)
			}
		}
	}

	if a := c.Application; a != nil {
		if len(a.Processes) == 0 && len(a.Publishers) == 0 && a.Signed == nil {
			t.Errorf("%s: an empty application selector matches nothing but is not "+
				"obviously so in a review", name)
		}
		// publishers needs code-signature inspection the endpoint does not
		// have; the API refuses it.
		if len(a.Publishers) > 0 {
			t.Errorf("%s: application.publishers is refused at publish time", name)
		}
	}
}

// Check the file parses as JSON at all, in case the decode above changes and
// a malformed file no longer reaches it.
func TestExamplePoliciesAreWellFormedJSON(t *testing.T) {
	raw, err := os.ReadFile("examples/policies.json")
	if err != nil {
		t.Fatalf("read examples/policies.json: %v", err)
	}
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("examples/policies.json is not valid JSON: %v", err)
	}
}
