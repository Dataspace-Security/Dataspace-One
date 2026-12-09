package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
)

// The console's guided editor (web/console/src/lib/policyForm.ts) now sends
// every selector the evaluator acts on -- several detectors under an `any`,
// a destination with all five of its fields or negated as an allowlist,
// users, devices, applications, exact-match datasets and fingerprints, and
// every action modifier -- where it used to send a channel and one detector.
// These tests pin down that the server accepts each of those shapes and
// stores them verbatim, and that the two vocabularies the editor offers as
// chips (channels and destination kinds) are the ones the server will take.
//
// The vocabulary checks are new to validate(). A channel outside
// policy.Channel's constants or a destination kind outside
// policy.DestinationKinds was accepted, compiled, signed and shipped, and
// could never fire -- the same silent failure conditionIsFeedable already
// refuses for a selector nothing fills.

// editorPolicy is a policy as the editor posts it: every action field
// present, zero values included, the way the server echoes them.
func editorPolicy(match map[string]any, action map[string]any) map[string]any {
	full := map[string]any{
		"verdict": "block", "notify_user": true, "message": "",
		"create_incident": true, "capture_evidence": "",
		"redact_content": false, "sanitize_attachment": false,
	}
	for k, v := range action {
		full[k] = v
	}
	return map[string]any{
		"name":       "a rule the editor would write",
		"severity":   "high",
		"eval_order": 20,
		"enabled":    false,
		"document":   map[string]any{"match": match, "action": full},
	}
}

func TestEveryShapeTheEditorWritesIsAcceptedAndStoredVerbatim(t *testing.T) {
	cases := map[string]struct {
		match  map[string]any
		action map[string]any
	}{
		"a destination with every field": {
			match: map[string]any{"all": []any{
				map[string]any{"channel": []string{"usb", "print"}},
				map[string]any{"destination": map[string]any{
					"kinds":    []string{"removable", "printer"},
					"domains":  []string{"*.dropbox.com"},
					"usb_vids": []string{"0781"},
					"usb_pids": []string{"5583"},
					"serials":  []string{"4C530001230512114352"},
				}},
			}},
		},
		"a destination allowlist written as not": {
			match: map[string]any{"all": []any{
				map[string]any{"channel": []string{"browser_upload"}},
				map[string]any{"not": map[string]any{"destination": map[string]any{
					"kinds": []string{"internal"}, "domains": []string{"*.acme.in"},
				}}},
			}},
		},
		"several detectors any of which may hit": {
			match: map[string]any{"all": []any{
				map[string]any{"channel": []string{"email"}},
				map[string]any{"any": []any{
					map[string]any{"data": map[string]any{"detector": "aadhaar", "min_count": 5}},
					map[string]any{"data": map[string]any{"detector": "pan", "min_count": 1, "min_confidence": 0.6}},
				}},
			}},
		},
		"several detectors that must all hit": {
			match: map[string]any{"all": []any{
				map[string]any{"data": map[string]any{"detector": "aadhaar", "min_count": 1}},
				map[string]any{"data": map[string]any{"detector": "in_mobile", "min_count": 1}},
				map[string]any{"data": map[string]any{"label": "RESTRICTED"}},
			}},
		},
		"an exact-match dataset and a fingerprint": {
			match: map[string]any{"all": []any{
				map[string]any{"data": map[string]any{"dataset": "customers", "min_records": 2, "min_fields": 3}},
				map[string]any{"data": map[string]any{"fingerprint": "board-minutes", "min_similarity": 0.7}},
			}},
		},
		"users, devices and applications": {
			match: map[string]any{"all": []any{
				map[string]any{"subject": map[string]any{"users": []string{"priya.n@acme.in"}}},
				map[string]any{"device": map[string]any{"ids": []string{"dev-1"}, "os": []string{"windows"}}},
				map[string]any{"application": map[string]any{"processes": []string{"winword.exe"}}},
			}},
		},
		"redaction with redacted evidence on ai_prompt": {
			match: map[string]any{"channel": []string{"ai_prompt"}},
			action: map[string]any{
				"verdict": "warn", "redact_content": true, "capture_evidence": "redacted",
				"notify_user": false, "create_incident": false,
			},
		},
		"sanitising an upload": {
			match:  map[string]any{"channel": []string{"browser_upload"}},
			action: map[string]any{"sanitize_attachment": true},
		},
		"approve on the browser channel": {
			match:  map[string]any{"channel": []string{"browser_upload", "ai_prompt"}},
			action: map[string]any{"verdict": "approve"},
		},
		"an allow rule, the read half of a read-only device pair": {
			match:  map[string]any{"all": []any{map[string]any{"channel": []string{"usb"}}, map[string]any{"operation": []string{"read"}}}},
			action: map[string]any{"verdict": "allow", "notify_user": false, "create_incident": false},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			// A rule may only name a dataset or fingerprint the tenant has
			// uploaded (policy_references_test.go), so the shape that names
			// both needs them to exist first.
			csv, _ := customerCSV(3)
			if up := f.upload(t, "token-a", "customers", 3, csv); up.Code != http.StatusCreated {
				t.Fatalf("upload dataset = %d %s", up.Code, up.Body)
			}
			doc := strings.Repeat("The board resolved to approve the quarterly results and the dividend. ", 20)
			if up := f.uploadFingerprint(t, "token-a", "board-minutes", doc); up.Code != http.StatusCreated {
				t.Fatalf("upload fingerprint = %d %s", up.Code, up.Body)
			}
			body := editorPolicy(tc.match, tc.action)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", body)
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d, want 201: %s", rec.Code, rec.Body)
			}
			id := decode(t, rec.Body)["ID"].(string)

			got := f.do(t, http.MethodGet, "/api/v1/policies/"+id, "token-a")
			if got.Code != http.StatusOK {
				t.Fatalf("get = %d: %s", got.Code, got.Body)
			}
			stored := decode(t, got.Body)["document"]
			want := body["document"]
			// Compared through JSON so []string and []any read the same.
			if canon(t, stored) != canon(t, want) {
				t.Errorf("the stored document is not what the editor sent\n sent: %s\n got:  %s",
					canon(t, want), canon(t, stored))
			}
			if f.countAudit(t, "policy.create") != 1 {
				t.Errorf("no policy.create audit row")
			}
		})
	}
}

// canon renders a decoded JSON value in a stable form for comparison.
func canon(t *testing.T, v any) string {
	t.Helper()
	// Round-trip through JSON so maps print with sorted keys and numbers
	// normalise (json.Marshal sorts map keys).
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var back any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(back)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// "file" is not in this list any more: the agent's file watcher reports it and
// the decision loop passes the observation's channel straight through, so a rule
// scoped to it fires (see TestAPolicyMayBeScopedToTheFileChannel).
func TestAChannelNoAgentReportsIsRefused(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"ingest's own removable spelling": {"channel": []string{"removable"}},
		"a typo":                          {"channel": []string{"USB"}},
		"nested under all": {"all": []any{
			map[string]any{"channel": []string{"usb", "floppy"}},
		}},
		"nested under any": {"any": []any{
			map[string]any{"channel": []string{"usb"}},
			map[string]any{"channel": []string{"floppy"}},
		}},
		"nested under not": {"not": map[string]any{"channel": []string{"floppy"}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(match))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400: a channel no observation carries was stored\n%s",
					rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "ai_prompt") {
				t.Errorf("the refusal does not list the channels that exist: %s", rec.Body)
			}
		})
	}
}

func TestADestinationKindOutsideTheVocabularyIsRefused(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(map[string]any{
		"destination": map[string]any{"kinds": []string{"domain"}},
	}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("create = %d, want 400: a kind no destination carries was stored\n%s",
			rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "removable") {
		t.Errorf("the refusal does not list the kinds that exist: %s", rec.Body)
	}

	// The negated form the editor writes for an allowlist is checked too.
	rec = f.postJSON(t, "/api/v1/policies", "token-a", policyWith(map[string]any{
		"not": map[string]any{"destination": map[string]any{"kinds": []string{"domain"}}},
	}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("create (not) = %d, want 400\n%s", rec.Code, rec.Body)
	}
}

func TestAThresholdNothingCanClearIsRefused(t *testing.T) {
	for name, data := range map[string]map[string]any{
		"confidence above 1": {"detector": "aadhaar", "min_confidence": 1.5},
		"similarity above 1": {"fingerprint": "memo", "min_similarity": 2},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(map[string]any{"data": data}))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400: a threshold no scan can clear was stored\n%s",
					rec.Code, rec.Body)
			}
		})
	}

	// Exactly 1 is a legitimate, if strict, bar.
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(map[string]any{
		"data": map[string]any{"detector": "aadhaar", "min_confidence": 1},
	}))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, want 201: %s", rec.Code, rec.Body)
	}
}

func TestEditorShapedPolicyNeedsAnAdmin(t *testing.T) {
	f := newFixture(t)
	body := editorPolicy(map[string]any{"channel": []string{"usb"}}, nil)
	for token, want := range map[string]int{
		"token-a-analyst": http.StatusForbidden,
		"token-a-auditor": http.StatusForbidden,
		"":                http.StatusUnauthorized,
	} {
		rec := f.postJSON(t, "/api/v1/policies", token, body)
		if rec.Code != want {
			t.Errorf("token %q: create = %d, want %d", token, rec.Code, want)
		}
	}
}

// consoleList reads one `export const NAME = [...] as const;` list of string
// literals, or `value: "..."` entries, out of the editor's logic module.
func consoleList(t *testing.T, src []byte, constName string) []string {
	t.Helper()
	block := regexp.MustCompile(
		`(?s)export const ` + constName + ` = \[(.*?)\] as const;`).FindSubmatch(src)
	if block == nil {
		t.Fatalf("%s is not declared in web/console/src/lib/policyForm.ts any more", constName)
	}
	var out []string
	if strings.Contains(string(block[1]), "value:") {
		for _, m := range regexp.MustCompile(`value: "([a-z_]+)"`).FindAllSubmatch(block[1], -1) {
			out = append(out, string(m[1]))
		}
		return out
	}
	for _, m := range regexp.MustCompile(`"([a-z_]+)"`).FindAllSubmatch(block[1], -1) {
		out = append(out, string(m[1]))
	}
	return out
}

// TestTheEditorsVocabularyMatchesTheServer keeps the editor's hard-coded
// chip lists in step with what validate() accepts, the way
// TestTheConsoleFilterOffersOnlyRealChannels does for the event filter. The
// lists are hard-coded in the client on purpose, which means they can
// drift: a channel the editor offers and the server refuses is a 400 on
// save; a channel the server accepts and the editor omits is a rule that
// can only be written by hand.
func TestTheEditorsVocabularyMatchesTheServer(t *testing.T) {
	src, err := os.ReadFile("../../../web/console/src/lib/policyForm.ts")
	if err != nil {
		t.Fatalf("read the editor's logic module: %v", err)
	}

	channels := consoleList(t, src, "POLICY_CHANNELS")
	for _, ch := range []policy.Channel{
		policy.USB, policy.Print, policy.Clipboard, policy.BrowserUpload, policy.Email,
		policy.CloudSync, policy.NetworkShare, policy.Archive, policy.Screenshot,
		policy.AIPrompt, policy.AIResponse, policy.FIM,
	} {
		if !listHas(channels, string(ch)) {
			t.Errorf("the policy model has channel %q but the editor does not offer it", ch)
		}
	}
	for _, ch := range channels {
		f := newFixture(t)
		rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(map[string]any{
			"channel": []string{ch},
		}))
		if rec.Code != http.StatusCreated {
			t.Errorf("the editor offers channel %q, which the server refuses: %s", ch, rec.Body)
		}
	}

	verdicts := consoleList(t, src, "POLICY_VERDICTS")
	for _, v := range verdicts {
		f := newFixture(t)
		// approve needs a channel it can hold; the browser channel satisfies
		// every verdict's channel rule, so it is the one to probe with.
		rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
			"name": "verdict " + v, "severity": "low",
			"document": map[string]any{
				"match":  map[string]any{"channel": []string{"browser_upload"}},
				"action": map[string]any{"verdict": v},
			},
		})
		if rec.Code != http.StatusCreated {
			t.Errorf("the editor offers verdict %q, which the server refuses: %s", v, rec.Body)
		}
	}
	for _, v := range []policy.Verdict{policy.Allow, policy.Log, policy.Warn, policy.Justify,
		policy.Approve, policy.Block, policy.Quarantine} {
		if !listHas(verdicts, string(v)) {
			t.Errorf("the policy model has verdict %q but the editor does not offer it", v)
		}
	}
}

// TestTheEditorsSafeChannelListsMatchTheServer: the editor disables redact,
// sanitise and approve outside the channels it believes have the machinery
// for them, and explains why. Those lists must be the server's own
// (redactSafeChannels, sanitizeSafeChannels, approvalSafeChannels), or the
// explanation lies in one direction or the other. Proven by probing: a rule
// scoped to each listed channel publishes; one scoped to any other channel
// the editor offers is refused.
func TestTheEditorsSafeChannelListsMatchTheServer(t *testing.T) {
	src, err := os.ReadFile("../../../web/console/src/lib/policyForm.ts")
	if err != nil {
		t.Fatalf("read the editor's logic module: %v", err)
	}
	channels := consoleList(t, src, "POLICY_CHANNELS")

	for constName, action := range map[string]map[string]any{
		"REDACT_SAFE_CHANNELS":   {"verdict": "block", "redact_content": true},
		"SANITIZE_SAFE_CHANNELS": {"verdict": "block", "sanitize_attachment": true},
		"APPROVE_SAFE_CHANNELS":  {"verdict": "approve"},
	} {
		safe := consoleList(t, src, constName)
		if len(safe) == 0 {
			t.Fatalf("%s is empty", constName)
		}
		for _, ch := range channels {
			// One subtest per probe, so each fixture's connections are
			// released before the next opens: the probes outnumber what the
			// test database allows at once.
			t.Run(constName+"/"+ch, func(t *testing.T) {
				f := newFixture(t)
				rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
					"name": fmt.Sprintf("%s on %s", constName, ch), "severity": "high",
					"document": map[string]any{
						"match":  map[string]any{"channel": []string{ch}},
						"action": action,
					},
				})
				listed := listHas(safe, ch)
				switch {
				case listed && rec.Code != http.StatusCreated:
					t.Errorf("%s lists %q but the server refuses it there: %s", constName, ch, rec.Body)
				case !listed && rec.Code != http.StatusBadRequest:
					t.Errorf("%s omits %q but the server accepts it there (%d); the editor's "+
						"explanation is wrong", constName, ch, rec.Code)
				}
			})
		}
	}
}

func listHas(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Encrypt is accepted now that the agent encrypts files with the workspace
// key (internal/filecrypt).
func TestAnEncryptVerdictIsAccepted(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a",
		policyWithVerdict(map[string]any{"channel": []string{"usb"}}, "encrypt"))
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("create = %d, want it accepted (body %s)", rec.Code, rec.Body)
	}
}
