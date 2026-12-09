package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/extract"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/simulate"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var validSeverities = map[string]bool{
	"low": true, "medium": true, "high": true, "critical": true,
}

type policyRequest struct {
	Name      string                `json:"name"`
	Severity  string                `json:"severity"`
	EvalOrder int                   `json:"eval_order"`
	Enabled   bool                  `json:"enabled"`
	Document  policy.PolicyDocument `json:"document"`
	// Description is the plain line the Policies list shows under the name
	// (0180). Nil leaves it as it is, so a client that predates it does not
	// wipe it on save.
	Description *string `json:"description,omitempty"`
	// TemplateID is the catalogue template a new policy was created from;
	// read on create only.
	TemplateID string `json:"template_id,omitempty"`
}

// validate rejects a policy the evaluator could not act on.
//
// The important one is the empty condition. policy.Condition.eval returns false
// for a node with nothing set, so an empty match is inert -- but an author who
// wrote one meant something, and silently storing a rule that can never fire is
// worse than refusing it. The verdict check is the same argument: a policy with
// no action is a policy that does nothing.
func (r policyRequest) validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return errors.New("name is required")
	}
	if len(r.Name) > 200 {
		return errors.New("name is too long")
	}
	if r.Severity != "" && !validSeverities[r.Severity] {
		return errors.New("severity must be low, medium, high, or critical")
	}
	if r.Document.Action.Verdict == "" {
		return errors.New("an action verdict is required")
	}
	if !validVerdict(r.Document.Action.Verdict) {
		return errors.New("unknown action verdict")
	}
	if err := conditionSingleFieldPerNode(r.Document.Match); err != nil {
		return err
	}
	// Run the specific checks before the catch-all: an author who set
	// data:{} (a pointer with nothing in it) or not:{} (the fleet-wide
	// block) gets a message naming the field, not "the condition is empty".
	if err := conditionNoEmptyLeaves(r.Document.Match); err != nil {
		return err
	}
	if conditionIsEmpty(r.Document.Match) {
		return errors.New("the match condition is empty, so this policy could never fire")
	}
	if err := conditionBeforeFailsSafe(r.Document.Match, r.Document.Action.Verdict); err != nil {
		return err
	}
	if err := conditionFileFailsSafe(r.Document.Match, r.Document.Action.Verdict); err != nil {
		return err
	}
	// Context conditions and scheduled activation (PRD 3.2, 3.1):
	// policy_context.go.
	if err := validateContextAndSchedule(r.Document); err != nil {
		return err
	}
	switch r.Document.Action.CaptureEvidence {
	case "", policy.EvidenceNone, policy.EvidenceRedacted, policy.EvidenceHash:
	case policy.EvidenceFull:
		// Full capture means regulated identifiers in plaintext in this
		// database. That needs the client-side encryption described in
		// protocol.Event.Evidence, which is not built. Rejecting it here is the
		// difference between a feature we have not shipped and a setting that
		// silently does something other than what it says.
		return errors.New("capture_evidence: full is not available yet; " +
			"use redacted, which sends masked values only, or hash, which sends none")
	default:
		return errors.New("capture_evidence must be none, hash or redacted")
	}
	if err := conditionIsFeedable(r.Document.Match); err != nil {
		return err
	}
	if err := validateMessageExtras(r.Document.Action); err != nil {
		return err
	}
	if err := conditionNamesKnownVocabulary(r.Document.Match); err != nil {
		return err
	}
	if r.Document.Action.Verdict == policy.Justify && conditionCanReachChannel(r.Document.Match, policy.AIResponse) {
		return errors.New("action.verdict: justify has nowhere to hold the operation open on the " +
			"ai_response channel -- the reply has already rendered by the time a KindResponse " +
			"request reaches the browser host, so there is nothing left to ask the user to " +
			"justify, and internal/agent/shim.go's browserDecider defers recording the event " +
			"until an answer that never arrives, losing it rather than merely leaving it " +
			"unenforced. Scope this rule's condition away from ai_response, or use a different " +
			"verdict")
	}
	if r.Document.Action.Verdict == policy.Approve && !conditionIsChannelSafe(r.Document.Match, approvalSafeChannels) {
		return errors.New("action.verdict: approve only has approval machinery that holds the operation on " +
			"the browser_upload, ai_prompt and print channels (a print job is held in the queue); on every other channel it silently " +
			"resolves to allow instead of holding or denying anything. Scope this rule's " +
			"condition to those channels, or use a different verdict")
	}
	if r.Document.Action.SanitizeAttachment && !conditionIsChannelSafe(r.Document.Match, sanitizeSafeChannels) {
		return errors.New("action.sanitize_attachment: only has synchronous rewrite machinery on " +
			"the browser_upload channel; on every other channel the file has nowhere synchronous " +
			"to send a disarmed copy back to, so it is evaluated and has no observable effect. " +
			"Scope this rule's condition to that channel, or turn sanitize_attachment off")
	}
	// A warn notice or a justify prompt can only be shown where there is a
	// surface to show it (promptSafeChannels: the browser host and the webmail
	// add-in). A rule whose condition can reach anything else -- a USB copy,
	// a print job, a clipboard paste the extension never sees -- would let
	// the data through and say nothing to the person, so the verdict must not
	// be asked for there. Confinement to the prompt channels is the test:
	// a condition that names only those channels keeps the rule honest, and
	// an unscoped or a channel the list excludes (a leaf, or an OR branch, or
	// a bare data selector) is refused.
	if (r.Document.Action.Verdict == policy.Warn || r.Document.Action.Verdict == policy.Justify) &&
		!conditionIsChannelSafe(r.Document.Match, promptSafeChannels) {
		return errors.New("action.verdict: " + string(r.Document.Action.Verdict) +
			" shows the employee a notice or asks them why, which only the browser " +
			"(an upload or paste) and the webmail add-in can do; on every other channel " +
			"the operation goes ahead and nobody is told, so the verdict silently becomes a " +
			"plain allow. Scope this rule's condition to the browser_upload, ai_prompt or " +
			"email channel, or use a different verdict")
	}
	if r.Document.Action.RedactContent && !conditionIsChannelSafe(r.Document.Match, redactSafeChannels) {
		return errors.New("action.redact_content: only has synchronous rewrite machinery on the " +
			"ai_prompt and browser_upload channels; on every other channel the endpoint has " +
			"nowhere synchronous to send the masked content back to, so it is evaluated and has " +
			"no observable effect. Scope this rule's condition to those channels, or turn " +
			"redact_content off")
	}
	if r.Document.Action.Watermark && !conditionIsChannelSafe(r.Document.Match, watermarkSafeChannels) {
		return errors.New("action.watermark: only the print channel (a line on each page, where " +
			"the endpoint can draw it) and the screenshot channel (a line across the screen) have " +
			"anything to mark; on every other channel it would do nothing. Scope this rule's " +
			"condition to print or screenshot, or turn watermark off")
	}
	if err := conditionPrintValid(r.Document.Match); err != nil {
		return err
	}
	if r.Document.Action.FailClosed && !r.Document.Action.Verdict.Blocks() {
		return errors.New("action.fail_closed: only means anything on a blocking verdict " +
			"(block or quarantine); on a non-blocking verdict the budget-expiry fail-open it " +
			"overrides never produces a deny, so it is evaluated and has no observable effect. " +
			"Set a blocking verdict, or turn fail_closed off")
	}
	if err := validateJustifyReasons(r.Document.Action); err != nil {
		return err
	}
	if r.Document.Action.RedactContent && r.Document.Action.SanitizeAttachment {
		// The decision loop checks RedactedContent before SanitizedContent and
		// returns on the first hit (internal/agent/browser/server.go's Handle),
		// so a policy setting both would silently answer with a text-masked
		// copy that still carries the macro sanitize_attachment was supposed
		// to strip. The author meant something; storing a rule where one
		// setting silently wins over the other without saying so is the same
		// mistake conditionIsFeedable already refuses.
		return errors.New("action: redact_content and sanitize_attachment cannot both be set on " +
			"the same rule -- only the redaction would apply, and any macro sanitize_attachment " +
			"was meant to strip would still be present in what goes through. Use two rules instead")
	}
	if err := validateGuidance(r.Document); err != nil {
		return err
	}
	if depth := conditionDepth(r.Document.Match); depth > 12 {
		// Bounded so a pathological rule cannot make evaluation expensive on
		// every endpoint in the fleet.
		return errors.New("the match condition is nested too deeply")
	}
	return nil
}

// Bounds on action.reasons: enough for every reason a real policy lists, few
// and short enough to read in a prompt that is holding someone's upload.
const (
	maxJustifyReasons     = 8
	maxJustifyReasonBytes = 120
)

// validateJustifyReasons checks the choices a Justify prompt offers.
//
// Only Justify asks the user anything, so a list on any other verdict is
// refused rather than stored to do nothing -- the same stance fail_closed
// takes off a blocking verdict. Each reason must be a short, distinct line of
// printable text: it is shown verbatim on the endpoint and comes back as the
// event's justification, where a blank or a duplicate would read as two
// different answers that are the same one.
func validateJustifyReasons(a policy.Action) error {
	if len(a.Reasons) == 0 {
		return nil
	}
	if a.Verdict != policy.Justify {
		return errors.New("action.reasons: only a justify verdict asks the user for a reason; " +
			"set the verdict to justify, or remove the reasons")
	}
	if len(a.Reasons) > maxJustifyReasons {
		return fmt.Errorf("action.reasons: at most %d reasons", maxJustifyReasons)
	}
	seen := make(map[string]bool, len(a.Reasons))
	for _, reason := range a.Reasons {
		trimmed := strings.TrimSpace(reason)
		if trimmed == "" {
			return errors.New("action.reasons: a reason is blank")
		}
		if trimmed != reason {
			return fmt.Errorf("action.reasons: %q has leading or trailing spaces", reason)
		}
		if len(reason) > maxJustifyReasonBytes {
			return fmt.Errorf("action.reasons: %q is longer than %d characters", reason, maxJustifyReasonBytes)
		}
		for _, ch := range reason {
			if ch < 0x20 || ch == 0x7f {
				return fmt.Errorf("action.reasons: %q contains a control character", reason)
			}
		}
		key := strings.ToLower(reason)
		if seen[key] {
			return fmt.Errorf("action.reasons: %q is listed twice", reason)
		}
		seen[key] = true
	}
	return nil
}

func validVerdict(v policy.Verdict) bool {
	switch v {
	case policy.Allow, policy.Log, policy.Warn, policy.Justify,
		policy.Approve, policy.Block, policy.Quarantine, policy.Encrypt:
		return true
	}
	return false
}

// conditionIsFeedable refuses selectors no endpoint can answer.
//
// The same argument as the empty-condition check above, and the same argument
// as the EvidenceFull refusal: the difference between a feature that is not
// built and a setting that silently does something other than what it says.
//
// The evaluator has compared on all of these since it was written. The decision
// loop never filled the inputs behind them, so each one evaluated against an
// empty value on every endpoint in the fleet -- the policy compiled, signed,
// shipped, and could not fire. `application.signed` was worse than that: see
// policy.Input.Signed. An author writing one of these meant something, and
// storing a rule that cannot mean it is how a control gets believed in.
//
// Each message names what is missing rather than saying "unsupported", because
// the author needs to know whether to wait for a feature or to write the rule a
// different way.
func conditionIsFeedable(c policy.Condition) error {
	for _, sub := range c.All {
		if err := conditionIsFeedable(sub); err != nil {
			return err
		}
	}
	for _, sub := range c.Any {
		if err := conditionIsFeedable(sub); err != nil {
			return err
		}
	}
	if c.Not != nil {
		if err := conditionIsFeedable(*c.Not); err != nil {
			return err
		}
	}

	if c.Subject != nil {
		// subject.groups names directory (SCIM) groups by id, which the
		// server expands into their members' addresses at publish
		// (policy.ExpandDirectoryGroups); referencesResolve checks they
		// exist. Departments have no source the server can expand.
		if len(c.Subject.Departments) > 0 {
			return errors.New("subject.departments needs a department on each person, which " +
				"the directory does not provide; the endpoint reports no department, so the " +
				"rule could never fire. Scope by a directory group (subject.groups) or name the users instead")
		}
	}
	if c.Device != nil && len(c.Device.Tags) > 0 {
		return errors.New("device.tags is not delivered to endpoints, so the rule " +
			"could never fire; scope by device.ids or device.os instead")
	}
	if c.Application != nil {
		if len(c.Application.Publishers) > 0 {
			return errors.New("application.publishers needs code-signature inspection, " +
				"which is not built; the endpoint reports no publisher, so the rule " +
				"could never fire. Name the executables in application.processes instead")
		}
		if c.Application.Signed != nil {
			return errors.New("application.signed needs code-signature inspection, which " +
				"is not built; nothing on the endpoint can tell a signed process from " +
				"an unsigned one. Name the executables in application.processes instead")
		}
	}
	return nil
}

// approvalSafeChannels is the only channels with the synchronous machinery an
// approve verdict actually needs -- docs/features/04-policy-enforcement.md's
// "approve verdict, scoped to the browser/AI-prompt channel" entry. On every
// other channel policy.Verdict.Blocks() has never included Approve, so the
// kernel shim's own enforcement check never matches it and the verdict
// silently resolves to allow instead of holding or denying anything.
//
// print joined them with the print gate (internal/agent/printgate): a job is
// held in the queue -- paused through the Windows spooler, held in CUPS on
// Linux and macOS -- while the request waits, released when it is approved
// and cancelled when it is denied or nobody answers in time.
var approvalSafeChannels = map[policy.Channel]bool{
	policy.BrowserUpload: true,
	policy.AIPrompt:      true,
	policy.Print:         true,
}

// watermarkSafeChannels are the channels Action.Watermark draws on: a
// print job's pages and the screen.
var watermarkSafeChannels = map[policy.Channel]bool{
	policy.Print:      true,
	policy.Screenshot: true,
}

// sanitizeSafeChannels is the only channel with the synchronous rewrite
// machinery Action.SanitizeAttachment actually needs -- see its own doc
// comment in internal/policy/model.go. Narrower than approvalSafeChannels:
// ai_prompt shares the same synchronous mechanism but the browser extension
// only ever classifies a file picker or drop zone as browser_upload, never
// as ai_prompt, so a macro-bearing document never actually arrives on that
// channel.
var sanitizeSafeChannels = map[policy.Channel]bool{
	policy.BrowserUpload: true,
}

// redactSafeChannels is every channel the browser extension's synchronous
// host (internal/agent/browser.Server.Handle) actually serves -- see
// Action.RedactContent's own doc comment in internal/policy/model.go.
// ai_prompt covers a typed prompt; browser_upload covers a paste, since
// web/extension/content.js's own paste listener reports every paste as
// kind "paste" regardless of which editable field received it (an AI chat
// box included) and internal/agent/browser/server.go's observe() maps that
// kind to channel browser_upload, not ai_prompt. Wider than
// sanitizeSafeChannels for the opposite reason that one is narrower than
// approvalSafeChannels: a file upload on browser_upload carries binary
// bytes redaction was never meant to mask, but a paste on that same
// channel carries exactly the typed or pasted text this field exists for.
var redactSafeChannels = map[policy.Channel]bool{
	policy.AIPrompt:      true,
	policy.BrowserUpload: true,
}

// promptSafeChannels is the only channels where an employee actually sees a
// warn notice or a justify prompt. Both verdicts are permit-with-UI: they let
// the operation through and hand the experience to the service. That service
// only exists where the browser extension (an upload or paste, and the AI
// reply it renders) or the webmail add-in (an attachment check or a send) can
// draw it. Every other channel -- a USB copy, a print job, a clipboard paste
// the extension never sees, a cloud-sync or git push -- has no surface to
// show the notice on: the operation happens and nobody is told, so "warn" and
// "justify" there silently degrade to a plain allow that only records the
// event. Refusing them at save time is the difference between a policy an
// administrator believes asks the person something and one that does not.
//
// ai_response is in the set even though the dedicated justify check below
// still refuses it for justify specifically: a warn notice on an AI reply
// renders in the extension (TestPlainVerdictsAreAcceptedOnAIResponse), so the
// channel is prompt-capable -- it just cannot *hold* the reply open for a
// justification, which is the narrower, separate rule.
var promptSafeChannels = map[policy.Channel]bool{
	policy.BrowserUpload: true,
	policy.AIPrompt:      true,
	policy.AIResponse:    true,
	policy.Email:         true,
}

// conditionIsChannelSafe reports whether c can only ever match on a channel
// in safe -- shared by any verdict or modifier whose effect depends on
// synchronous machinery a subset of channels has, currently approve
// (approvalSafeChannels), sanitize_attachment (sanitizeSafeChannels), and
// redact_content (redactSafeChannels).
//
// A Condition node evaluates exactly one of its fields (see policy.Condition's
// own doc comment and policy.Condition.eval's priority switch), never several
// combined, so this mirrors that same node-by-node dispatch rather than
// treating a node's fields as implicitly ANDed together -- getting that wrong
// would make this check either too strict or, worse, too permissive.
//
//   - All (AND): safe if any one branch is safe, since intersecting with a
//     channel-safe branch narrows the whole conjunction to safe channels
//     regardless of what the other branches allow.
//   - Any (OR): safe only if every branch is safe, since a single unsafe or
//     unrestricted branch lets the whole disjunction fire through it alone.
//   - Not: never treated as safe. Negating a channel-safe condition does not
//     produce a channel-safe one ("not usb" still matches print, email, and
//     everything else), and reasoning about the general case needs a full
//     boolean expansion this check does not attempt. The conservative
//     direction here is to refuse, the same choice conditionIsFeedable's own
//     doc comment already argues for.
//   - A leaf Channel selector is safe only if every channel it names is in safe.
//   - Every other leaf (Data, Subject, Device, Destination, Application,
//     Operation) does not restrict by channel at all, so a rule built from
//     one alone could still fire on any channel and is not safe.
func conditionIsChannelSafe(c policy.Condition, safe map[policy.Channel]bool) bool {
	switch {
	case len(c.All) > 0:
		for _, sub := range c.All {
			if conditionIsChannelSafe(sub, safe) {
				return true
			}
		}
		return false
	case len(c.Any) > 0:
		for _, sub := range c.Any {
			if !conditionIsChannelSafe(sub, safe) {
				return false
			}
		}
		return true
	case c.Not != nil:
		return false
	case len(c.Channel) > 0:
		for _, ch := range c.Channel {
			if !safe[ch] {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// conditionCanReachChannel reports whether c could ever match on ch -- the
// question justify's publish-time check needs, which runs the opposite way
// from conditionIsChannelSafe's "confined to a short safe list": every
// channel is fine for justify except ai_response specifically (unlike
// approve/sanitize_attachment/redact_content, which are each safe on only a
// short list and unsafe everywhere else), so this asks about one channel
// directly rather than requiring confinement to an enumerated set that would
// have to be kept in sync with every channel this package will ever add.
//
// Same node-by-node dispatch as conditionIsChannelSafe, with the AND/OR
// duality flipped to match the inverted question:
//
//   - All (AND): can reach ch only if every branch individually can reach ch
//     -- a branch that is a Channel leaf excluding ch rules the whole
//     conjunction out, however permissive the other branches are.
//   - Any (OR): can reach ch if any one branch can reach ch, since the
//     disjunction fires through whichever branch matches.
//   - Not: conservatively can reach ch. Negating a condition that excludes ch
//     does not produce one that is confined away from it either ("not usb"
//     still reaches ai_response), so this stays on the side of refusing
//     rather than assuming a negated clause is safe, the same stance
//     conditionIsChannelSafe's own doc comment already takes.
//   - A leaf Channel selector can reach ch only if ch is literally named.
//   - Every other leaf (Data, Subject, Device, Destination, Application,
//     Operation), and an empty condition, carries no channel restriction at
//     all, so it can reach ch along with every other channel.
func conditionCanReachChannel(c policy.Condition, ch policy.Channel) bool {
	switch {
	case len(c.All) > 0:
		for _, sub := range c.All {
			if !conditionCanReachChannel(sub, ch) {
				return false
			}
		}
		return true
	case len(c.Any) > 0:
		for _, sub := range c.Any {
			if conditionCanReachChannel(sub, ch) {
				return true
			}
		}
		return false
	case c.Not != nil:
		return true
	case len(c.Channel) > 0:
		for _, x := range c.Channel {
			if x == ch {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// conditionIsEmpty reports whether c is semantically empty -- every field a
// node can carry is zero, looking through sub-struct pointers: a present
// subject:{} is not content, because policy.Subject's matches() compares
// against values no endpoint reports and so can never be true of anything.
//
// The old check was a non-nil test on the leaf pointers, which is why
// match:{subject:{}} slipped through and shipped as a rule that could never
// fire -- and {"not":{}} shipped as its opposite: an empty condition matches
// nothing, a negation of nothing matches everything, so the "negated empty"
// rule is a fleet-wide block. The not case is rejected on its own grounds
// below with a message that says that; the top-level case is refused here.
func conditionIsEmpty(c policy.Condition) bool {
	if len(c.All) > 0 || len(c.Any) > 0 || c.Not != nil {
		return false
	}
	return len(c.Channel) == 0 && len(c.Operation) == 0 &&
		conditionDataEmpty(c.Data) && conditionSubjectEmpty(c.Subject) &&
		conditionDeviceEmpty(c.Device) && conditionDestinationEmpty(c.Destination) &&
		conditionApplicationEmpty(c.Application) && conditionBeforeEmpty(c.Before) &&
		conditionFileEmpty(c.File) && conditionPrintEmpty(c.Print) &&
		conditionContextEmpty(c)
}

// conditionFileEmpty: a file selector with no type and no disguised flag
// matches nothing (policy.FileSel.matches).
func conditionFileEmpty(f *policy.FileSel) bool {
	return f == nil || (len(f.TrueTypes) == 0 && f.Disguised == nil)
}

// conditionFileFailsSafe refuses a file selector that an agent predating it
// would turn into a hole. Such an agent decodes file:{...} as an empty
// condition, which matches nothing: harmless for a restricting rule that
// needs it (the rule waits for the upgrade), but under an odd number of nots
// in an allow it reads as "matches everything", and the allow then waives
// every stricter rule on those devices. The same reasoning as "before", and
// only the one direction that fails open is refused.
func conditionFileFailsSafe(c policy.Condition, verdict policy.Verdict) error {
	if verdict != policy.Allow || !fileUnderNot(c, true) {
		return nil
	}
	return errors.New("match: this allow depends on a file or print condition being false (it sits under " +
		"a not). An agent too old to read file or print conditions treats it as matching nothing, so " +
		"there the allow would apply to everything. Name the file types or printers the allow is for instead")
}

// conditionPrintEmpty: a print selector with no printer, virtual flag or
// page threshold matches nothing (policy.PrintSel.matches).
func conditionPrintEmpty(p *policy.PrintSel) bool {
	return p == nil || (len(p.Printers) == 0 && p.Virtual == nil && p.MinPages == 0 && p.MinPagesToday == 0)
}

// conditionPrintValid refuses page thresholds below zero and printer
// patterns that are blank or too long to be a queue name.
func conditionPrintValid(c policy.Condition) error {
	for _, sub := range c.All {
		if err := conditionPrintValid(sub); err != nil {
			return err
		}
	}
	for _, sub := range c.Any {
		if err := conditionPrintValid(sub); err != nil {
			return err
		}
	}
	if c.Not != nil {
		if err := conditionPrintValid(*c.Not); err != nil {
			return err
		}
	}
	if c.Print == nil {
		return nil
	}
	if c.Print.MinPages < 0 || c.Print.MinPagesToday < 0 {
		return errors.New("match: print.min_pages and print.min_pages_today count pages and cannot be negative")
	}
	if len(c.Print.Printers) > 100 {
		return errors.New("match: print.printers names more than 100 printers")
	}
	for _, p := range c.Print.Printers {
		if strings.TrimSpace(p) == "" || len(p) > 256 {
			return fmt.Errorf("match: print.printers: %q is not a printer name or pattern", p)
		}
	}
	return nil
}

func fileUnderNot(c policy.Condition, positive bool) bool {
	if (c.File != nil || c.Print != nil) && !positive {
		return true
	}
	for _, sub := range c.All {
		if fileUnderNot(sub, positive) {
			return true
		}
	}
	for _, sub := range c.Any {
		if fileUnderNot(sub, positive) {
			return true
		}
	}
	return c.Not != nil && fileUnderNot(*c.Not, !positive)
}

// conditionBeforeFailsSafe refuses a "before" that an agent predating it
// would turn into a hole. Such an agent decodes the node as an empty
// condition, which matches nothing. Where that only shrinks an allow's match
// it is harmless -- the allow exempts less -- and where it only widens a
// restricting rule's match (a "before" under an odd number of nots) the rule
// stops more. The other two cases fail open: a block whose match needs a
// "before" never fires there, and an allow whose match needs "not before"
// fires from the day it is published. A device-control rule's expiry
// compiles to the safe kind (policy.DeviceRule.Validate refuses one on
// anything but an allow), so this only ever stops a hand-written match.
func conditionBeforeFailsSafe(c policy.Condition, verdict policy.Verdict) error {
	if !beforeFailsOpen(c, true, verdict == policy.Allow) {
		return nil
	}
	if verdict == policy.Allow {
		return errors.New("match: this allow depends on a \"before\" being false (it sits under a " +
			"not). An agent too old to read \"before\" treats it as matching nothing, so there the " +
			"allow would apply from the moment it is published. Give the allow's own window with " +
			"before, not the time around it")
	}
	return fmt.Errorf("match: this %s rule only fires while its \"before\" holds. An agent too "+
		"old to read \"before\" treats it as matching nothing, so on those devices the rule would "+
		"never fire. Only an allow can end by itself; change or remove this rule when it should end",
		verdict)
}

// beforeFailsOpen reports whether c holds a "before" whose reading as false
// on an older agent would widen an allow or narrow anything else. positive
// is false under an odd number of nots.
func beforeFailsOpen(c policy.Condition, positive, allow bool) bool {
	if c.Before != nil && positive != allow {
		return true
	}
	for _, sub := range c.All {
		if beforeFailsOpen(sub, positive, allow) {
			return true
		}
	}
	for _, sub := range c.Any {
		if beforeFailsOpen(sub, positive, allow) {
			return true
		}
	}
	return c.Not != nil && beforeFailsOpen(*c.Not, !positive, allow)
}

// conditionBeforeEmpty: a "before" with no time (the zero instant) matches
// nothing an endpoint will ever report.
func conditionBeforeEmpty(t *time.Time) bool {
	return t == nil || t.IsZero()
}

// conditionDataEmpty: DataCondition.matches returns false when none of
// detector, label, dataset or fingerprint is set, and a MinCount or
// MinConfidence or MinRecords or MinSimilarity on its own cannot match,
// because the thresholds are read only when their selector names something.
func conditionDataEmpty(d *policy.DataCondition) bool {
	return d == nil || (d.Detector == "" && d.Label == "" && d.Dataset == "" && d.Fingerprint == "" &&
		len(d.SourceDomains) == 0)
}

func conditionSubjectEmpty(s *policy.Subject) bool {
	return s == nil || (len(s.Users) == 0 && len(s.Groups) == 0 && len(s.Departments) == 0)
}

func conditionDeviceEmpty(d *policy.DeviceSel) bool {
	return d == nil || (len(d.IDs) == 0 && len(d.Tags) == 0 && len(d.OS) == 0 && len(d.Groups) == 0)
}

func conditionDestinationEmpty(d *policy.DestinationSel) bool {
	return d == nil || (len(d.Kinds) == 0 && len(d.Domains) == 0 &&
		len(d.Groups) == 0 &&
		len(d.USBVIDs) == 0 && len(d.USBPIDs) == 0 && len(d.Serials) == 0 && d.Account == "" &&
		d.Encrypted == nil)
}

// conditionApplicationEmpty: an all-zero application{} has no process to name.
// A lone "signed" counts as the author having said something, so it is not
// reported here as "names no process": conditionIsFeedable runs next and
// refuses it with the real reason (nothing on the endpoint can tell a signed
// process from an unsigned one), which is the message the author can act on.
func conditionApplicationEmpty(a *policy.ApplicationSel) bool {
	return a == nil || (len(a.Processes) == 0 && len(a.Publishers) == 0 && a.Signed == nil)
}

// conditionSingleFieldPerNode refuses a node that says more than one thing.
//
// policy.Condition.eval takes one branch of its priority switch per node --
// the first set field in the order all, any, not, channel, operation, data,
// subject, device, destination, application -- and never reads the rest. A
// node carrying channel and data both, the form an editor writes for "USB
// AND Aadhaar", would ship as "any channel": the channel branch wins and
// the data clause is silently dropped, so the stored rule enforces
// something the author never wrote. One field per node, or the two clauses
// under an all of their own -- which is what every editor shape already is.
func conditionSingleFieldPerNode(c policy.Condition) error {
	set := 0
	for _, sub := range c.All {
		if err := conditionSingleFieldPerNode(sub); err != nil {
			return err
		}
	}
	for _, sub := range c.Any {
		if err := conditionSingleFieldPerNode(sub); err != nil {
			return err
		}
	}
	if c.Not != nil {
		if err := conditionSingleFieldPerNode(*c.Not); err != nil {
			return err
		}
	}
	if len(c.All) > 0 {
		set++
	}
	if len(c.Any) > 0 {
		set++
	}
	if c.Not != nil {
		set++
	}
	if len(c.Channel) > 0 {
		set++
	}
	if len(c.Operation) > 0 {
		set++
	}
	if !conditionDataEmpty(c.Data) {
		set++
	}
	if !conditionSubjectEmpty(c.Subject) {
		set++
	}
	if !conditionDeviceEmpty(c.Device) {
		set++
	}
	if !conditionDestinationEmpty(c.Destination) {
		set++
	}
	if !conditionApplicationEmpty(c.Application) {
		set++
	}
	if !conditionBeforeEmpty(c.Before) {
		set++
	}
	if !conditionFileEmpty(c.File) {
		set++
	}
	contextNames := contextFieldNames(c)
	set += len(contextNames)
	if !conditionPrintEmpty(c.Print) {
		set++
	}
	if set > 1 {
		var names []string
		if len(c.All) > 0 {
			names = append(names, "all")
		}
		if len(c.Any) > 0 {
			names = append(names, "any")
		}
		if c.Not != nil {
			names = append(names, "not")
		}
		if len(c.Channel) > 0 {
			names = append(names, "channel")
		}
		if len(c.Operation) > 0 {
			names = append(names, "operation")
		}
		if !conditionDataEmpty(c.Data) {
			names = append(names, "data")
		}
		if !conditionSubjectEmpty(c.Subject) {
			names = append(names, "subject")
		}
		if !conditionDeviceEmpty(c.Device) {
			names = append(names, "device")
		}
		if !conditionDestinationEmpty(c.Destination) {
			names = append(names, "destination")
		}
		if !conditionApplicationEmpty(c.Application) {
			names = append(names, "application")
		}
		if !conditionBeforeEmpty(c.Before) {
			names = append(names, "before")
		}
		if !conditionFileEmpty(c.File) {
			names = append(names, "file")
		}
		names = append(names, contextNames...)
		if !conditionPrintEmpty(c.Print) {
			names = append(names, "print")
		}
		return fmt.Errorf("match: one condition node says one thing, but this one says %s at "+
			"the same time -- only %s would be enforced and the rest silently dropped. Say each "+
			"clause in its own node, all of them under one all",
			strings.Join(names, " and "), names[0])
	}
	return nil
}

// conditionNoEmptyLeaves refuses an empty selector anywhere in the tree.
//
// A sub-struct pointer that is present but carries no content is a promise
// the evaluator cannot keep -- its matches() returns false for every input,
// so under a negation it is the fleet-wide match (a not of nothing is
// everything), and anywhere else it is a dead clause that matches no
// observation. Refuse it at every depth, not just the top: the nested
// all:[..., destination:{}] is the same empty leaf one level down.
func conditionNoEmptyLeaves(c policy.Condition) error {
	for _, sub := range c.All {
		if err := conditionNoEmptyLeaves(sub); err != nil {
			return err
		}
	}
	for _, sub := range c.Any {
		if err := conditionNoEmptyLeaves(sub); err != nil {
			return err
		}
	}
	if c.Not != nil {
		// Not of an empty condition matches everything: an empty condition
		// matches no operation, so the negation matches every one -- a
		// fleet-wide block the author never wrote. Checked before recursing
		// into the child, so "not: {subject: {}}" says the fleet-wide thing
		// rather than the narrower "subject is empty".
		if conditionIsEmpty(*c.Not) {
			return fmt.Errorf("match: negating an empty condition matches everything on the " +
				"fleet -- an empty condition matches no operation, so every one passes this " +
				"rule. Write down what you mean to exclude, or drop the not")
		}
		if err := conditionNoEmptyLeaves(*c.Not); err != nil {
			return err
		}
	}
	if c.Subject != nil && conditionSubjectEmpty(c.Subject) {
		return fmt.Errorf("match: subject names no user, group or department, so it matches " +
			"nothing; name the users in subject.users")
	}
	if c.Device != nil && conditionDeviceEmpty(c.Device) {
		return fmt.Errorf("match: device names no id or os, so it matches nothing; scope by " +
			"device.ids or device.os")
	}
	if c.Destination != nil && conditionDestinationEmpty(c.Destination) {
		return fmt.Errorf("match: destination names no kind, domain, group or serial, so it matches " +
			"nothing; name at least one of destination.kinds, .domains, .groups or .serials")
	}
	if c.Application != nil && conditionApplicationEmpty(c.Application) {
		return fmt.Errorf("match: application names no process, so it matches nothing; name the " +
			"executables in application.processes")
	}
	if c.Before != nil && conditionBeforeEmpty(c.Before) {
		return fmt.Errorf("match: before names no time, so it matches nothing; give an " +
			"RFC 3339 time, or leave it out")
	}
	if c.Print != nil && conditionPrintEmpty(c.Print) {
		return fmt.Errorf("match: print names no printer, virtual flag or page count, so it matches " +
			"nothing; name printers in print.printers, set print.virtual, or give print.min_pages " +
			"or print.min_pages_today")
	}
	if c.File != nil && conditionFileEmpty(c.File) {
		return fmt.Errorf("match: file names no type and does not say disguised, so it matches " +
			"nothing; name the types in file.true_type or set file.disguised")
	}
	if c.Data != nil && conditionDataEmpty(c.Data) {
		return fmt.Errorf("match: data names no detector, label, dataset or fingerprint, so it " +
			"matches nothing; name a detector or a dataset or a fingerprint")
	}
	return contextLeafValid(c)
}

func conditionDepth(c policy.Condition) int {
	deepest := 0
	for _, sub := range c.All {
		if d := conditionDepth(sub); d > deepest {
			deepest = d
		}
	}
	for _, sub := range c.Any {
		if d := conditionDepth(sub); d > deepest {
			deepest = d
		}
	}
	if c.Not != nil {
		if d := conditionDepth(*c.Not); d > deepest {
			deepest = d
		}
	}
	return deepest + 1
}

// handleCreatePolicy creates a policy and publishes its first version.
func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}

	var req policyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := compileDeviceControl(req.Name, &req.Document); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := checkPolicyMeta(req); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.referencesResolve(r.Context(), p.TenantID, req.Document.Match); err != nil {
		s.refuseReference(w, r, err)
		return
	}

	// One transaction holds the policy row, its first version, its metadata
	// and the audit row that records all of it: a lost audit insert would
	// leave a live policy with no record, a gap the hash chain cannot say
	// was ever a hole. Rolling back together is what closes that.
	var created store.Policy
	var version int
	err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		created, err = s.db.CreatePolicyTx(ctx, tx, store.Policy{
			TenantID: p.TenantID, Name: strings.TrimSpace(req.Name),
			Severity: req.Severity, EvalOrder: req.EvalOrder, Enabled: req.Enabled,
		})
		if err != nil {
			return err
		}
		version, err = s.db.PublishVersionTx(ctx, tx, p.TenantID, created.ID, req.Document, &p.UserID)
		if err != nil {
			return err
		}
		if err := s.applyPolicyMetaTx(ctx, tx, created.ID, req, true); err != nil {
			return err
		}
		detail := map[string]any{
			"name": created.Name, "verdict": string(req.Document.Action.Verdict),
			"enabled": created.Enabled, "fail_closed": req.Document.Action.FailClosed,
		}
		if req.TemplateID != "" {
			detail["template_id"] = req.TemplateID
		}
		return s.auditInTx(ctx, tx, p, "policy.create", "policy", created.ID.String(), detail)
	})
	created.CurrentVersion = version
	if errors.Is(err, store.ErrPolicyNameTaken) {
		writeError(w, r, http.StatusConflict, nameTakenMessage(req.Name))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// Shadowed or contradictory rules (PRD 3.1): warnings, never refusals.
	writeJSON(w, r, http.StatusCreated, struct {
		store.Policy
		Warnings []policy.Finding `json:"warnings"`
	}{created, s.warningsFor(r.Context(), p.TenantID, created.ID, req, "")})
}

// handleUpdatePolicy changes a policy and publishes a new version of its rule.
//
// The document always produces a new immutable version, even when it is
// unchanged, because an incident cites the exact version that produced it and
// "which rule text was in force" must have one answer per version number.
func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}

	var req policyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := compileDeviceControl(req.Name, &req.Document); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := checkPolicyMeta(req); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.referencesResolve(r.Context(), p.TenantID, req.Document.Match); err != nil {
		s.refuseReference(w, r, err)
		return
	}
	// Turning a policy that is on off, lowering its verdict or narrowing its
	// match asks for the same step-up as deleting it (policy_weaken.go). The
	// stage is not part of this request; it has its own endpoint. A policy
	// that is not found here is left to UpdatePolicy's 404.
	weakens, ok := s.singlePolicyWeakening(w, r, p, policyID, "policy.update_weaken", func(before storedPolicy) policyAfter {
		return policyAfter{Enabled: req.Enabled, Stage: before.Stage, Document: &req.Document}
	})
	if !ok {
		return
	}

	// The update, the new version, the metadata and the audit row land in
	// one transaction: a lost audit insert rolls back the whole change
	// rather than leaving a live rule with no record of it.
	var version int
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.UpdatePolicyTx(ctx, tx, store.Policy{
			ID: policyID, Name: strings.TrimSpace(req.Name), Severity: req.Severity,
			EvalOrder: req.EvalOrder, Enabled: req.Enabled,
		}); err != nil {
			return err
		}
		v, err := s.db.PublishVersionTx(ctx, tx, p.TenantID, policyID, req.Document, &p.UserID)
		if err != nil {
			return err
		}
		version = v
		if err := s.applyPolicyMetaTx(ctx, tx, policyID, req, false); err != nil {
			return err
		}
		detail := map[string]any{
			"name": req.Name, "version": version, "enabled": req.Enabled,
			"fail_closed": req.Document.Action.FailClosed,
		}
		if len(weakens) > 0 {
			detail["weakens"] = weakens
		}
		return s.auditInTx(ctx, tx, p, "policy.update", "policy", policyID.String(), detail)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if errors.Is(err, store.ErrPolicyNameTaken) {
		writeError(w, r, http.StatusConflict, nameTakenMessage(req.Name))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{"version": version,
		"warnings": s.warningsFor(r.Context(), p.TenantID, policyID, req, "")})
}

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}

	detail, err := s.db.GetPolicy(r.Context(), tenantID, policyID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, detail)
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}
	if !s.requireStepUp(w, r, p, "policy.delete") {
		return
	}

	// The delete and its audit row commit together: a lost audit insert must
	// not leave a deleted rule with no record of the deletion.
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.DeletePolicyTx(ctx, tx, policyID); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "policy.delete", "policy", policyID.String(), nil)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleListPolicyVersions(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}

	versions, err := s.db.ListPolicyVersions(r.Context(), tenantID, policyID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"versions": versions})
}

// --- Simulation -----------------------------------------------------------

type simulateRequest struct {
	Name     string                `json:"name"`
	Severity string                `json:"severity"`
	Document policy.PolicyDocument `json:"document"`
	// WindowDays bounds the replay. Zero uses the default.
	WindowDays int `json:"window_days"`
	// PolicyID, when set, also replays the live version of that policy over
	// the same window, so the console can say "+17 vs v1" (gap GA21).
	PolicyID string `json:"policy_id,omitempty"`
}

// handleSimulatePolicy answers "what would this rule have done?"
//
// The reason this exists at all, from docs/POLICY_MODEL.md §3: nobody enables
// blocking without it. An admin about to turn on a rule that stops people
// working needs to see, against their own fleet's history, how many operations
// it would have stopped and whose.
func (s *Server) handleSimulatePolicy(w http.ResponseWriter, r *http.Request) {
	// policy.publish is held by owner and admin and not by analyst or
	// auditor, which is what the old requireAdmin said (see internal/server/rbac).
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	if s.simulate == nil {
		writeError(w, r, http.StatusServiceUnavailable, "simulation is not configured")
		return
	}

	var req simulateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}

	if err := compileDeviceControl(req.Name, &req.Document); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	candidate := policyRequest{Name: req.Name, Severity: req.Severity, Document: req.Document}
	if candidate.Name == "" {
		candidate.Name = "candidate"
	}
	if err := candidate.validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.referencesResolve(r.Context(), p.TenantID, req.Document.Match); err != nil {
		s.refuseReference(w, r, err)
		return
	}

	window := time.Duration(req.WindowDays) * 24 * time.Hour
	result, err := s.simulate.Run(r.Context(), p.TenantID, policy.Policy{
		Name: candidate.Name, Severity: candidate.Severity,
		Match: req.Document.Match, Action: req.Document.Action,
		Exceptions: req.Document.Exceptions,
	}, window)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := simulateResponse{Result: result}
	if req.PolicyID != "" {
		live, err := s.simulateLive(r.Context(), p.TenantID, req.PolicyID, window)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out.Live = live
	}

	writeJSON(w, r, http.StatusOK, out)
}

// handleSimulateBundle replays the whole enabled policy set, which is what the
// fleet would actually enforce once the strictest match is taken across it.
func (s *Server) handleSimulateBundle(w http.ResponseWriter, r *http.Request) {
	// policy.publish is held by owner and admin and not by analyst or
	// auditor, which is what the old requireAdmin said (see internal/server/rbac).
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	if s.simulate == nil {
		writeError(w, r, http.StatusServiceUnavailable, "simulation is not configured")
		return
	}

	result, err := s.simulate.RunBundle(r.Context(), p.TenantID, 0)
	if err != nil {
		if errors.Is(err, simulate.ErrNoPolicy) {
			writeError(w, r, http.StatusBadRequest, "no policies are enabled")
			return
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, result)
}

// audit records an administrative action, after the change it describes has
// been made. The change cannot be undone from here, so a failed write is
// logged at error level for the operator rather than turned into a failed
// response. What makes that acceptable is that nothing a client sends can
// fail the write: the store makes every text field storable (store.auditText,
// gaps security C1), so the only failures left are the database's own.
func (s *Server) audit(r *http.Request, p tenancy.Principal, action, target string, detail map[string]any) {
	s.auditOn(r, p, action, "policy", target, detail)
}

// auditOn is audit for anything that is not a policy.
// auditInTx writes the audit row inside the transaction the caller is
// already holding, so the change it records and the record commit or roll
// back together. auditOn is the one-transaction convenience form; a failed
// auditInTx fails the surrounding request, because the change it would have
// recorded rolls back with it and there is no gap in the chain to leave.
//
// The detail enrichment (elevation grant, step-up, replay) is read from the
// request context, so computing it before the transaction started is
// equivalent to computing it inside.
func (s *Server) auditInTx(ctx context.Context, tx pgx.Tx, p tenancy.Principal, action, targetType, target string, detail map[string]any) error {
	if p.ElevationGrantID != uuid.Nil {
		withGrant := make(map[string]any, len(detail)+1)
		for k, v := range detail {
			withGrant[k] = v
		}
		withGrant["elevation_grant"] = p.ElevationGrantID.String()
		detail = withGrant
	}
	if stepUp := stepUpAuditDetail(ctx); stepUp != nil {
		withStepUp := make(map[string]any, len(detail)+1)
		for k, v := range detail {
			withStepUp[k] = v
		}
		withStepUp["step_up"] = stepUp
		detail = withStepUp
	}
	detail = withReplayAudit(ctx, detail)
	body := []byte("{}")
	if detail != nil {
		marshalled, err := json.Marshal(detail)
		if err != nil {
			return fmt.Errorf("marshal audit detail: %w", err)
		}
		body = marshalled
	}
	uid := p.UserID
	if _, err := s.db.AppendAuditTx(ctx, tx, store.AuditEntry{
		TenantID: p.TenantID, ActorID: &uid, ActorEmail: p.Email,
		Action: action, TargetType: targetType, TargetID: target, Detail: body,
	}); err != nil {
		return fmt.Errorf("record %s: %w", action, err)
	}
	return nil
}

func (s *Server) auditOn(r *http.Request, p tenancy.Principal, action, targetType, target string, detail map[string]any) {
	// A nil map marshals to `null`, not `{}`, and that is what fourteen call
	// sites passing nil have been storing. canonicalJSON treats an *empty*
	// detail as `{}` -- as does the column default -- so "no detail" had two
	// representations in the same column, and only one of them was intended.
	//
	// Invisible until the log could be read: a client now has to handle a
	// `detail` that is sometimes an object and sometimes null. Existing rows
	// keep their stored bytes and still verify, because the chain covers each
	// row's own detail rather than a schema.
	if p.ElevationGrantID != uuid.Nil {
		// Acting under a time-boxed elevation: say so on the record without
		// mutating the caller's map.
		withGrant := make(map[string]any, len(detail)+1)
		for k, v := range detail {
			withGrant[k] = v
		}
		withGrant["elevation_grant"] = p.ElevationGrantID.String()
		detail = withGrant
	}
	if stepUp := stepUpAuditDetail(r.Context()); stepUp != nil {
		// Acting under step-up: the reason typed and the factor proven ride
		// on the row for the act itself (stepup.go).
		withStepUp := make(map[string]any, len(detail)+1)
		for k, v := range detail {
			withStepUp[k] = v
		}
		withStepUp["step_up"] = stepUp
		detail = withStepUp
	}
	detail = withReplayAudit(r.Context(), detail)
	body := []byte("{}")
	if detail != nil {
		marshalled, err := json.Marshal(detail)
		if err != nil {
			s.log.Warn("audit detail would not marshal; recording none",
				"action", action, "err", err)
		} else {
			body = marshalled
		}
	}
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: p.TenantID, ActorID: &p.UserID, ActorEmail: p.Email,
		Action: action, TargetType: targetType, TargetID: target, Detail: body,
	}); err != nil {
		s.log.Error("audit entry lost: the change was made but its audit row was not written",
			"action", action, "tenant", p.TenantID, "request_id", RequestIDFrom(r.Context()), "err", err)
	}
}

// handleSetPolicyEnabled turns one policy on or off without touching its rule.
//
// POST /api/v1/policies/{id}/enabled  {"enabled": false}
//
// Until this existed the only way to disable a policy was PUT, which publishes
// a new immutable version of the document every time by design. Three things
// followed from that, and the first is the one that matters:
//
// The console's editor can only represent part of the policy model -- channel
// and the detector and label conditions -- so loading a rule with a
// destination, subject, device or application clause into the form and saving
// it discarded that clause. An administrator whose only intent was "switch this
// off" could publish a rule matching different traffic and not be told -- and
// usually *more* traffic, because the clauses sit under an `all` and dropping
// one removes a restriction. "Block Aadhaar to removable media" saved through
// the form becomes "block Aadhaar over USB", which stops work that was always
// allowed. That is silent enforcement drift on the one screen where it must not
// happen.
//
// Second, the version history stopped being readable: two consecutive versions
// with byte-identical documents, because the flag that changed is not part of
// the document, leave an investigator comparing them with nothing to see.
//
// Third, the audit trail said "policy.update". Switching a control off at
// two in the morning is a different act from editing one, and the people who
// read these logs are looking for exactly that difference.
//
// Deliberately not a PATCH on the policy: this endpoint takes one boolean and
// can do nothing else, which is what makes it safe to reach for under pressure.
func (s *Server) handleSetPolicyEnabled(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	policyID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed policy id")
		return
	}

	// A pointer so that a body omitting the field is refused rather than read
	// as "disable". The defaulting bug here would silently switch a control off.
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if req.Enabled == nil {
		writeError(w, r, http.StatusBadRequest, "enabled is required, true or false")
		return
	}

	// Switching a rule on is the moment it starts shipping, so it is checked
	// the way saving it is: a dataset or fingerprint deleted while it was off
	// would otherwise leave it enabled and unable to fire.
	if *req.Enabled {
		current, err := s.db.GetPolicy(r.Context(), p.TenantID, policyID)
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		var doc policy.PolicyDocument
		if len(current.Document) > 0 {
			if err := json.Unmarshal(current.Document, &doc); err != nil {
				s.fail(w, r, err)
				return
			}
		}
		if err := s.referencesResolve(r.Context(), p.TenantID, doc.Match); err != nil {
			s.refuseReference(w, r, err)
			return
		}
	}
	// Switching off a policy that is on asks for the same step-up as
	// deleting it (policy_weaken.go); switching one on never does.
	weakens, ok := s.singlePolicyWeakening(w, r, p, policyID, "policy.disable", func(before storedPolicy) policyAfter {
		return policyAfter{Enabled: *req.Enabled, Stage: before.Stage}
	})
	if !ok {
		return
	}

	// Two actions rather than one with a field, because "who turned enforcement
	// off" is a question somebody asks of the audit log directly, and an action
	// name is what they can filter on.
	action := "policy.disable"
	if *req.Enabled {
		action = "policy.enable"
	}
	var detail map[string]any
	if len(weakens) > 0 {
		detail = map[string]any{"weakens": weakens}
	}
	// The toggle and its audit row land in one transaction, so a lost audit
	// insert cannot leave a switched control with no record of the switch.
	err = s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.SetPolicyEnabledTx(ctx, tx, policyID, *req.Enabled); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, action, "policy", policyID.String(), detail)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}

	writeJSON(w, r, http.StatusOK, map[string]any{"enabled": *req.Enabled})
}

// validPolicyOperations is every operation the collectors report (collector's
// Op* set in internal/agent/collector), compared case-insensitively -- that is
// how policy.Condition.eval matches them, so the vocabulary here is the exact
// set an endpoint can emit. "copy" for file_copy, "moved" for rename: typos a
// console author reaches for that are not among these. A rule naming one of
// them compiled, signed, shipped and never fired -- the silent-never-fires
// case this check exists to end.
var validPolicyOperations = map[string]bool{
	collector.OpCreate: true, collector.OpModify: true, collector.OpCopy: true,
	collector.OpRename: true, collector.OpDelete: true, collector.OpRead: true,
	collector.OpWrite: true, collector.OpCopyOut: true, collector.OpPrint: true,
	collector.OpMount: true, collector.OpUpload: true, collector.OpPrompt: true,
	collector.OpPasteOut: true, collector.OpResponse: true,
	collector.OpIntegrityChanged: true, collector.OpIntegrityDeleted: true,
}

// operationNames lists validPolicyOperations for an error message. The
// comparison below is case-insensitive, so the message offers the spelling
// an endpoint actually reports rather than the typo the author wrote.
func operationNames() []string {
	names := make([]string, 0, len(validPolicyOperations))
	for op := range validPolicyOperations {
		names = append(names, strings.ToLower(op))
	}
	slices.Sort(names)
	return names
}

// validPolicyChannels is every policy.Channel constant: the vocabulary a
// condition's channel leaf is drawn from, and the one the agent reports
// (internal/agent/decision fills policy.Input.Channel straight from the
// observation). Distinct from ingest's validChannels, which also admits the
// "removable" spelling older events carry; a policy naming that could never
// fire, because no observation does. "file" is here: the agent's file watcher
// reports it, and a rule scoped to it is how a tenant finds sensitive data
// written to disk without choosing a destination.
var validPolicyChannels = map[policy.Channel]bool{
	policy.USB: true, policy.Print: true, policy.Clipboard: true,
	policy.BrowserUpload: true, policy.Email: true, policy.CloudSync: true,
	policy.NetworkShare: true, policy.Archive: true, policy.Screenshot: true,
	policy.AIPrompt: true, policy.AIResponse: true, policy.FIM: true,
	policy.File: true, policy.CodePush: true,
	policy.Bluetooth: true, policy.Messaging: true,
	policy.RDP: true, policy.FileTransfer: true,
}

// policyChannelNames lists validPolicyChannels for an error message.
func policyChannelNames() []string {
	names := make([]string, 0, len(validPolicyChannels))
	for ch := range validPolicyChannels {
		names = append(names, string(ch))
	}
	slices.Sort(names)
	return names
}

// conditionNamesKnownVocabulary refuses a channel, destination kind or
// threshold the evaluator could never match.
//
// The same argument as conditionIsFeedable, met from the other side: those
// are selectors no endpoint fills, these are values no endpoint reports. A
// channel outside policy.Channel's constants, or a destination kind outside
// policy.DestinationKinds ("a kind outside this set scores zero and matches
// no selector", model.go), compiled, signed, shipped and never fired -- and
// until the console's editor offered every channel and every kind as a
// control, nothing but a hand-written API call could send one. A confidence
// or similarity above 1 is the same mistake in a number: both are fractions,
// so nothing the detection engine reports can ever clear the bar.
func conditionNamesKnownVocabulary(c policy.Condition) error {
	for _, sub := range c.All {
		if err := conditionNamesKnownVocabulary(sub); err != nil {
			return err
		}
	}
	for _, sub := range c.Any {
		if err := conditionNamesKnownVocabulary(sub); err != nil {
			return err
		}
	}
	if c.Not != nil {
		if err := conditionNamesKnownVocabulary(*c.Not); err != nil {
			return err
		}
	}

	for _, ch := range c.Channel {
		if !validPolicyChannels[ch] {
			return fmt.Errorf("channel: %q is not a channel the agent reports, so the rule "+
				"could never fire; the channels are %s", ch, strings.Join(policyChannelNames(), ", "))
		}
	}
	for _, op := range c.Operation {
		// Case-insensitive, the way policy.Condition.eval matches operations
		// (containsFold); a typo like "copy" for file_copy would pass an
		// exact comparison here but still never match, so the check has to
		// use the same matching the evaluator does.
		if !validPolicyOperations[strings.ToLower(op)] {
			return fmt.Errorf("operation: %q is not an operation the collector reports, so "+
				"the rule could never fire; the operations are %s",
				op, strings.Join(operationNames(), ", "))
		}
	}
	if c.File != nil {
		for _, t := range c.File.TrueTypes {
			// Lower-case only, the way the agent names them: containsFold
			// would forgive "XLSX", but the stored rule should read the
			// same as the incident it produces.
			if !extract.KnownTrueType(t) {
				return fmt.Errorf("file.true_type: %q is not a type the agent recognises, so the "+
					"rule could never fire; the types are %s", t, strings.Join(extract.TrueTypes, ", "))
			}
		}
	}
	if c.Destination != nil {
		for _, kind := range c.Destination.Kinds {
			if !slices.Contains(policy.DestinationKinds, kind) {
				return fmt.Errorf("destination.kinds: %q is not a destination kind, so the rule "+
					"could never fire; the kinds are %s", kind, strings.Join(policy.DestinationKinds, ", "))
			}
		}
		switch c.Destination.Account {
		case "", policy.AccountPersonal, policy.AccountCorporate:
		default:
			return fmt.Errorf("destination.account: %q is not an account kind; use %q or %q",
				c.Destination.Account, policy.AccountPersonal, policy.AccountCorporate)
		}
	}
	if c.Data != nil {
		for _, d := range c.Data.SourceDomains {
			if _, ok := policy.NormaliseDomainPattern(d); !ok {
				return fmt.Errorf("data.source_domains: %q is not a domain; write it as "+
					"example.com or *.example.com", d)
			}
		}
	}
	if c.Data != nil {
		if c.Data.MinConfidence > 1 {
			return errors.New("data.min_confidence is a fraction between 0 and 1; above 1 the " +
				"rule could never fire")
		}
		if c.Data.MinSimilarity > 1 {
			return errors.New("data.min_similarity is a fraction between 0 and 1; above 1 the " +
				"rule could never fire")
		}
	}
	return nil
}
