package api

import (
	"net/http"
	"slices"
	"strings"

	"github.com/dataspace-security/dssone/internal/policy"
)

// The policy-template catalogue: the "DLP that is easy to switch on" core.
//
// A ready-made policy per common case, grouped into packs and served to the
// console by a read-only endpoint (GET /api/v1/policy-templates). The DPDP
// pack comes first, because for an Indian tenant the Act's regulated
// identifiers are the reason they bought a DLP; the other packs are the
// follow-on cases.
//
// The catalogue lives in the server, not the agent: it is data, and it
// ships through the existing signed-bundle/policy machinery the moment an
// administrator turns one of its templates into a policy -- no new channel,
// no version to keep in step with the agent binary. A content pack (a new
// detector, a wider vocabulary) does not need to change this file, because
// a template is only ever a *pre-fill*: the rule an administrator gets, not
// a rule the fleet is given.
//
// Each template is one plain sentence plus a Record / Warn / Block badge
// (the verdict: log, warn or block), and the whole policy document behind
// it -- detectors, labels, channels, destinations, operations, the verdict
// and the message the endpoint shows. The document is the shape the
// console's editor pre-fills from (web/console/src/lib/policyForm.ts's
// stateFromDetail): every clause is one the form carries a control for,
// so choosing a template lands in an editor with nothing in its
// pass-through notice, and saving one changes nothing the form did not
// show. Every template is also validated with the same
// policyRequest.validate() a real policy is, in
// policy_templates_validation_test.go: a template that would be refused at
// publish time is a catalogue bug, not an author's.

// Pack ids, in the order the catalogue ships them.
const (
	PackDPDP      = "dpdp"
	PackGenAI     = "genai"
	PackCode      = "code"
	PackCloud     = "cloud_files"
	PackEmail     = "email_chat"
	PackRemovable = "removable"
	PackPrint     = "print_screen"
	PackRisky     = "risky_software"
)

// The verdicts a template may carry: the badge the gallery shows.
//
// "record" is the log verdict -- the quietest thing the engine does, which
// is why it is the safe pre-fill for anything the author has not decided to
// warn or block on. Every template's verdict is one of these three; the
// other verdicts (allow, justify, approve, quarantine) are deliberate
// choices an author makes in the editor, not catalogue defaults.
const (
	VerdictRecord = "log"
	VerdictWarn   = "warn"
	VerdictBlock  = "block"
)

type policyTemplate struct {
	// ID is stable: the console deep-links a card as /policies?template=<id>.
	ID string `json:"id"`
	// Pack is one of the Pack* constants; the handler groups by it.
	Pack string `json:"pack"`
	// Title is the card's heading; Sentence is the one plain line beneath it.
	Title    string `json:"title"`
	Sentence string `json:"sentence"`
	// Country is the market the template is written for; empty is the
	// global default. The catalogue's only country-specific pack is DPDP's,
	// and the endpoint's ?country= filter is built for it -- India first,
	// and a filter that says so.
	Country string `json:"country,omitempty"`
	// Severity and Verdict are what the pre-filled policy starts with.
	Severity string `json:"severity"`
	Verdict  string `json:"verdict"`
	// Name is the policy name the editor pre-fills; Message is what the
	// endpoint tells the person when the rule fires (empty for record).
	Name    string `json:"name"`
	Message string `json:"message,omitempty"`
	// Document is the pre-fill: detectors, labels, channels, destinations,
	// the verdict and its modifiers. Validated exactly like a stored
	// policy's (policyRequest.validate), so it is a rule the fleet can
	// actually act on, not an illustration.
	Document policy.PolicyDocument `json:"document"`
	// Frameworks are the regulations and standards the template helps with
	// (gaps_p5_templates.go), derived from the data it protects.
	Frameworks []string `json:"frameworks"`
}

type templatePack struct {
	ID        string           `json:"id"`
	Label     string           `json:"label"`
	Blurb     string           `json:"blurb"`
	Country   string           `json:"country,omitempty"`
	Count     int              `json:"count"`
	Templates []policyTemplate `json:"templates"`
}

type policyTemplatesResponse struct {
	// The countries the catalogue covers, for the console's filter.
	// Derived rather than hand-listed, so a pack that adds a market shows up.
	Countries []string `json:"countries"`
	// Every template the filter keeps, so a client that wants the number
	// does not have to sum the packs.
	Count int            `json:"count"`
	Packs []templatePack `json:"packs"`
	// Frameworks are the frameworks the kept templates help with, each with
	// the clause it is about and how many kept templates carry it.
	Frameworks []templateFramework `json:"frameworks"`
}

// packMeta is one row of the catalogue's header: what a pack is, in one line.
type packMeta struct {
	ID      string
	Label   string
	Blurb   string
	Country string
}

// The catalogue order is product order: the DPDP pack first, then the
// cases an Indian workspace actually meets, most followed first.
var packMetaOrder = []packMeta{
	{
		ID: PackDPDP, Label: "DPDP Act 2023",
		Blurb: "The identifiers the Act puts on data fiduciaries: one start per " +
			"regulated number, from the strictest on.",
		Country: "india",
	},
	{
		ID: PackGenAI, Label: "GenAI",
		Blurb: "Prompts, replies and the tools: where content goes to AI, what " +
			"comes back, and the unapproved tools in between.",
	},
	{
		ID: PackCode, Label: "Source code & secrets",
		Blurb: "Keys, tokens, private keys and database passwords — and the " +
			"channels they must not leave on.",
	},
	{
		ID: PackCloud, Label: "Cloud & file sharing",
		Blurb: "Cloud sync, personal accounts, archives, and files settling " +
			"on the device.",
	},
	{
		ID: PackEmail, Label: "Email & chat",
		Blurb: "Outbound messages, attachments, and pastes into messaging apps.",
	},
	{
		ID: PackRemovable, Label: "Removable media",
		Blurb: "USB and other removable drives: what may be copied off, and " +
			"what may not.",
	},
	{
		ID: PackPrint, Label: "Print & screen",
		Blurb: "Printers and screenshots: the two ways content leaves without " +
			"a network.",
	},
	{
		ID: PackRisky, Label: "Risky software",
		Blurb: "The apps that move data behind your back: remote desktop, P2P, " +
			"personal cloud.",
	},
}

// --- The detector and selector vocabulary the catalogue is built from ------
//
// Every name here is a built-in detector id (internal/detection/detectors.go),
// a channel, an operation or a destination kind the evaluator accepts, and
// policy_templates_validation_test.go checks each against the real set, so
// a template that names something no endpoint reports is caught at test time
// the way a stored policy is caught at publish time.

// The DPDP identifiers, the pack's own list.
var dpdpDetectors = []string{
	"aadhaar", "pan", "gstin", "ifsc", "upi_vpa",
	"in_passport", "in_voter_id", "in_driving_licence",
}

// The personal identifiers a customer-master or statement carries, the
// DPDP list plus the two contact fields that make a record a person's.
var dpdpPII = append(slices.Clone(dpdpDetectors), "in_mobile", "email")

// The three numbers a payment needs: a UPI handle, a bank account number,
// an IFSC code.
var paymentDetectors = []string{"ifsc", "upi_vpa", "in_bank_account"}

// The secrets a code pack is written for, the onboarding pack's list plus
// the two that most often sit beside it.
var secretDetectors = []string{
	"aws_access_key", "azure_storage_key", "google_api_key",
	"github_token", "slack_token", "stripe_live_key",
	"private_key", "db_connection_string", "jwt",
}

// The regulated identifiers that "confidential content" means in this
// catalogue: the DPDP list plus the two contact fields. The label the
// workspace puts on its own content is a separate clause in the same rule,
// which is what the editor's label field shows.
var confidentialDetectors = dpdpPII

// The messaging apps a chat template's pre-fill names; the list an
// administrator edits to their own fleet, which is what the card says.
var chatApps = []string{"teams.exe", "slack.exe", "whatsapp.exe", "signal.exe"}

// The remote desktop apps, and the P2P clients a risky-software start names.
var rdpApps = []string{"mstsc.exe", "teamviewer.exe", "anydesk.exe"}
var p2pApps = []string{"utorrent.exe", "qbittorrent.exe", "bitTorrent.exe", "deluge.exe"}

// The AI tools the "unapproved tools" start warns on, beside the label and
// the identifiers; the domain list is the editor's own to make the
// workspace's.
var aiToolDomains = []string{
	"*openai.com", "chatgpt.com", "claude.ai", "*anthropic.com",
	"gemini.google.com", "poe.com", "*mistral.ai",
}

// --- Document builders ------------------------------------------------------
//
// The builders write exactly the shapes the editor's own form produces
// (web/console/src/lib/policyForm.ts's formClauses: one clause per
// control), so a pre-fill round-trips through stateFromDetail without a
// single clause landing in the form's pass-through notice. A document is
// a top-level all of flat clauses -- channel, operation, detector rows,
// label, destination, application -- and never a nested all or a label
// inside an any: those two are the shapes the form has no control for,
// and a pre-fill whose editor says "these settings are kept as stored"
// is a pre-fill that did not land.

// leaf wraps one clause into a document with the record action.
func leaf(c policy.Condition) policy.PolicyDocument {
	return policy.PolicyDocument{Match: c, Action: actionFor(VerdictRecord)}
}

// docOf is a top-level all of the clauses given, with the record action;
// one clause stays a leaf, the way the editor's own document for one
// control is.
func docOf(clauses ...policy.Condition) policy.PolicyDocument {
	match := policy.Condition{All: clauses}
	if len(clauses) == 1 {
		match = clauses[0]
	}
	return policy.PolicyDocument{Match: match, Action: actionFor(VerdictRecord)}
}

// actionFor is a template's starting action: a record is quiet, a warn or
// a block tells the person and opens the incident (the verdict's own default,
// policy.Verdict.OpensIncidentByDefault, so a record template does not start
// with "Open an incident" ticked), and the evidence is
// redacted everywhere, since full capture is not available and a template
// should never start at a setting the server would refuse.
func actionFor(verdict string) policy.Action {
	a := policy.Action{
		Verdict:         policy.Verdict(verdict),
		CreateIncident:  policy.Verdict(verdict).OpensIncidentByDefault(),
		CaptureEvidence: policy.EvidenceRedacted,
	}
	if verdict != VerdictRecord {
		a.NotifyUser = true
	}
	return a
}

// detectorRow is one data clause with its own minimum: the editor's
// detector row, min_count 1 because a zero is the evaluator's default.
func detectorRow(d string) policy.Condition {
	return policy.Condition{Data: &policy.DataCondition{Detector: d, MinCount: 1}}
}

// anyOf is one detector any-group: the editor's "any of these" mode.
func anyOf(detectors ...string) policy.Condition {
	rows := make([]policy.Condition, 0, len(detectors))
	for _, d := range detectors {
		rows = append(rows, detectorRow(d))
	}
	return policy.Condition{Any: rows}
}

// labelClause is the editor's classification-label control: a data clause
// that names only the label.
func labelClause(label string) policy.Condition {
	return policy.Condition{Data: &policy.DataCondition{Label: label}}
}

func channelsDoc(channels ...policy.Channel) policy.Condition {
	return policy.Condition{Channel: channels}
}

func appsDoc(processes ...string) policy.Condition {
	return policy.Condition{Application: &policy.ApplicationSel{Processes: processes}}
}

func opsDoc(ops ...string) policy.Condition {
	return policy.Condition{Operation: ops}
}

func destKindsDoc(kinds ...string) policy.Condition {
	return policy.Condition{Destination: &policy.DestinationSel{Kinds: kinds}}
}

func destDomainsDoc(domains ...string) policy.Condition {
	return policy.Condition{Destination: &policy.DestinationSel{Domains: domains}}
}

// withAction returns a document with the same match and the action set:
// the templates call it with the action for their verdict, and adjust a
// modifier where the start means it.
func withAction(doc policy.PolicyDocument, a policy.Action) policy.PolicyDocument {
	doc.Action = a
	return doc
}

// --- The catalogue ----------------------------------------------------------

// The DPDP Act 2023 pack.
//
// One start per regulated identifier, and the two shapes they travel in:
// a customer master (a person's details together) and a statement (an
// account number beside its IFSC). The pack is the country filter's point:
// an Indian tenant who picks "India" in the gallery sees this pack and
// only this one.
var dpdpPack = []policyTemplate{
	{
		ID: "dpdp_block_aadhaar", Pack: PackDPDP, Country: "india",
		Title: "Block Aadhaar numbers from leaving",
		Sentence: "Stop an Aadhaar number moving on any channel — it is the " +
			"personal identifier the Act puts on a data fiduciary, and one " +
			"number is enough.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block Aadhaar numbers",
		Message: "This contains an Aadhaar number, a personal identifier the " +
			"DPDP Act protects. It cannot leave the company this way.",
		Document: withAction(leaf(detectorRow("aadhaar")), actionFor(VerdictBlock)),
	},
	{
		ID: "dpdp_block_pan_gstin", Pack: PackDPDP, Country: "india",
		Title: "Block PAN and GSTIN numbers",
		Sentence: "Stop PANs and GSTINs moving: the two numbers a tax document " +
			"is built around, and the two that make a leak reportable.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block PAN and GSTIN numbers",
		Message: "This contains a PAN or GSTIN. Tax identifiers stay inside " +
			"the approved systems.",
		Document: withAction(leaf(anyOf("pan", "gstin")), actionFor(VerdictBlock)),
	},
	{
		ID: "dpdp_record_master", Pack: PackDPDP, Country: "india",
		Title: "Record customer-master files",
		Sentence: "Watch for a page that carries a customer's details together " +
			"— a mobile number beside an Aadhaar — and record it before " +
			"anything is blocked.",
		Severity: "medium", Verdict: VerdictRecord,
		Name: "Record customer-master files",
		Document: withAction(docOf(detectorRow("in_mobile"), detectorRow("aadhaar")),
			actionFor(VerdictRecord)),
	},
	{
		ID: "dpdp_block_statement", Pack: PackDPDP, Country: "india",
		Title: "Block bank statements",
		Sentence: "Stop a bank statement leaving: an account number that sits " +
			"beside its IFSC is a statement, and a statement is money's " +
			"record.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block bank statements",
		Message: "This reads like a bank statement (an account number beside " +
			"its IFSC). Statements go through the accounting system, not " +
			"here.",
		Document: withAction(docOf(detectorRow("in_bank_account"), detectorRow("ifsc")),
			actionFor(VerdictBlock)),
	},
	{
		ID: "dpdp_block_payment", Pack: PackDPDP, Country: "india",
		Title: "Block payment identifiers",
		Sentence: "Stop UPI handles, bank account numbers and IFSC codes moving " +
			"together or alone: the three numbers a payment needs.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block payment identifiers",
		Message: "This contains payment details. Payment data moves only " +
			"through the payment system.",
		Document: withAction(leaf(anyOf(paymentDetectors...)), actionFor(VerdictBlock)),
	},
	{
		ID: "dpdp_block_passport", Pack: PackDPDP, Country: "india",
		Title: "Block passport numbers",
		Sentence: "Stop Indian passport numbers moving: the identity document " +
			"behind every KYC, and the one a fraud needs most.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block passport numbers",
		Message: "This contains a passport number. Identity documents stay " +
			"with the person who holds them.",
		Document: withAction(leaf(detectorRow("in_passport")), actionFor(VerdictBlock)),
	},
	{
		ID: "dpdp_block_voter", Pack: PackDPDP, Country: "india",
		Title: "Block voter IDs (EPIC)",
		Sentence: "Stop voter IDs moving: the second identity document in " +
			"every customer record, and the one that completes a person's " +
			"file.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block voter IDs",
		Message: "This contains a voter ID. It is part of a person's identity " +
			"file, and it does not travel.",
		Document: withAction(leaf(detectorRow("in_voter_id")), actionFor(VerdictBlock)),
	},
	{
		ID: "dpdp_block_licence", Pack: PackDPDP, Country: "india",
		Title: "Block driving licence numbers",
		Sentence: "Stop driving licence numbers moving: the third of the three " +
			"identity documents a customer master is built from.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block driving licence numbers",
		Message: "This contains a driving licence number. It is part of a " +
			"person's identity file, and it does not travel.",
		Document: withAction(leaf(detectorRow("in_driving_licence")), actionFor(VerdictBlock)),
	},
	{
		ID: "dpdp_warn_pii", Pack: PackDPDP, Country: "india",
		Title:    "Record personal contact data",
		Sentence: "Record when a person's contact data leaves — a mobile number, a PAN or a UPI handle are the fields a customer record is built from. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record personal contact data",
		Message: "This looks like a customer's personal data. Check that it is " +
			"going somewhere approved before it moves.",
		Document: withAction(leaf(anyOf("in_mobile", "aadhaar", "pan", "upi_vpa")),
			actionFor(VerdictRecord)),
	},
	{
		ID: "dpdp_record_pii", Pack: PackDPDP, Country: "india",
		Title: "Record regulated identifiers",
		Sentence: "Record every regulated identifier the engine finds, on any " +
			"channel, so the audit trail exists before anything is blocked.",
		Severity: "medium", Verdict: VerdictRecord,
		Name:     "Record regulated identifiers",
		Document: withAction(leaf(anyOf(dpdpPII...)), actionFor(VerdictRecord)),
	},
}

// The GenAI pack.
var genaiPack = []policyTemplate{
	{
		ID: "genai_record_prompts", Pack: PackGenAI,
		Title: "Record what goes to AI",
		Sentence: "Record every prompt and every file that goes to an AI tool, " +
			"so the workspace can see where its content lands before it " +
			"decides what to do about it.",
		Severity: "medium", Verdict: VerdictRecord,
		Name:     "Record AI prompts",
		Document: withAction(leaf(channelsDoc(policy.AIPrompt)), actionFor(VerdictRecord)),
	},
	{
		ID: "genai_block_confidential", Pack: PackGenAI,
		Title: "Block regulated prompts",
		Sentence: "Stop a prompt that carries a regulated identifier from " +
			"reaching an AI assistant; the label the workspace puts on its " +
			"own content is the editor's to add, the identifiers are the " +
			"start.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block regulated AI prompts",
		Message: "This prompt carries regulated data. It does not go to an AI " +
			"tool.",
		Document: withAction(docOf(
			channelsDoc(policy.AIPrompt),
			anyOf("aadhaar", "pan", "gstin", "ifsc", "upi_vpa"),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "genai_redact_prompts", Pack: PackGenAI,
		Title: "Redact identifiers in prompts",
		Sentence: "Mask the regulated identifiers in a prompt and let the rest " +
			"of it through: the work goes on, the numbers do not leave.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Redact identifiers in AI prompts",
		Document: func() policy.PolicyDocument {
			d := withAction(docOf(
				channelsDoc(policy.AIPrompt),
				anyOf(confidentialDetectors...),
			), actionFor(VerdictRecord))
			// Redaction composes with the verdict: the masked content
			// goes through, the match is recorded. Only ai_prompt and
			// browser_upload have the machinery, and this rule is scoped
			// to ai_prompt, so the server's channel check passes.
			d.Action.RedactContent = true
			return d
		}(),
	},
	{
		ID: "genai_block_response_paste", Pack: PackGenAI,
		Title: "Block copying from AI replies",
		Sentence: "Stop an AI reply that carries a regulated identifier from " +
			"being copied back into the workspace: the answer is often " +
			"worse than the question.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block regulated data in AI replies",
		Message: "This AI reply carries regulated data. It cannot be copied " +
			"forward.",
		Document: withAction(docOf(
			channelsDoc(policy.AIResponse),
			anyOf(dpdpDetectors...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "genai_warn_unapproved_tools", Pack: PackGenAI,
		Title: "Warn on unapproved AI tools",
		Sentence: "Warn when regulated data goes to a web AI tool: the domain " +
			"list is the start, and the editor makes it the workspace's " +
			"own.",
		Severity: "high", Verdict: VerdictWarn,
		Name: "Warn on unapproved AI tools",
		Message: "This goes to a web AI tool the workspace has not approved " +
			"for regulated data. Choose an approved one, or clear the data " +
			"first.",
		Document: withAction(docOf(
			channelsDoc(policy.BrowserUpload),
			destDomainsDoc(aiToolDomains...),
			anyOf("aadhaar", "pan", "upi_vpa", "ifsc"),
		), actionFor(VerdictWarn)),
	},
}

// The source code & secrets pack.
var codePack = []policyTemplate{
	{
		ID: "code_block_secrets", Pack: PackCode,
		Title: "Block secrets from leaving",
		Sentence: "Stop a cloud key, private key or service token leaving on " +
			"any channel: secrets belong in the vault, not the file that " +
			"moves.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block secrets from leaving",
		Message: "This contains a key or a token. Secrets live in the vault, " +
			"and they do not move this way.",
		Document: withAction(leaf(anyOf(secretDetectors...)), actionFor(VerdictBlock)),
	},
	{
		ID: "code_block_db_passwords", Pack: PackCode,
		Title: "Block database passwords",
		Sentence: "Stop a database connection string with its password in the " +
			"clear from being copied or sent: the one secret that unlocks " +
			"everything else.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block database connection strings",
		Message: "This contains a database password. Connection strings with " +
			"credentials do not move.",
		Document: withAction(leaf(detectorRow("db_connection_string")), actionFor(VerdictBlock)),
	},
	{
		ID: "code_block_private_keys", Pack: PackCode,
		Title: "Block private keys",
		Sentence: "Stop a private key from leaving the device: one copy " +
			"outside is a key that can never be un-leaked.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block private keys",
		Message: "This contains a private key. It does not leave this " +
			"machine.",
		Document: withAction(leaf(detectorRow("private_key")), actionFor(VerdictBlock)),
	},
	{
		ID: "code_block_ai", Pack: PackCode,
		Title: "Block code and secrets in AI",
		Sentence: "Stop source code and secrets from being pasted into an AI " +
			"assistant: the model keeps what it is shown.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block secrets in AI prompts",
		Message: "This prompt carries code or a secret. It does not go to an " +
			"AI tool.",
		Document: withAction(docOf(
			channelsDoc(policy.AIPrompt),
			anyOf(secretDetectors...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "code_warn_archive", Pack: PackCode,
		Title:    "Record secrets being archived",
		Sentence: "Record when a file carrying keys or tokens is zipped or archived: the archive is the file that gets carried out later. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record archiving of secrets",
		Message: "This file carries keys or tokens. Before it is archived, " +
			"check that the archive itself is somewhere it belongs.",
		Document: withAction(docOf(
			channelsDoc(policy.Archive),
			anyOf(secretDetectors...),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "code_block_outbound", Pack: PackCode,
		Title: "Block secrets by email or upload",
		Sentence: "Stop keys and tokens from being sent in an email or " +
			"uploaded through the browser: the two channels a secret " +
			"actually travels on.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block secrets by email and upload",
		Message: "This carries a key or a token. It cannot be emailed or " +
			"uploaded.",
		Document: withAction(docOf(
			channelsDoc(policy.Email, policy.BrowserUpload),
			anyOf(secretDetectors...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "code_block_clipboard", Pack: PackCode,
		Title: "Block secrets on the clipboard",
		Sentence: "Stop a key or a token from being copied to the clipboard: " +
			"the clipboard is the channel that crosses every other one.",
		Severity: "high", Verdict: VerdictBlock,
		Name:    "Block secrets on the clipboard",
		Message: "This carries a secret. It cannot be copied.",
		Document: withAction(docOf(
			channelsDoc(policy.Clipboard),
			anyOf(secretDetectors...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "code_block_restricted", Pack: PackCode,
		Title: "Block restricted documents",
		Sentence: "Stop anything labelled restricted from leaving: the label " +
			"is the mark the workspace puts on its own code and its own " +
			"papers.",
		Severity: "high", Verdict: VerdictBlock,
		Name:     "Block restricted-labeled content",
		Message:  "This is labelled restricted. It stays inside the workspace.",
		Document: withAction(leaf(labelClause("RESTRICTED")), actionFor(VerdictBlock)),
	},
	{
		ID: "code_record_secrets", Pack: PackCode,
		Title: "Record every secret found",
		Sentence: "Record every secret the engine finds, wherever it is, so " +
			"the exposure is known before anything is blocked.",
		Severity: "medium", Verdict: VerdictRecord,
		Name:     "Record secrets found",
		Document: withAction(leaf(anyOf(secretDetectors...)), actionFor(VerdictRecord)),
	},
}

// The cloud & file sharing pack.
var cloudPack = []policyTemplate{
	{
		ID: "cloud_block_confidential", Pack: PackCloud,
		Title: "Block regulated data in cloud sync",
		Sentence: "Stop a file that carries a regulated identifier from " +
			"reaching a cloud service; the approved destinations are the " +
			"ones named in the editor.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block regulated data in cloud sync",
		Message: "This carries regulated data. It does not sync to a cloud " +
			"service.",
		Document: withAction(docOf(
			channelsDoc(policy.CloudSync),
			anyOf(confidentialDetectors...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "cloud_warn_external", Pack: PackCloud,
		Title:    "Record external file sharing",
		Sentence: "Record when a file leaves as a share to an external service. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "medium", Verdict: VerdictRecord,
		Name: "Record external file sharing",
		Message: "This file goes to an external service. Confirm that is " +
			"where it should go.",
		Document: withAction(docOf(
			channelsDoc(policy.CloudSync),
			destKindsDoc("external"),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "cloud_block_personal", Pack: PackCloud,
		Title: "Block personal accounts",
		Sentence: "Stop regulated data reaching a personal account: the sync " +
			"to somebody's own drive is the leak the company cannot see.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block data to personal accounts",
		Message: "This goes to a personal account. Company data stays on " +
			"company services.",
		Document: withAction(docOf(
			channelsDoc(policy.CloudSync),
			destKindsDoc("personal"),
			anyOf("aadhaar", "pan", "upi_vpa", "ifsc"),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "cloud_block_archive", Pack: PackCloud,
		Title: "Block archiving regulated data",
		Sentence: "Stop a file carrying regulated identifiers being zipped or " +
			"archived: the archive is how the data gets carried out later, " +
			"and it is the shape no channel rule sees.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block archiving regulated data",
		Message: "This file carries regulated identifiers. It cannot be " +
			"archived for moving.",
		Document: withAction(docOf(
			channelsDoc(policy.Archive),
			anyOf(dpdpDetectors...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "file_record_writes", Pack: PackCloud,
		Title: "Record regulated file writes",
		Sentence: "Record when a file carrying regulated data settles on the " +
			"device, so the workspace knows where its data at rest actually " +
			"is.",
		Severity: "medium", Verdict: VerdictRecord,
		Name: "Record regulated file writes",
		Document: withAction(docOf(
			channelsDoc(policy.File),
			anyOf(confidentialDetectors...),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "file_block_writes", Pack: PackCloud,
		Title: "Block regulated file writes",
		Sentence: "Stop a file that carries regulated identifiers being " +
			"written to disk: the data does not settle where it is not " +
			"meant to.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block regulated file writes",
		Message: "This file carries regulated identifiers. It cannot be " +
			"written here.",
		Document: withAction(docOf(
			channelsDoc(policy.File),
			anyOf(dpdpDetectors...),
		), actionFor(VerdictBlock)),
	},
}

// The email & chat pack.
var emailPack = []policyTemplate{
	{
		ID: "email_block_pii", Pack: PackEmail,
		Title: "Block identifiers by email",
		Sentence: "Stop an email that carries a regulated identifier: the " +
			"message or the attachment, both of them.",
		Severity: "critical", Verdict: VerdictBlock,
		Name:    "Block regulated data by email",
		Message: "This email carries regulated data. It cannot be sent.",
		Document: withAction(docOf(
			channelsDoc(policy.Email),
			anyOf(dpdpPII...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "email_block_card", Pack: PackEmail,
		Title: "Never send card numbers by email",
		Sentence: "Stop a payment card number from being sent by email, ever: " +
			"card data has its own law, and email is not the payment " +
			"system.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block card numbers by email",
		Message: "This email carries a card number. Card data goes through " +
			"the payment system, not here.",
		Document: withAction(docOf(
			channelsDoc(policy.Email),
			detectorRow("payment_card"),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "email_warn_external", Pack: PackEmail,
		Title: "Warn on external emails",
		Sentence: "Warn when a restricted-labeled email goes to an external " +
			"destination: the person is told, and the record is kept.",
		Severity: "high", Verdict: VerdictWarn,
		Name: "Warn on external restricted email",
		Message: "This email is restricted and it goes outside the workspace. " +
			"Confirm the recipient.",
		Document: withAction(docOf(
			channelsDoc(policy.Email),
			destKindsDoc("external"),
			labelClause("RESTRICTED"),
		), actionFor(VerdictWarn)),
	},
	{
		ID: "chat_block_pii", Pack: PackEmail,
		Title: "Block identifiers in chat",
		Sentence: "Stop an identifier being pasted into a messaging app — " +
			"the app list is the pre-fill, and the editor is where it is " +
			"made the workspace's own.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block regulated data in chat",
		Message: "This carries regulated data, and chat is not where it " +
			"moves.",
		Document: withAction(docOf(
			appsDoc(chatApps...),
			anyOf(dpdpPII...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "chat_warn_confidential", Pack: PackEmail,
		Title:    "Record restricted chat",
		Sentence: "Record when a restricted document is pasted into a messaging app: the label is the mark. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record restricted data in chat",
		Message: "This is labelled restricted. Before it goes into a chat, " +
			"check that is where it belongs.",
		Document: withAction(docOf(
			appsDoc(chatApps...),
			labelClause("RESTRICTED"),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "chat_record_pastes", Pack: PackEmail,
		Title: "Record chat pastes",
		Sentence: "Record what is pasted into messaging apps, so the audit " +
			"trail says where content moved even when nothing was stopped.",
		Severity: "medium", Verdict: VerdictRecord,
		Name: "Record pastes into chat",
		Document: withAction(docOf(
			appsDoc(chatApps...),
			opsDoc("paste_out"),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "email_record_confidential", Pack: PackEmail,
		Title: "Record regulated email out",
		Sentence: "Record every regulated email that leaves the workspace, so " +
			"the outbox of the company's sensitive data is a thing that can " +
			"be read.",
		Severity: "medium", Verdict: VerdictRecord,
		Name: "Record regulated email out",
		Document: withAction(docOf(
			channelsDoc(policy.Email),
			anyOf(confidentialDetectors...),
		), actionFor(VerdictRecord)),
	},
}

// The removable media pack.
var removablePack = []policyTemplate{
	{
		ID: "usb_block_pii", Pack: PackRemovable,
		Title: "Block identifiers on USB",
		Sentence: "Stop a regulated identifier being copied to a USB drive: " +
			"the stick is the channel that leaves the building.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block regulated data on USB",
		Message: "This carries regulated data, and it does not go onto a USB " +
			"drive.",
		Document: withAction(docOf(
			channelsDoc(policy.USB),
			anyOf(dpdpPII...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "usb_warn_label", Pack: PackRemovable,
		Title:    "Record labeled files to USB",
		Sentence: "Record when a restricted-labeled file goes to a USB drive. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record labeled files to USB",
		Message: "This file is restricted. Before it goes onto a USB drive, " +
			"check that is where it belongs.",
		Document: withAction(docOf(
			channelsDoc(policy.USB),
			labelClause("RESTRICTED"),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "usb_block_writes", Pack: PackRemovable,
		Title: "Block writes of regulated files",
		Sentence: "Stop a file with regulated identifiers being written to " +
			"removable media: reads can stay allowed, writes cannot.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block regulated writes to USB",
		Message: "This file carries regulated data. It cannot be written to " +
			"a removable drive.",
		Document: withAction(docOf(
			channelsDoc(policy.USB),
			opsDoc("write"),
			anyOf(dpdpDetectors...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "usb_warn_pair", Pack: PackRemovable,
		Title:    "Record paired identifiers",
		Sentence: "Record when an Aadhaar number travels with a mobile number: the pair is a person, and a person is the data the Act exists for. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record paired identifiers to USB",
		Message: "This carries an identifier with a person's contact detail. " +
			"Before it moves, check that is where it belongs.",
		Document: withAction(docOf(
			channelsDoc(policy.USB),
			detectorRow("aadhaar"),
			detectorRow("in_mobile"),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "usb_record", Pack: PackRemovable,
		Title: "Record regulated data on USB",
		Sentence: "Record every move of regulated data to removable media, so " +
			"the evidence is there before the decision to block is made.",
		Severity: "medium", Verdict: VerdictRecord,
		Name: "Record regulated data on USB",
		Document: withAction(docOf(
			channelsDoc(policy.USB),
			anyOf(dpdpDetectors...),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "usb_block_secrets", Pack: PackRemovable,
		Title: "Block secrets on USB",
		Sentence: "Stop a cloud key or a private key from being copied off to " +
			"a USB drive: a stick with a key on it is the incident waiting " +
			"to happen.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block secrets on USB",
		Message: "This carries a key or a token. It does not go onto a USB " +
			"drive.",
		Document: withAction(docOf(
			channelsDoc(policy.USB),
			anyOf("aws_access_key", "private_key", "db_connection_string",
				"github_token", "stripe_live_key"),
		), actionFor(VerdictBlock)),
	},
}

// The print & screen pack.
var printPack = []policyTemplate{
	{
		ID: "print_block_pii", Pack: PackPrint,
		Title: "Block regulated prints",
		Sentence: "Stop a document carrying regulated identifiers from being " +
			"printed: paper is the copy that outlives every revocation.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block regulated data from printing",
		Message: "This document carries regulated data. It cannot be " +
			"printed.",
		Document: withAction(docOf(
			channelsDoc(policy.Print),
			anyOf(dpdpPII...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "print_warn_label", Pack: PackPrint,
		Title:    "Record labeled prints",
		Sentence: "Record when a restricted-labeled document is printed. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record restricted prints",
		Message: "This document is restricted. Before it is printed, check " +
			"that paper is where it should go.",
		Document: withAction(docOf(
			channelsDoc(policy.Print),
			labelClause("RESTRICTED"),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "print_block_external", Pack: PackPrint,
		Title: "Block regulated data to external printers",
		Sentence: "Stop regulated data reaching a printer that is not an " +
			"internal one: the printer outside the approved set is the " +
			"leak.",
		Severity: "high", Verdict: VerdictBlock,
		Name: "Block regulated data to external printers",
		Message: "This goes to a printer outside the approved set. It does " +
			"not print.",
		Document: withAction(docOf(
			channelsDoc(policy.Print),
			destKindsDoc("external"),
			anyOf(dpdpDetectors...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "print_record", Pack: PackPrint,
		Title: "Record print jobs",
		Sentence: "Record every print job, so an auditor can say who printed " +
			"what, and when.",
		Severity: "medium", Verdict: VerdictRecord,
		Name:     "Record print jobs",
		Document: withAction(leaf(channelsDoc(policy.Print)), actionFor(VerdictRecord)),
	},
	{
		ID: "screen_block_capture", Pack: PackPrint,
		Title: "Block screenshots of regulated data",
		Sentence: "Stop a screenshot of a screen that shows regulated " +
			"identifiers: the image is the copy, and the copy is the leak.",
		Severity: "critical", Verdict: VerdictBlock,
		Name:    "Block screenshots of regulated data",
		Message: "This screen carries regulated data. It cannot be captured.",
		Document: withAction(docOf(
			channelsDoc(policy.Screenshot),
			anyOf(dpdpPII...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "screen_warn_capture", Pack: PackPrint,
		Title:    "Record restricted screenshots",
		Sentence: "Record when a screenshot is taken over a restricted screen. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record restricted screenshots",
		Message: "This screen is restricted. Before it is captured, check " +
			"that is where it should go.",
		Document: withAction(docOf(
			channelsDoc(policy.Screenshot),
			labelClause("RESTRICTED"),
		), actionFor(VerdictRecord)),
	},
}

// The risky software pack.
var riskyPack = []policyTemplate{
	{
		ID: "risky_block_rdp", Pack: PackRisky,
		Title: "Block remote desktop moving data",
		Sentence: "Stop a remote desktop session from moving regulated " +
			"identifiers out: the session is the channel the stick cannot " +
			"be.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block remote desktop data movement",
		Message: "This carries regulated data, and it does not move over a " +
			"remote session.",
		Document: withAction(docOf(
			appsDoc(rdpApps...),
			opsDoc("clipboard_copy", "file_copy"),
			anyOf(dpdpPII...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "risky_warn_personal_cloud", Pack: PackRisky,
		Title:    "Record personal cloud clients",
		Sentence: "Record when a personal cloud client moves regulated data: the client's own sync is the channel no other policy sees. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record personal cloud clients",
		Message: "This is moved by a personal cloud client. Before it syncs, " +
			"check that is where it belongs.",
		Document: withAction(docOf(
			appsDoc("onedrive.exe", "dropbox.exe"),
			anyOf(dpdpDetectors...),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "risky_block_p2p", Pack: PackRisky,
		Title: "Block P2P apps touching data",
		Sentence: "Stop a P2P client from opening or copying a file that " +
			"carries regulated data: the swarm is where a leak stops being " +
			"contained.",
		Severity: "critical", Verdict: VerdictBlock,
		Name: "Block P2P apps from regulated data",
		Message: "This file carries regulated data, and it does not go to a " +
			"P2P client.",
		Document: withAction(docOf(
			appsDoc(p2pApps...),
			opsDoc("read", "file_copy"),
			anyOf(dpdpDetectors...),
		), actionFor(VerdictBlock)),
	},
	{
		ID: "risky_warn_mail_clients", Pack: PackRisky,
		Title:    "Record desktop mail clients",
		Sentence: "Record when a desktop mail client carries regulated identifiers: the client's outbox is the channel the web mail rules do not see. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record desktop mail clients",
		Message: "This mail client carries regulated data. Before it sends, " +
			"check the recipient.",
		Document: withAction(docOf(
			appsDoc("outlook.exe", "thunderbird.exe"),
			anyOf(dpdpPII...),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "risky_record_rdp", Pack: PackRisky,
		Title: "Record remote desktop copies",
		Sentence: "Record what a remote session copies, so the audit trail " +
			"says what moved even when nothing was stopped.",
		Severity: "medium", Verdict: VerdictRecord,
		Name: "Record remote desktop copies",
		Document: withAction(docOf(
			appsDoc(rdpApps...),
			opsDoc("clipboard_copy", "file_copy"),
		), actionFor(VerdictRecord)),
	},
	{
		ID: "risky_warn_browser_saves", Pack: PackRisky,
		Title:    "Record browser file saves",
		Sentence: "Record when a browser saves a file carrying regulated identifiers: the Downloads folder is where the data settles. Nothing on this channel can show the person a notice yet, so it records every match until the desktop notifier ships.",
		Severity: "high", Verdict: VerdictRecord,
		Name: "Record browser saves of regulated data",
		Message: "This file carries regulated data. Before it is saved, " +
			"check where it will go next.",
		Document: withAction(docOf(
			appsDoc("chrome.exe", "msedge.exe", "firefox.exe"),
			channelsDoc(policy.File),
			anyOf(dpdpDetectors...),
		), actionFor(VerdictRecord)),
	},
}

// policyTemplates is the whole catalogue, in pack order. The slice is the
// source of truth: the handler groups it by pack in packMetaOrder's order,
// and a pack that is not in packMetaOrder is a catalogue bug the test
// catches.
var policyTemplates = slices.Concat(
	dpdpPack, genaiPack, codePack, cloudPack,
	emailPack, removablePack, printPack, riskyPack,
)

// --- The endpoint -----------------------------------------------------------

// handleListPolicyTemplates answers the catalogue read: the packs, in order,
// with their counts, and a country filter that is the "India first" in the
// product's own words.
//
// The filter narrows to the market: ?country=india keeps only the
// country-scoped templates, which is how the gallery gets to the DPDP pack
// -- the one pack written for a market, and the one the product leads with.
// An unscoped query keeps the whole catalogue, scoped or not. A country no
// pack is written for keeps nothing, and that is the honest answer rather
// than a 400: the catalogue's next pack is the one that will answer the
// filter, and an empty gallery says so.
//
// The endpoint is a read: it creates nothing, touches no tenant row, and
// the answer is the same for every workspace that holds the DLP product.
// It is still authenticated (the catalogue is the product's own content,
// and the console's gallery is not a page an anonymous caller reads), and
// it is readable by every role, because picking a template is a pre-fill
// and the author's choices are the editor's, where the roles already
// apply.
func (s *Server) handleListPolicyTemplates(w http.ResponseWriter, r *http.Request) {
	country := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("country")))

	kept := filterTemplates(country)
	// A filter that keeps nothing still reports the markets the catalogue
	// has, so the console can say "the India pack has no match for that",
	// not "there are no countries".
	countries := catalogueCountries()

	// An empty slice, so a filter that keeps nothing answers [] not null.
	packs := []templatePack{}
	for _, meta := range packMetaOrder {
		var tpls []policyTemplate
		for _, t := range kept {
			if t.Pack == meta.ID {
				tpls = append(tpls, t)
			}
		}
		if len(tpls) == 0 {
			continue
		}
		packs = append(packs, templatePack{
			ID: meta.ID, Label: meta.Label, Blurb: meta.Blurb,
			Country: meta.Country, Count: len(tpls), Templates: tpls,
		})
	}

	writeJSON(w, r, http.StatusOK, policyTemplatesResponse{
		Countries:  countries,
		Count:      len(kept),
		Packs:      packs,
		Frameworks: frameworksOf(kept),
	})
}

// filterTemplates keeps the templates a country query names. An empty query
// keeps every template; a named one keeps only the templates scoped to it,
// because the filter says "show me the pack written for this market", not
// "the market's templates and everything else".
func filterTemplates(country string) []policyTemplate {
	if country == "" {
		return policyTemplates
	}
	kept := make([]policyTemplate, 0, len(policyTemplates))
	for _, t := range policyTemplates {
		if t.Country == country {
			kept = append(kept, t)
		}
	}
	return kept
}

// catalogueCountries is the distinct country values the catalogue carries,
// for the console's filter control. The order is the pack order's, so the
// first entry is the market the product leads with.
func catalogueCountries() []string {
	var out []string
	for _, t := range policyTemplates {
		if t.Country != "" && !slices.Contains(out, t.Country) {
			out = append(out, t.Country)
		}
	}
	return out
}
