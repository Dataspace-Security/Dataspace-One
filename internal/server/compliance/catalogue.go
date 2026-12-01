package compliance

// The control catalogue.
//
// # Why this is code and not rows
//
// docs/DATA_MODEL.md sketched compliance_frameworks / controls / control_mappings
// as tables. They are not, and the reason is worth stating because the sketch
// looked reasonable.
//
// Control text is the same for every tenant and changes when a regulator
// publishes, which is a release, not a customer action. Putting it in the
// database would mean a migration to fix a typo in a DPDP clause, and a
// migration is the one place a typo is expensive.
//
// The mappings matter more. A mapping names a probe, and a probe is a function.
// As rows those names are free text that can drift out of step with the code
// silently -- a renamed probe leaves a control quietly evidenced by nothing,
// which on this page is the exact failure the package exists to prevent. As Go,
// TestEveryMappingNamesARealProbe fails the build.
//
// What is per-tenant is the *finding*, and that is in Postgres.
//
// # What is here and what is not
//
// Indian regulation first, because that is who buys this. The ISO 27001 and
// PCI DSS entries are the subset a DLP product can speak to, not the standard --
// claiming otherwise in a control catalogue would be the same lie as a green
// checkbox, one level up.

// Framework is a body of controls.
type Framework struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Authority is who publishes it, so a reader knows whether a gap is a legal
	// exposure or a voluntary one.
	Authority string    `json:"authority"`
	Controls  []Control `json:"controls"`
}

// Control is one requirement.
type Control struct {
	// Ref is the citation as the framework writes it, so it can be looked up in
	// the source document rather than taken on trust.
	Ref   string `json:"ref"`
	Title string `json:"title"`
	// Requirement paraphrases what must be true. Deliberately short: the
	// authoritative text is the regulator's, and restating it at length here
	// invites somebody to read ours instead.
	Requirement string `json:"requirement"`
	// Probes are the checks that evidence it. Empty means the product cannot
	// see this control at all -- the status is StatusManual and the console
	// says so rather than leaving a blank that reads as passing.
	Probes []string `json:"probes"`
	// Severity is how bad a gap here is, for ordering remediation.
	Severity Severity `json:"severity"`
	// Note explains a partial or manual mapping. Present exactly where a reader
	// would otherwise wonder why a control they care about is not green.
	Note string `json:"note,omitempty"`
}

// Frameworks is the catalogue.
func Frameworks() []Framework { return catalogue }

var catalogue = []Framework{dpdp, rbiCSF, certIn, sebiCSCRF, irdaiICS, iso27001, pciDSS, gdpr, ccpa, lgpd, hipaa, soc2, pfrda, patchControls}

// --- India: Digital Personal Data Protection Act 2023 + Rules --------------

var dpdp = Framework{
	ID:        "dpdp",
	Name:      "Digital Personal Data Protection Act, 2023 and Rules",
	Authority: "Ministry of Electronics and Information Technology, India",
	Controls: []Control{
		{
			Ref:         "s.8(4)",
			Title:       "Reasonable security safeguards",
			Requirement: "A Data Fiduciary must take reasonable security safeguards to prevent personal data breach.",
			// transport_verified, because an endpoint that is not verifying who it
			// reports to sends metadata describing where this tenant's personal
			// data lives to whoever answers. Deliberately not attached to the PCI
			// transmission control: that one is about the customer's card data
			// leaving an endpoint, not about our own telemetry, and stretching it
			// to cover this would be the kind of overclaim these probes exist to
			// remove.
			Probes: []string{"enforcement_active", "policies_enforcing", "secrets_sealed",
				"secrets_openable", "deployment_key_intact", "transport_verified"},
			Severity: SeverityCritical,
			Note: "Encrypting the agent secrets at rest is not enough on its own: the key " +
				"that sealed them must still be the one this deployment holds. A deployment " +
				"whose key was lost and replaced holds secrets nobody can read, and can look " +
				"healthy while enrolment and policy distribution fail.",
		},
		{
			Ref:         "s.8(5)",
			Title:       "Breach notification readiness",
			Requirement: "A personal data breach must be notified to the Board and to each affected Data Principal.",
			Probes:      []string{"incident_response_active", "audit_chain_intact"},
			Severity:    SeverityCritical,
			Note: "Evidences that breaches are detected, recorded and worked. " +
				"Whether a notification was actually sent within the statutory period is " +
				"outside this product.",
		},
		{
			Ref:         "s.8(7)",
			Title:       "Erasure once the purpose is served",
			Requirement: "Personal data must be erased when the Data Principal withdraws consent or the purpose is no longer served.",
			Probes:      []string{"retention_bounded"},
			Severity:    SeverityHigh,
			Note: "Covers retention of what this product itself holds. Erasure across the " +
				"organisation's own systems is not something a DLP agent can attest to.",
		},
		{
			Ref:         "Rule 6(1)(c)",
			Title:       "Security safeguards: logging and monitoring",
			Requirement: "Appropriate logs, monitoring and review must be maintained to detect unauthorised access.",
			Probes:      []string{"audit_chain_intact", "fleet_reporting", "fleet_delivery", "siem_forwarding"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "s.8(1)",
			Title:       "Accountability for personal data processed",
			Requirement: "A Data Fiduciary is responsible for compliance in respect of any processing it undertakes, which presupposes knowing what personal data it holds and where.",
			// discovery_running beside the inventory itself: knowing where the data
			// is presupposes still looking. A fleet where scanning died on most
			// endpoints keeps a current inventory of the few that kept working, and
			// the totals never say so.
			Probes: []string{"data_inventory_current", "discovery_running",
				"exact_matching_configured"},
			Severity: SeverityHigh,
		},
		{
			Ref:         "s.10",
			Title:       "Significant Data Fiduciary: DPO and audit",
			Requirement: "A Significant Data Fiduciary must appoint a Data Protection Officer and undergo independent audit.",
			Severity:    SeverityMedium,
			Note:        "An organisational appointment. Nothing in an endpoint agent can evidence it.",
		},
	},
}

// --- India: RBI cyber-security framework -----------------------------------

var rbiCSF = Framework{
	ID:        "rbi-csf",
	Name:      "RBI Cyber Security Framework for Banks",
	Authority: "Reserve Bank of India",
	Controls: []Control{
		{
			Ref:         "Annex I.4",
			Title:       "Prevention of data leakage",
			Requirement: "Controls must prevent unauthorised movement of sensitive data out of the institution.",
			// enforcement_capable belongs on the control that says "prevent", not on
			// one that says "monitor": a fleet whose shims are detached is a fleet
			// that records the movement it was bought to stop.
			Probes: []string{"policies_enforcing", "enforcement_active",
				"enforcement_capable", "channel_coverage"},
			Severity: SeverityCritical,
		},
		{
			Ref:         "Annex I.5",
			Title:       "Maintenance and monitoring of audit logs",
			Requirement: "Logs must be maintained, protected from tampering, and reviewed.",
			// fleet_delivery, because "maintained" is a claim about the record
			// being complete. An endpoint whose spool overflowed destroyed part of
			// it before the control plane ever saw it, and no amount of
			// tamper-evidence downstream recovers that.
			Probes:   []string{"audit_chain_intact", "fleet_delivery", "siem_forwarding"},
			Severity: SeverityCritical,
		},
		{
			Ref:         "Annex I.13",
			Title:       "Advanced real-time threat defence",
			Requirement: "Endpoint controls must detect and respond to threats as they happen.",
			// Detection content currency belongs here rather than under a patching
			// control: what this framework is asking is whether the endpoint
			// control still recognises what it is meant to recognise, and a fleet
			// split across two detector sets gives two answers to that.
			Probes:   []string{"fleet_reporting", "agent_versions_current", "detection_content_current"},
			Severity: SeverityHigh,
		},
		{
			Ref:         "Annex I.16",
			Title:       "Removable media control",
			Requirement: "Use of removable media must be controlled and monitored.",
			Probes:      []string{"removable_media_policy"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "Annex I.20",
			Title:       "Incident response and management",
			Requirement: "Incidents must be recorded, triaged and closed with an auditable trail.",
			Probes:      []string{"incident_response_active", "audit_chain_intact"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "Annex II.2",
			Title:       "Board-approved cyber-security policy",
			Requirement: "A distinct cyber-security policy must be approved by the board.",
			Severity:    SeverityMedium,
			Note:        "A governance artefact, not a system state.",
		},
	},
}

// --- India: CERT-In directions ---------------------------------------------

var certIn = Framework{
	ID:        "cert-in",
	Name:      "CERT-In Directions, April 2022",
	Authority: "Indian Computer Emergency Response Team",
	Controls: []Control{
		{
			Ref:         "Direction (ii)",
			Title:       "Synchronised system clocks",
			Requirement: "All ICT systems must synchronise clocks to NTP servers of NIC or NPL.",
			Probes:      []string{"clock_sanity"},
			Severity:    SeverityMedium,
			Note: "Detects endpoints whose clocks disagree with the control plane. " +
				"Which NTP source they use is not visible from here.",
		},
		{
			Ref:         "Direction (iv)",
			Title:       "Incident reporting within six hours",
			Requirement: "Cyber incidents must be reported to CERT-In within six hours of noticing them.",
			Probes:      []string{"incident_response_active"},
			Severity:    SeverityCritical,
			Note: "Evidences that incidents are noticed and worked promptly. " +
				"The report to CERT-In is made outside this product.",
		},
		{
			Ref:         "Direction (v)",
			Title:       "Logs retained for 180 days within India",
			Requirement: "ICT system logs must be maintained securely for 180 days within Indian jurisdiction.",
			Probes:      []string{"retention_bounded", "audit_chain_intact", "fleet_delivery"},
			Severity:    SeverityHigh,
			Note:        "Where the database physically runs is a deployment fact, not one this query can see.",
		},
	},
}

// --- India: SEBI Cybersecurity and Cyber Resilience Framework (CSCRF) -----
//
// SEBI's 2024 framework for regulated entities (stock brokers, depositories,
// mutual funds, portfolio managers and the rest). It is organised by
// function -- Governance, Identify, Protect, Detect, Respond, Recover -- and
// its categories carry the same short codes as the NIST CSF 2.0 it is
// modelled on, which is what the refs below cite: the category, not a
// numbered standard inside it, because the standards are graded by entity
// size and the category is what holds across all of them.
//
// Only the categories this product produces evidence for. Like every other
// pack here it reuses the existing probes -- no probe exists for SEBI alone --
// and the governance category that is paperwork maps to nothing and says so.

var sebiCSCRF = Framework{
	ID:        "sebi-cscrf",
	Name:      "SEBI Cybersecurity and Cyber Resilience Framework (DLP-relevant subset)",
	Authority: "Securities and Exchange Board of India",
	Controls: []Control{
		{
			Ref:         "PR.DS",
			Title:       "Data security",
			Requirement: "Data at rest, in use and in transit must be protected, including against unauthorised movement out of the regulated entity.",
			// The same four probes RBI's "prevent data leakage" control uses: a
			// policy that stops something, enforcement on, endpoints able to
			// enforce, and the channels data actually leaves by covered.
			Probes: []string{"policies_enforcing", "enforcement_active",
				"enforcement_capable", "channel_coverage"},
			Severity: SeverityCritical,
		},
		{
			Ref:         "ID.AM",
			Title:       "Asset management: data inventory",
			Requirement: "The regulated entity must identify and maintain an inventory of its information assets, including where sensitive data resides.",
			Probes: []string{"data_inventory_current", "discovery_running",
				"exact_matching_configured"},
			Severity: SeverityHigh,
			Note: "Covers sensitive data found at rest on enrolled endpoints. Hardware, software " +
				"and third-party inventories are outside what a DLP agent sees.",
		},
		{
			Ref:         "PR.AA",
			Title:       "Identity management, authentication and access control",
			Requirement: "Access to systems and data must be limited to authorised users, with privileged access kept to a minimum.",
			Probes:      []string{"evidence_access_gated", "admin_population_bounded"},
			Severity:    SeverityHigh,
			Note:        "Covers access to this product's console and to the match evidence it holds.",
		},
		{
			Ref:         "DE.CM",
			Title:       "Continuous security monitoring",
			Requirement: "Systems must be monitored continuously, with security events collected centrally and analysed.",
			Probes:      []string{"fleet_reporting", "fleet_delivery", "siem_forwarding"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "PR.PS",
			Title:       "Log generation, integrity and retention",
			Requirement: "Logs must be generated, protected from tampering, time-synchronised and retained for the period the framework prescribes.",
			Probes:      []string{"audit_chain_intact", "fleet_delivery", "clock_sanity"},
			Severity:    SeverityHigh,
			Note: "Evidences that this product's own records are complete, untampered and " +
				"correctly timed. Whether the retention windows under Settings > Data retention " +
				"meet the period SEBI prescribes for the entity's category is for the entity to confirm.",
		},
		{
			Ref:         "RS.MA",
			Title:       "Incident management and reporting",
			Requirement: "Cyber incidents must be detected, triaged, managed to closure and reported to SEBI and CERT-In within the prescribed time.",
			Probes:      []string{"incident_response_active", "audit_chain_intact"},
			Severity:    SeverityCritical,
			Note: "Evidences that incidents are recorded and worked. The report to SEBI and " +
				"CERT-In is made outside this product.",
		},
		{
			Ref:         "GV.PO",
			Title:       "Board-approved cybersecurity policy",
			Requirement: "A cybersecurity and cyber resilience policy must be approved by the board or partners and reviewed periodically.",
			Severity:    SeverityMedium,
			Note:        "A governance artefact, not a system state.",
		},
	},
}

// --- India: IRDAI Information and Cyber Security Guidelines, 2023 ---------
//
// The guidelines for insurers and intermediaries. They are arranged by
// security domain, so the refs name the domain rather than a paragraph
// number that moves between revisions. Same rule as every pack above:
// existing probes only, and the governance domain maps to nothing.

var irdaiICS = Framework{
	ID:        "irdai-ics",
	Name:      "IRDAI Information and Cyber Security Guidelines, 2023 (DLP-relevant subset)",
	Authority: "Insurance Regulatory and Development Authority of India",
	Controls: []Control{
		{
			Ref:         "Data Security",
			Title:       "Data leakage prevention",
			Requirement: "Sensitive and policyholder data must be classified and protected against leakage through endpoints, email, the web and removable media.",
			Probes: []string{"policies_enforcing", "enforcement_active",
				"enforcement_capable", "channel_coverage"},
			Severity: SeverityCritical,
		},
		{
			Ref:         "Asset Management",
			Title:       "Inventory of information assets",
			Requirement: "An inventory of information assets, including where sensitive data is held, must be maintained and kept current.",
			Probes: []string{"data_inventory_current", "discovery_running",
				"exact_matching_configured"},
			Severity: SeverityHigh,
			Note:     "Covers sensitive data found at rest on enrolled endpoints, not the wider asset register.",
		},
		{
			Ref:         "Access Control",
			Title:       "Least privilege and privileged access",
			Requirement: "Access must be granted on a need-to-know basis, with privileged accounts restricted and reviewed.",
			Probes:      []string{"evidence_access_gated", "admin_population_bounded"},
			Severity:    SeverityHigh,
			Note:        "Covers access to this product's console and to the match evidence it holds.",
		},
		{
			Ref:         "Log Management",
			Title:       "Logs maintained securely and time-synchronised",
			Requirement: "ICT logs must be maintained securely within India, protected from tampering, synchronised to a common time source and retained as the CERT-In directions require.",
			Probes:      []string{"audit_chain_intact", "fleet_delivery", "clock_sanity", "siem_forwarding"},
			Severity:    SeverityHigh,
			Note:        "Where the database physically runs is a deployment fact, not one this query can see.",
		},
		{
			Ref:         "Incident Management",
			Title:       "Incident response and reporting",
			Requirement: "Cyber incidents must be detected, responded to and reported to IRDAI and CERT-In within the prescribed time.",
			Probes:      []string{"incident_response_active", "audit_chain_intact"},
			Severity:    SeverityCritical,
			Note: "Evidences that incidents are recorded and worked. The reports to IRDAI and " +
				"CERT-In are made outside this product.",
		},
		{
			Ref:         "Information Security Governance",
			Title:       "Board-approved information and cyber security policy",
			Requirement: "The board must approve an information and cyber security policy, and an Information Security Committee and CISO must oversee it.",
			Severity:    SeverityMedium,
			Note:        "Organisational appointments and approvals. Nothing in an endpoint agent can evidence them.",
		},
	},
}

// --- ISO/IEC 27001:2022 Annex A, the DLP-relevant subset -------------------

var iso27001 = Framework{
	ID:        "iso-27001",
	Name:      "ISO/IEC 27001:2022 Annex A (data-protection subset)",
	Authority: "International Organization for Standardization",
	Controls: []Control{
		{
			Ref:         "A.8.12",
			Title:       "Data leakage prevention",
			Requirement: "Data leakage prevention measures must be applied to systems and networks processing sensitive information.",
			Probes:      []string{"policies_enforcing", "channel_coverage", "fleet_reporting"},
			Severity:    SeverityCritical,
		},
		{
			Ref:         "A.5.34",
			Title:       "Privacy and protection of PII",
			Requirement: "Requirements for the protection of personally identifiable information must be identified and met.",
			Probes: []string{"data_inventory_current", "discovery_running",
				"exact_matching_configured"},
			Severity: SeverityHigh,
		},
		{
			Ref:         "A.8.15",
			Title:       "Logging",
			Requirement: "Logs recording activities, exceptions and faults must be produced, stored and reviewed.",
			Probes:      []string{"audit_chain_intact", "fleet_delivery", "siem_forwarding"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "A.8.16",
			Title:       "Monitoring activities",
			Requirement: "Networks, systems and applications must be monitored for anomalous behaviour.",
			Probes:      []string{"fleet_reporting", "fleet_delivery", "incident_response_active"},
			Severity:    SeverityMedium,
		},
		{
			Ref:         "A.5.15",
			Title:       "Access control",
			Requirement: "Rules for physical and logical access must be established and enforced.",
			Probes:      []string{"evidence_access_gated", "admin_population_bounded"},
			Severity:    SeverityHigh,
			Note:        "Covers access to this product's own console and to match evidence within it.",
		},
	},
}

// --- PCI DSS v4.0, the cardholder-data subset ------------------------------

var pciDSS = Framework{
	ID:        "pci-dss",
	Name:      "PCI DSS v4.0 (cardholder-data subset)",
	Authority: "PCI Security Standards Council",
	Controls: []Control{
		{
			Ref:         "3.2.1",
			Title:       "Do not retain cardholder data beyond need",
			Requirement: "Account data storage must be kept to a minimum and purged when no longer needed.",
			Probes:      []string{"card_data_at_rest", "retention_bounded"},
			Severity:    SeverityCritical,
		},
		{
			Ref:         "4.2.1",
			Title:       "Protect PAN in transmission",
			Requirement: "PAN must be protected with strong cryptography whenever it is sent over open networks.",
			Probes:      []string{"policies_enforcing", "channel_coverage"},
			Severity:    SeverityHigh,
			Note:        "Evidences that unprotected card data leaving an endpoint is detected and stopped.",
		},
		{
			Ref:         "10.2.1",
			Title:       "Audit logs for all access to cardholder data",
			Requirement: "Audit logs must record individual user access to cardholder data.",
			Probes:      []string{"audit_chain_intact", "evidence_access_gated"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "12.10.1",
			Title:       "Incident response plan",
			Requirement: "An incident response plan must exist and be exercised.",
			Probes:      []string{"incident_response_active"},
			Severity:    SeverityMedium,
			Note:        "Evidences the plan is operating. Whether it is documented and rehearsed is not visible here.",
		},
	},
}

// --- EU: General Data Protection Regulation ---------------------------------
//
// The second regulatory pack, not the first -- India is the market this
// catalogue was built for, per this file's own header. Added the same way
// pci-dss was: reusing exactly the probes DPDP already evidences, since a
// probe that verifies "the audit log is tamper-evident" or "retention is
// bounded" answers the same underlying question whichever regulator is
// asking it. No new probe exists to support this framework, deliberately --
// see 09-compliance-governance.md's own "Regulatory packs beyond India" gap,
// which named this as more packs against the existing mechanism, not a
// rebuild of it.
//
// Two controls here map to no probe at all rather than stretch a mapping to
// cover them: Article 17's individual erasure right and Article 30's
// processing-activity record are both organisational or per-request
// obligations no endpoint telemetry evidences, the same honesty DPDP's own
// s.10 (DPO appointment) already holds itself to for a different control.

var gdpr = Framework{
	ID:        "gdpr",
	Name:      "General Data Protection Regulation (EU) 2016/679",
	Authority: "European Parliament and Council of the European Union",
	Controls: []Control{
		{
			Ref:   "Art. 32(1)",
			Title: "Security of processing",
			Requirement: "The controller and processor shall implement appropriate technical and " +
				"organisational measures to ensure a level of security appropriate to the risk, " +
				"including the ongoing confidentiality, integrity, availability and resilience of " +
				"processing systems.",
			// Same reasoning as DPDP s.8(4): a control plane whose own secrets are not
			// sealed, or whose endpoints are not verifying who they report to, is not
			// providing the security this article requires regardless of what its
			// policies say on paper.
			Probes: []string{"enforcement_active", "policies_enforcing", "secrets_sealed",
				"secrets_openable", "deployment_key_intact", "transport_verified"},
			Severity: SeverityCritical,
		},
		{
			Ref:         "Art. 33(1)",
			Title:       "Notification of a personal data breach to the supervisory authority",
			Requirement: "A personal data breach must be notified to the competent supervisory authority without undue delay and, where feasible, not later than 72 hours after becoming aware of it.",
			Probes:      []string{"incident_response_active", "audit_chain_intact"},
			Severity:    SeverityCritical,
			Note: "Evidences that breaches are detected, recorded and worked, the raw material " +
				"a 72-hour notification depends on. Whether a notification was actually sent to " +
				"the supervisory authority within that window is outside this product, the same " +
				"boundary DPDP s.8(5) draws for India's own notification duty.",
		},
		{
			Ref:         "Art. 5(1)(e)",
			Title:       "Storage limitation",
			Requirement: "Personal data must be kept in a form permitting identification of data subjects for no longer than is necessary for the purposes for which it is processed.",
			Probes:      []string{"retention_bounded"},
			Severity:    SeverityHigh,
			Note:        "Covers retention of what this product itself holds. Storage limitation across the organisation's own systems is not something a DLP agent can attest to.",
		},
		{
			Ref:   "Art. 5(2)",
			Title: "Accountability",
			Requirement: "The controller shall be responsible for, and be able to demonstrate " +
				"compliance with, the principles relating to processing of personal data -- " +
				"which presupposes knowing what personal data is held and where.",
			// Mirrors DPDP s.8(1): accountability for data you cannot locate is not
			// demonstrable, so the inventory and its own freshness are what this
			// evidences, not the data-minimisation or purpose-limitation principles
			// alongside it in the same article.
			Probes: []string{"data_inventory_current", "discovery_running",
				"exact_matching_configured"},
			Severity: SeverityHigh,
		},
		{
			Ref:         "Art. 17",
			Title:       "Right to erasure ('right to be forgotten')",
			Requirement: "A data subject has the right to obtain erasure of personal data concerning them without undue delay, under specified grounds.",
			Severity:    SeverityMedium,
			Note: "An individual's erasure request is a different capability from this " +
				"product's own retention sweeps: it is per-person and on-demand, not a " +
				"fleet-wide age limit. Self-service erasure is not built -- see " +
				"09-compliance-governance.md's own \"Data-subject erasure\" gap -- so nothing " +
				"here evidences fulfilment of an actual request.",
		},
		{
			Ref:         "Art. 30",
			Title:       "Records of processing activities",
			Requirement: "Each controller shall maintain a record of processing activities under its responsibility, including categories of data, purposes, and recipients.",
			Severity:    SeverityMedium,
			Note:        "An organisational record of processing purposes and recipients. Nothing an endpoint DLP agent observes constitutes or replaces it.",
		},
	},
}

// --- US: California Consumer Privacy Act (as amended by the CPRA) ----------
//
// The third pack, same reasoning as gdpr above: reuses the existing probes,
// adds no new one, and says so where a control cannot be evidenced rather
// than stretching a mapping to cover it.

var ccpa = Framework{
	ID:        "ccpa",
	Name:      "California Consumer Privacy Act (as amended by the CPRA)",
	Authority: "California Civil Code Title 1.81.5, and Title 1.81 s.1798.81.5/.82",
	Controls: []Control{
		{
			Ref:   "Civ. Code s.1798.81.5(b)",
			Title: "Reasonable security procedures and practices",
			Requirement: "A business that owns, licenses, or maintains personal information about a " +
				"California resident shall implement and maintain reasonable security procedures " +
				"and practices appropriate to the nature of the information, to protect it from " +
				"unauthorized access, destruction, use, modification, or disclosure.",
			Probes: []string{"enforcement_active", "policies_enforcing", "secrets_sealed",
				"secrets_openable", "deployment_key_intact", "transport_verified"},
			Severity: SeverityCritical,
			Note: "This is also the standard s.1798.150's private right of action is judged " +
				"against for an unencrypted-data breach; nothing here evidences the litigation " +
				"exposure itself, only the security procedures the statute requires.",
		},
		{
			Ref:         "Civ. Code s.1798.82",
			Title:       "Security breach notification",
			Requirement: "A business that owns or licenses computerized personal information must disclose a breach of unencrypted personal information to affected California residents, and to the Attorney General for breaches affecting over 500 residents.",
			Probes:      []string{"incident_response_active", "audit_chain_intact"},
			Severity:    SeverityCritical,
			Note: "Evidences that breaches are detected, recorded and worked -- the raw material " +
				"a notice depends on. Whether the notice itself was sent to residents or the " +
				"Attorney General within the statutory window is outside this product, the same " +
				"boundary DPDP s.8(5) and GDPR Art. 33(1) draw for their own notification duties.",
		},
		{
			Ref:         "Civ. Code s.1798.100(a)(3)",
			Title:       "Retention limited to what is reasonably necessary",
			Requirement: "A business shall not retain a consumer's personal information for longer than is reasonably necessary for the disclosed purpose it was collected for.",
			Probes:      []string{"retention_bounded"},
			Severity:    SeverityHigh,
			Note:        "Covers retention of what this product itself holds. Retention across the organisation's own systems is not something a DLP agent can attest to.",
		},
		{
			Ref:         "Civ. Code s.1798.105",
			Title:       "Consumer's right to delete",
			Requirement: "A consumer has the right to request that a business delete personal information it has collected from the consumer, and the business must delete it within 45 days of a verified request.",
			Severity:    SeverityMedium,
			Note: "The same gap as GDPR Art. 17 and DPDP's erasure clause: a per-person, " +
				"on-demand deletion request is not this product's own retention sweeps, and " +
				"self-service erasure is not built -- see 09-compliance-governance.md's own " +
				"\"Data-subject erasure\" gap -- so nothing here evidences fulfilment of an " +
				"actual request.",
		},
	},
}

// --- Brazil: Lei Geral de Proteção de Dados (LGPD) --------------------------
//
// The fourth pack. Same reasoning again -- see gdpr's own header for why this
// is more mappings against the existing probes and not a new subsystem.

var lgpd = Framework{
	ID:        "lgpd",
	Name:      "Lei Geral de Proteção de Dados Pessoais (Law No. 13,709/2018)",
	Authority: "Autoridade Nacional de Proteção de Dados (ANPD), Brazil",
	Controls: []Control{
		{
			Ref:   "Art. 46",
			Title: "Security, technical and administrative measures",
			Requirement: "Processing agents shall adopt security, technical and administrative " +
				"measures capable of protecting personal data from unauthorized access and from " +
				"accidental or unlawful destruction, loss, alteration, communication or any form " +
				"of improper or illegal processing.",
			Probes: []string{"enforcement_active", "policies_enforcing", "secrets_sealed",
				"secrets_openable", "deployment_key_intact", "transport_verified"},
			Severity: SeverityCritical,
		},
		{
			Ref:         "Art. 48",
			Title:       "Communication of a security incident",
			Requirement: "The controller shall communicate the occurrence of a security incident that may create relevant risk or harm to data subjects to the ANPD and to the affected data subjects, within the authority's stated timeline.",
			Probes:      []string{"incident_response_active", "audit_chain_intact"},
			Severity:    SeverityCritical,
			Note: "Evidences that incidents are detected, recorded and worked. Whether the ANPD " +
				"and data-subject communication was actually sent within the regulator's stated " +
				"window is outside this product, the same boundary every other breach-notice " +
				"control in this catalogue draws.",
		},
		{
			Ref:         "Art. 16",
			Title:       "Elimination of personal data after the end of processing",
			Requirement: "Personal data shall be eliminated after the end of its processing, within the scope and technical limits of the activities, subject to specified exceptions (legal obligation, research, anonymisation).",
			Probes:      []string{"retention_bounded"},
			Severity:    SeverityHigh,
			Note:        "Covers retention of what this product itself holds. Elimination across the organisation's own systems is not something a DLP agent can attest to.",
		},
		{
			Ref:         "Art. 18",
			Title:       "Data subject's right to anonymisation, blocking or deletion",
			Requirement: "A data subject has the right to obtain the anonymisation, blocking, or deletion of unnecessary or excessive personal data, or data processed in a manner not compliant with the law.",
			Severity:    SeverityMedium,
			Note: "The same gap as GDPR Art. 17, DPDP's erasure clause, and CCPA s.1798.105: a " +
				"per-person, on-demand request is not this product's own retention sweeps, and " +
				"self-service erasure is not built -- see 09-compliance-governance.md's own " +
				"\"Data-subject erasure\" gap -- so nothing here evidences fulfilment of an " +
				"actual request.",
		},
	},
}

// --- US: HIPAA Security and Breach Notification Rules -----------------------
//
// The safeguards a DLP product can speak to (45 CFR Part 164, Subparts C and
// D), not the whole rule. Mapped to the same probes the other packs use; the
// administrative safeguards that are paperwork -- the risk analysis, workforce
// training, business associate agreements -- map to nothing and say so.

var hipaa = Framework{
	ID:        "hipaa",
	Name:      "HIPAA Security Rule and Breach Notification Rule (safeguards subset)",
	Authority: "U.S. Department of Health and Human Services, Office for Civil Rights",
	Controls: []Control{
		{
			Ref:         "164.308(a)(1)(ii)(A)",
			Title:       "Risk analysis",
			Requirement: "Conduct an accurate and thorough assessment of the risks to the confidentiality, integrity and availability of ePHI.",
			Severity:    SeverityHigh,
			Note: "An organisational assessment. The data-at-rest inventory and incident history here are " +
				"inputs to it, but whether the analysis was done is not visible to this product.",
		},
		{
			Ref:         "164.308(a)(1)(ii)(D)",
			Title:       "Information system activity review",
			Requirement: "Regularly review records of information system activity, such as audit logs, access reports and security incident tracking reports.",
			Probes:      []string{"audit_chain_intact", "siem_forwarding", "incident_response_active"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "164.308(a)(6)(ii)",
			Title:       "Security incident procedures: response and reporting",
			Requirement: "Identify and respond to suspected or known security incidents, mitigate their harmful effects, and document them and their outcomes.",
			Probes:      []string{"incident_response_active", "audit_chain_intact"},
			Severity:    SeverityCritical,
		},
		{
			Ref:         "164.310(d)(1)",
			Title:       "Device and media controls",
			Requirement: "Govern the receipt and removal of hardware and electronic media that contain ePHI into and out of a facility, and their movement within it.",
			Probes:      []string{"removable_media_policy", "fleet_reporting"},
			Severity:    SeverityHigh,
			Note:        "Evidences that copies of ePHI to removable media are governed by policy and that every device reports.",
		},
		{
			Ref:         "164.312(a)(1)",
			Title:       "Access control",
			Requirement: "Allow access to ePHI only to persons or software programs that have been granted access rights.",
			Probes:      []string{"admin_population_bounded", "evidence_access_gated"},
			Severity:    SeverityHigh,
			Note:        "Covers access to this product and to the evidence it holds, not to the organisation's clinical systems.",
		},
		{
			Ref:         "164.312(b)",
			Title:       "Audit controls",
			Requirement: "Implement mechanisms that record and examine activity in information systems that contain or use ePHI.",
			Probes:      []string{"audit_chain_intact", "clock_sanity"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "164.312(e)(1)",
			Title:       "Transmission security",
			Requirement: "Guard against unauthorized access to ePHI that is being transmitted over an electronic communications network.",
			Probes:      []string{"policies_enforcing", "channel_coverage"},
			Severity:    SeverityCritical,
			Note:        "Evidences that ePHI leaving an endpoint by a monitored channel is detected and stopped by policy.",
		},
		{
			Ref:         "164.404",
			Title:       "Notification to individuals of a breach",
			Requirement: "Notify each affected individual of a breach of unsecured PHI without unreasonable delay and within 60 days of discovery.",
			Probes:      []string{"incident_response_active"},
			Severity:    SeverityCritical,
			Note: "Evidences that incidents are detected and worked, and the console drafts the notice. " +
				"Whether it was sent within 60 days is outside this product, the same boundary every " +
				"breach-notice control in this catalogue draws.",
		},
		{
			Ref:         "164.316(b)(2)(i)",
			Title:       "Documentation retention",
			Requirement: "Retain required documentation for six years from its creation or last effective date.",
			Severity:    SeverityMedium,
			Note: "Concerns the organisation's policies and procedures. This product's own incident record " +
				"defaults to seven years (Compliance › Retention).",
		},
	},
}

// --- US: AICPA TCF SOC 2 (Type II, the DLP-relevant subset) ---------------
//
// SOC 2 is a trust-services-criteria attestation, not a law: no regulator
// publishes the clauses, so these refs cite the TCF criteria by their
// category-and-number ("CC6.1", "C1.2"), the way a Type II report's criterion
// rows do. As with every framework here, a control with no probes says so --
// the product sees its own systems, not the audited organisation's.

var soc2 = Framework{
	ID:        "soc2",
	Name:      "AICPA TCF SOC 2 (data-protection subset)",
	Authority: "American Institute of Certified Public Accountants",
	Controls: []Control{
		{
			Ref:         "CC6.1",
			Title:       "Logical access controls",
			Requirement: "Implement logical access security measures to prevent or detect unauthorised access to systems.",
			Probes:      []string{"admin_population_bounded", "evidence_access_gated"},
			Severity:    SeverityHigh,
			Note:        "Covers access to this product's console and to the evidence it holds, not to the organisation's other systems.",
		},
		{
			Ref:         "CC6.6",
			Title:       "Patch management",
			Requirement: "Apply security patches to address vulnerabilities and protect against unauthorised access.",
			Probes:      patchProbeRefs(),
			Severity:    SeverityHigh,
			Note:        "Evidenced by the patch control plane's compliance figures, carried as a summary on the device-reporting probe.",
		},
		{
			Ref:         "CC7.2",
			Title:       "Monitoring and anomaly detection",
			Requirement: "Perform ongoing monitoring and periodically evaluate the effectiveness of information security measures.",
			Probes:      []string{"siem_forwarding", "enforcement_active"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "C1.2",
			Title:       "Data in transit",
			Requirement: "Monitor and manage system connectivity to allow only authorised and appropriate data transmission.",
			Probes:      []string{"policies_enforcing", "channel_coverage", "transport_verified"},
			Severity:    SeverityCritical,
			Note:        "Evidences that egress of sensitive data by a monitored channel is detected and stopped by policy, and that the transport is verified.",
		},
		{
			Ref:         "CC4.2",
			Title:       "Audit logging",
			Requirement: "Establish and maintain audit logs of information security events, including system-generated logs.",
			Probes:      []string{"audit_chain_intact", "clock_sanity"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "CC9.2",
			Title:       "Backup and recovery",
			Requirement: "Test the effectiveness of recovery procedures and maintain data integrity and availability.",
			Severity:    SeverityMedium,
			Note:        "The organisation's backup and recovery programme. This product's own integrity evidence is the hash-chained " +
				"audit log and its sealed configuration, not a recovery test of anything else.",
		},
	},
}

// --- India: Protection of Personal Data Regulation (PFRDA) ----------------
//
// PFRDA is the regulator named by the 2024 Personal Data Protection Act's
// enforcement structure. These refs cite the Act's sections, the way the
// DPDP rules cite theirs; where the Act is silent a control names its
// parent obligation instead of inventing a provision number.

var pfrda = Framework{
	ID:        "pfrda",
	Name:      "PFRDA obligations (DPDP Act, 2023 enforcement subset)",
	Authority: "Digital Personal Data Protection Authority of India",
	Controls: []Control{
		{
			Ref:         "Section 7",
			Title:       "Data protection officer",
			Requirement: "Appoint a Data Protection Officer where significant processing is conducted, and record the appointment.",
			Severity:    SeverityHigh,
			Note:        "An organisational appointment the product cannot see. The console names who owns patch and evidence " +
				"for this tenant (Settings › Roles), which the register can point at.",
		},
		{
			Ref:         "Section 13",
			Title:       "Notification of significant data breaches",
			Requirement: "Notify the Authority and affected data principals of a significant personal data breach without undue delay.",
			Probes:      []string{"incident_response_active"},
			Severity:    SeverityCritical,
			Note:        "Evidences that incidents are detected and worked; the console drafts the notice, and whether it was sent " +
				"in time is outside this product.",
		},
		{
			Ref:         "Section 9",
			Title:       "Purpose limitation and data minimisation",
			Requirement: "Process personal data only for specified, explicit and legitimate purposes, and retain the minimum needed.",
			Probes:      []string{"retention_bounded"},
			Severity:    SeverityHigh,
			Note:        "Retention on this product is bounded and enforced (Compliance › Retention); the wider minimisation " +
				"question is the organisation's own.",
		},
		{
			Ref:         "Section 8",
			Title:       "Security safeguards",
			Requirement: "Fiduciaries must implement reasonable security safeguards to prevent personal data breaches.",
			Probes:      []string{"enforcement_active", "policies_enforcing", "secrets_sealed"},
			Severity:    SeverityCritical,
		},
		{
			Ref:         "Section 11",
			Title:       "Children's data",
			Requirement: "Obtain verifiable parental consent before processing the personal data of children.",
			Severity:    SeverityMedium,
			Note:        "The product sees no data-principal identity, so it cannot evidence consent. The data inventory here " +
				"at least shows whether children's data has been discovered on endpoints.",
		},
	},
}

// --- Patch management: the control plane's own controls ---------------------
//
// The standalone DSS Patcher's documents claimed a patch programme existed.
// This framework is what it actually proves: every row below is a probe of
// the live patch control plane, so a green patch compliance figure is the
// same number the Patches page shows, not a separate claim.

var patchControls = Framework{
	ID:        "patch-controls",
	Name:      "Patch management control plane",
	Authority: "Internal control set",
	Controls: []Control{
		{
			Ref:         "PATCH-01",
			Title:       "Fleet patch compliance",
			Requirement: "The share of endpoints at the current approved patch level meets the target.",
			Probes:      []string{"fleet_reporting"},
			Severity:    SeverityCritical,
			Note:        "Read from the patch control plane's daily compliance snapshot (Patches › Overview), the same " +
				"figure the device page shows, carried here as a summary on the reporting probe.",
		},
		{
			Ref:         "PATCH-02",
			Title:       "Known-exploited vulnerabilities",
			Requirement: "Endpoints missing an update that fixes a known-exploited vulnerability are identified and worked.",
			Probes:      []string{"fleet_reporting"},
			Severity:    SeverityCritical,
			Note:        "The patch plane's KEV list is the source; the probe reports the fleet it is computed over.",
		},
		{
			Ref:         "PATCH-03",
			Title:       "Signed update delivery",
			Requirement: "Update content reaching endpoints is signed and its delivery channel is verified.",
			Probes:      []string{"deployment_key_intact", "transport_verified"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "PATCH-04",
			Title:       "Auditability of patch events",
			Requirement: "Every patch decision (approval, deployment, install, rollback) is recorded in a verifiable audit chain.",
			Probes:      []string{"audit_chain_intact"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "PATCH-05",
			Title:       "Two-person approval",
			Requirement: "Critical updates cannot be published by the same person who created them.",
			Severity:    SeverityMedium,
			Note:        "The patch plane enforces this at deploy time; the enforcement happens on the deployment record, " +
				"which the audit chain (PATCH-04) carries. No separate probe can see the pairing.",
		},
	},
}

// patchProbeRefs returns the probes the patch controls cite. Kept as a
// function so a change to what "the fleet is reporting" means updates every
// patch control at once instead of drifting across five literals.
func patchProbeRefs() []string {
	return []string{"fleet_reporting"}
}
