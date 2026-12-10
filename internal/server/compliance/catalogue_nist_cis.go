package compliance

// --- NIST Cybersecurity Framework 2.0 and CIS Controls v8 -----------------
//
// Added for PRD Part K's mapping (Part H, P3 item 7: evidence packs per
// framework). Both are the subset a DLP and patch product can speak to, in
// the frameworks' own citation style: CSF 2.0 subcategories ("PR.DS-01") and
// CIS safeguards ("3.3"). As everywhere in this catalogue, a control with no
// probe says why rather than reading as green.

var nistCSF = Framework{
	ID:        "nist-csf",
	Name:      "NIST Cybersecurity Framework 2.0 (data-protection subset)",
	Authority: "National Institute of Standards and Technology (US)",
	Controls: []Control{
		{
			Ref:         "ID.AM-01",
			Title:       "Hardware inventory",
			Requirement: "Inventories of hardware managed by the organisation are maintained.",
			Probes:      []string{"fleet_reporting"},
			Severity:    SeverityMedium,
			Note:        "Evidences the devices running the agent; machines without it are found by discovery, not counted here.",
		},
		{
			Ref:         "ID.RA-01",
			Title:       "Vulnerabilities identified",
			Requirement: "Vulnerabilities in assets are identified, validated and recorded.",
			Probes:      patchProbeRefs(),
			Severity:    SeverityHigh,
		},
		{
			Ref:         "PR.AA-05",
			Title:       "Access permissions",
			Requirement: "Access permissions, entitlements and authorisations are defined, managed and reviewed, with least privilege.",
			Probes:      []string{"admin_population_bounded", "evidence_access_gated"},
			Severity:    SeverityHigh,
			Note:        "Covers access to this product and the evidence it holds.",
		},
		{
			Ref:         "PR.DS-01",
			Title:       "Data at rest protected",
			Requirement: "The confidentiality, integrity and availability of data at rest are protected.",
			Probes:      []string{"card_data_at_rest", "secrets_sealed"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "PR.DS-02",
			Title:       "Data in transit protected",
			Requirement: "The confidentiality, integrity and availability of data in transit are protected.",
			Probes:      []string{"policies_enforcing", "channel_coverage", "removable_media_policy", "transport_verified"},
			Severity:    SeverityCritical,
		},
		{
			Ref:         "PR.PS-02",
			Title:       "Software maintained",
			Requirement: "Software is maintained, replaced and removed commensurate with risk.",
			Probes:      []string{"fleet_reporting", "agent_versions_current"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "PR.PS-04",
			Title:       "Log records",
			Requirement: "Log records are generated and made available for continuous monitoring.",
			Probes:      []string{"audit_chain_intact", "siem_forwarding", "clock_sanity", "retention_bounded"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "DE.CM-09",
			Title:       "Computing monitored",
			Requirement: "Computing hardware and software, runtime environments and their data are monitored for adverse events.",
			Probes:      []string{"enforcement_active", "fleet_delivery", "detection_content_current"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "RS.MA-01",
			Title:       "Incident response executed",
			Requirement: "The incident response plan is executed once an incident is declared.",
			Probes:      []string{"incident_response_active"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "GV.OC-03",
			Title:       "Legal and regulatory requirements",
			Requirement: "Legal, regulatory and contractual requirements regarding cybersecurity are understood and managed.",
			Severity:    SeverityMedium,
			Note:        "An organisational duty. The packs for the specific regulations (DPDP, RBI, SEBI, ...) are the product's evidence towards it.",
		},
	},
}

var cisControls = Framework{
	ID:        "cis-controls",
	Name:      "CIS Critical Security Controls v8 (data-protection subset)",
	Authority: "Center for Internet Security",
	Controls: []Control{
		{
			Ref:         "1.1",
			Title:       "Enterprise asset inventory",
			Requirement: "Establish and maintain an accurate, detailed and up-to-date inventory of enterprise assets.",
			Probes:      []string{"fleet_reporting"},
			Severity:    SeverityMedium,
			Note:        "Devices running the agent; discovery lists the rest.",
		},
		{
			Ref:         "3.1",
			Title:       "Data management process",
			Requirement: "Establish and maintain a data management process, including sensitivity and retention.",
			Probes:      []string{"retention_bounded"},
			Severity:    SeverityMedium,
		},
		{
			Ref:         "3.2",
			Title:       "Data inventory",
			Requirement: "Establish and maintain a data inventory based on the data management process.",
			Probes:      []string{"card_data_at_rest"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "3.13",
			Title:       "Data loss prevention",
			Requirement: "Implement an automated tool to identify sensitive data stored, processed or transmitted, and enforce policy on it.",
			Probes:      []string{"policies_enforcing", "channel_coverage", "enforcement_active"},
			Severity:    SeverityCritical,
		},
		{
			Ref:         "7.3",
			Title:       "Automated operating system patch management",
			Requirement: "Perform operating system updates on enterprise assets through automated patch management, monthly or more often.",
			Probes:      patchProbeRefs(),
			Severity:    SeverityHigh,
		},
		{
			Ref:         "8.2",
			Title:       "Collect audit logs",
			Requirement: "Collect audit logs, and ensure logging is enabled across enterprise assets.",
			Probes:      []string{"audit_chain_intact", "fleet_delivery"},
			Severity:    SeverityHigh,
		},
		{
			Ref:         "8.4",
			Title:       "Standardise time synchronisation",
			Requirement: "Standardise time synchronisation across enterprise assets.",
			Probes:      []string{"clock_sanity"},
			Severity:    SeverityMedium,
		},
		{
			Ref:         "8.9",
			Title:       "Centralise audit logs",
			Requirement: "Centralise, to the extent possible, audit log collection and retention.",
			Probes:      []string{"siem_forwarding"},
			Severity:    SeverityMedium,
		},
		{
			Ref:         "10.3",
			Title:       "Disable autorun and removable media",
			Requirement: "Control removable media and disable autorun and autoplay.",
			Probes:      []string{"removable_media_policy"},
			Severity:    SeverityHigh,
			Note:        "Evidences the removable-media policy; autorun is an operating-system setting the configuration baselines check.",
		},
		{
			Ref:         "17.4",
			Title:       "Incident response process",
			Requirement: "Establish and maintain an incident response process.",
			Probes:      []string{"incident_response_active"},
			Severity:    SeverityHigh,
		},
	},
}
