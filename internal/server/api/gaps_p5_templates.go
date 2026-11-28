package api

// Template metadata: which frameworks a template helps with, and the clause
// each framework is about (gap GA25).
//
// A tag is derived from the data the template's rule protects, not
// hand-assigned per card, so a template that changes its detectors changes
// its tags with it. A tag says the template helps with the framework's
// security clause; it does not say the template alone satisfies it. A
// framework appears only when some template's data falls under it -- there is
// no health-record detector in the catalogue, so there is no HIPAA tag.

import (
	"slices"

	"github.com/dataspace-security/dssone/internal/policy"
)

type templateFramework struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// Citation is the clause the framework's tag refers to.
	Citation string `json:"citation"`
	Count    int    `json:"count"`
}

// Framework ids, in the order the gallery shows them.
const (
	FrameworkDPDP = "dpdp"
	FrameworkRBI  = "rbi"
	FrameworkPCI  = "pci_dss"
	FrameworkISO  = "iso_27001"
	FrameworkGDPR = "gdpr"
)

var frameworkCatalogue = []templateFramework{
	{ID: FrameworkDPDP, Label: "DPDP",
		Citation: "DPDP Act 2023, Section 8(5): reasonable security safeguards to prevent a personal data breach"},
	{ID: FrameworkRBI, Label: "RBI",
		Citation: "RBI Cyber Security Framework for banks (2016), Annex 1 §13: data leak prevention strategy"},
	{ID: FrameworkPCI, Label: "PCI DSS",
		Citation: "PCI DSS v4.0, Requirements 3 and 4: protect stored account data and cardholder data in transmission"},
	{ID: FrameworkISO, Label: "ISO 27001",
		Citation: "ISO/IEC 27001:2022, Annex A 8.12: data leakage prevention"},
	{ID: FrameworkGDPR, Label: "GDPR",
		Citation: "GDPR Article 32: security of processing"},
}

var (
	// Indian personal identifiers: the DPDP Act's personal data.
	frameworkDPDPData = append(slices.Clone(dpdpPII), "in_bank_account")
	// Bank and payment data, and the KYC identifiers a bank holds.
	frameworkRBIData = []string{"ifsc", "upi_vpa", "in_bank_account", "payment_card", "aadhaar", "pan"}
	// Cardholder data.
	frameworkPCIData = []string{"payment_card"}
	// Personal data the GDPR names: contact details and account numbers.
	frameworkGDPRData = []string{"email", "in_mobile", "iban"}
)

// templateFrameworks derives a template's frameworks from its rule.
func templateFrameworks(t policyTemplate) []string {
	detectors := t.Document.Match.Detectors()
	labelled := conditionHasLabel(t.Document.Match)
	any := func(set []string) bool {
		return slices.ContainsFunc(detectors, func(d string) bool { return slices.Contains(set, d) })
	}
	out := []string{}
	if t.Country == "india" || any(frameworkDPDPData) {
		out = append(out, FrameworkDPDP)
	}
	if any(frameworkRBIData) {
		out = append(out, FrameworkRBI)
	}
	if any(frameworkPCIData) {
		out = append(out, FrameworkPCI)
	}
	// Secrets and classified documents: information security, the standard's
	// own data leakage prevention control.
	if any(secretDetectors) || labelled {
		out = append(out, FrameworkISO)
	}
	if any(frameworkGDPRData) {
		out = append(out, FrameworkGDPR)
	}
	return out
}

func conditionHasLabel(c policy.Condition) bool {
	if c.Data != nil && c.Data.Label != "" {
		return true
	}
	for _, sub := range c.All {
		if conditionHasLabel(sub) {
			return true
		}
	}
	for _, sub := range c.Any {
		if conditionHasLabel(sub) {
			return true
		}
	}
	return false
}

// frameworksOf counts the frameworks across a set of templates, in
// catalogue order, leaving out any no template carries.
func frameworksOf(kept []policyTemplate) []templateFramework {
	out := []templateFramework{}
	for _, f := range frameworkCatalogue {
		n := 0
		for _, t := range kept {
			if slices.Contains(t.Frameworks, f.ID) {
				n++
			}
		}
		if n > 0 {
			f.Count = n
			out = append(out, f)
		}
	}
	return out
}

func init() {
	for i := range policyTemplates {
		policyTemplates[i].Frameworks = templateFrameworks(policyTemplates[i])
	}
}
