package appcontrol

import (
	"crypto/sha1" // #nosec G505 -- names policy rules deterministically; not a security use
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Windows native policy generation.
//
// The agent's own kernel components are unsigned, so the operating system
// will not load them as a pre-execution gate. What Windows will enforce
// before a program runs is its own application control: AppLocker (on
// Enterprise, Education and Server editions, with the Application Identity
// service running) and Windows Defender Application Control (WDAC, every
// edition of Windows 10 1903 and later). This file turns the rule list into
// one of those policies; winpolicy_windows.go applies it. Audit mode is the
// first step: the policy logs what it would block (Event Viewer,
// AppLocker or CodeIntegrity) until the tenant's mode is enforce.
//
// Not every rule can be expressed. AppLocker and WDAC hash rules use the
// Authenticode (PE image) hash, not the file's SHA-256 this product records;
// AppLocker has no certificate-thumbprint condition and its publisher
// condition needs the signer's full subject; WDAC signer rules need the
// issuing CA, not the leaf. Those rules are listed as NotExpressed and the
// launch monitor enforces them after launch.

// RuleNamePrefix marks rules this agent wrote, so it never replaces a local
// policy someone else made.
const RuleNamePrefix = "DSS One: "

// WDACPolicyID is the fixed id of the WDAC base policy this agent manages.
const WDACPolicyID = "{5E3C1B9A-7D24-4C6F-9A1E-2B8D6F0C4A71}"

// Native policy kinds.
const (
	NativeAppLocker = "applocker"
	NativeWDAC      = "wdac"
)

// ErrAllowListNeedsAppLocker: a WDAC base policy is itself an allow list
// that must name Windows' own signers, which this generator does not build;
// allow lists on editions without AppLocker are enforced by the monitor.
var ErrAllowListNeedsAppLocker = errors.New("appcontrol: an allow list is applied natively only through AppLocker; on this edition the launch monitor enforces it after launch")

// NativePolicy is a generated policy.
type NativePolicy struct {
	Kind string
	XML  []byte
	// Hash identifies the content, to skip re-applying an unchanged policy.
	Hash         string
	NotExpressed []string
}

func ruleGUID(seed string) string {
	h := sha1.Sum([]byte("dssone-native-rule:" + seed)) // #nosec G401 -- identifier only
	return fmt.Sprintf("{%X-%X-%X-%X-%X}", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func ruleLabel(r protocol.AppRule) string {
	return r.Match + " " + r.Value
}

// windowsPath reports whether a path rule is a Windows path AppLocker or WDAC
// can carry: a drive letter or a %VARIABLE%, and no '?' (not supported).
func windowsPath(v string) bool {
	if strings.ContainsAny(v, "?[]") {
		return false
	}
	return (len(v) > 2 && v[1] == ':' && (v[2] == '\\' || v[2] == '/')) || strings.HasPrefix(v, "%")
}

func dnSubject(v string) bool {
	u := strings.ToUpper(v)
	return strings.Contains(u, "O=") || strings.Contains(u, "CN=")
}

// --- AppLocker --------------------------------------------------------------

type alPolicy struct {
	XMLName     xml.Name       `xml:"AppLockerPolicy"`
	Version     string         `xml:"Version,attr"`
	Collections []alCollection `xml:"RuleCollection"`
}

type alCollection struct {
	Type            string       `xml:"Type,attr"`
	EnforcementMode string       `xml:"EnforcementMode,attr"`
	PathRules       []alPathRule `xml:"FilePathRule"`
	PublisherRules  []alPubRule  `xml:"FilePublisherRule"`
}

type alRuleHead struct {
	ID          string `xml:"Id,attr"`
	Name        string `xml:"Name,attr"`
	Description string `xml:"Description,attr"`
	SID         string `xml:"UserOrGroupSid,attr"`
	Action      string `xml:"Action,attr"`
}

type alPathRule struct {
	alRuleHead
	Path struct {
		Path string `xml:"Path,attr"`
	} `xml:"Conditions>FilePathCondition"`
}

type alPubRule struct {
	alRuleHead
	Publisher struct {
		PublisherName string `xml:"PublisherName,attr"`
		ProductName   string `xml:"ProductName,attr"`
		BinaryName    string `xml:"BinaryName,attr"`
		Range         struct {
			Low  string `xml:"LowSection,attr"`
			High string `xml:"HighSection,attr"`
		} `xml:"BinaryVersionRange"`
	} `xml:"Conditions>FilePublisherCondition"`
}

const (
	sidEveryone = "S-1-1-0"
	sidAdmins   = "S-1-5-32-544"
)

func pathRule(seed, name, sid, action, path string) alPathRule {
	r := alPathRule{alRuleHead: alRuleHead{ID: ruleGUID(seed), Name: RuleNamePrefix + name, SID: sid, Action: action}}
	r.Path.Path = path
	return r
}

func pubRule(seed, name, action, publisher string) alPubRule {
	r := alPubRule{alRuleHead: alRuleHead{ID: ruleGUID(seed), Name: RuleNamePrefix + name, SID: sidEveryone, Action: action}}
	r.Publisher.PublisherName, r.Publisher.ProductName, r.Publisher.BinaryName = publisher, "*", "*"
	r.Publisher.Range.Low, r.Publisher.Range.High = "*", "*"
	return r
}

// AppLockerPolicyFor builds the Exe rule collection for the settings.
func AppLockerPolicyFor(s *protocol.AppControlSettings) NativePolicy {
	mode := "AuditOnly"
	if s.Mode == protocol.AppControlEnforce {
		mode = "Enabled"
	}
	c := alCollection{Type: "Exe", EnforcementMode: mode}
	allowList := s.List == protocol.AppListAllow
	if allowList {
		// AppLocker's own default rules: Windows and Program Files for
		// everyone, everything for administrators.
		c.PathRules = append(c.PathRules,
			pathRule("default-windir", "Windows folder", sidEveryone, "Allow", `%WINDIR%\*`),
			pathRule("default-programfiles", "Program Files", sidEveryone, "Allow", `%PROGRAMFILES%\*`),
			pathRule("default-admins", "Administrators run anything", sidAdmins, "Allow", "*"))
	} else {
		// A block list: AppLocker allows nothing it is not told to, so the
		// list starts with "everyone may run anything" and denies win.
		c.PathRules = append(c.PathRules, pathRule("block-list-allow-all", "Everything not denied", sidEveryone, "Allow", "*"))
	}
	var skipped []string
	for _, r := range s.Rules {
		action := "Deny"
		if r.Action == protocol.AppRuleAllow {
			if !allowList {
				continue // an allow rule means nothing on a block list
			}
			action = "Allow"
		}
		switch {
		case r.Match == protocol.AppMatchPath && windowsPath(r.Value):
			c.PathRules = append(c.PathRules, pathRule(r.ID, ruleLabel(r), sidEveryone, action, strings.ReplaceAll(r.Value, "/", `\`)))
		case r.Match == protocol.AppMatchPath && strings.HasPrefix(r.Value, "/"):
			// A Linux or macOS path: nothing to do on Windows.
		case r.Match == protocol.AppMatchPublisher && (dnSubject(r.Value) || r.Value == "*"):
			c.PublisherRules = append(c.PublisherRules, pubRule(r.ID, ruleLabel(r), action, r.Value))
		case r.Match == protocol.AppMatchTeamID || r.Match == protocol.AppMatchPackage:
			// macOS and Linux only.
		default:
			skipped = append(skipped, ruleLabel(r))
		}
	}
	body, _ := xml.MarshalIndent(alPolicy{Version: "1", Collections: []alCollection{c}}, "", "  ")
	sum := sha256.Sum256(body)
	return NativePolicy{Kind: NativeAppLocker, XML: body, Hash: hex.EncodeToString(sum[:]), NotExpressed: skipped}
}

// EmptyAppLockerPolicy clears the local policy this agent set.
const EmptyAppLockerPolicy = `<AppLockerPolicy Version="1" />`

// OwnsAppLockerPolicy reports whether a local policy (Get-AppLockerPolicy
// -Local -Xml) is empty or was written by this agent: only then may it be
// replaced.
func OwnsAppLockerPolicy(current string) bool {
	if !strings.Contains(current, "Rule ") && !strings.Contains(current, "Rule>") {
		return true
	}
	var p alPolicy
	if err := xml.Unmarshal([]byte(current), &p); err != nil {
		return false
	}
	for _, c := range p.Collections {
		for _, r := range c.PathRules {
			if !strings.HasPrefix(r.Name, RuleNamePrefix) {
				return false
			}
		}
		for _, r := range c.PublisherRules {
			if !strings.HasPrefix(r.Name, RuleNamePrefix) {
				return false
			}
		}
	}
	// Rule kinds this agent never writes (hash rules, other collections)
	// mean someone else's policy.
	return !strings.Contains(current, "FileHashRule")
}

// --- WDAC -------------------------------------------------------------------

// WDACPolicyFor builds a WDAC base policy for a block list: allow
// everything, deny the path rules. version increments the policy's
// VersionEx so an update supersedes the policy in force.
func WDACPolicyFor(s *protocol.AppControlSettings, version int) (NativePolicy, error) {
	if s.List == protocol.AppListAllow {
		return NativePolicy{}, ErrAllowListNeedsAppLocker
	}
	var denies []string
	var skipped []string
	for _, r := range s.Rules {
		if r.Action == protocol.AppRuleAllow {
			continue
		}
		switch {
		case r.Match == protocol.AppMatchPath && windowsPath(r.Value):
			denies = append(denies, strings.ReplaceAll(r.Value, "/", `\`))
		case r.Match == protocol.AppMatchPath && strings.HasPrefix(r.Value, "/"):
		case r.Match == protocol.AppMatchTeamID || r.Match == protocol.AppMatchPackage:
		default:
			skipped = append(skipped, ruleLabel(r))
		}
	}
	var b strings.Builder
	esc := func(v string) string {
		var e strings.Builder
		_ = xml.EscapeText(&e, []byte(v))
		return e.String()
	}
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n")
	b.WriteString(`<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">` + "\n")
	fmt.Fprintf(&b, "  <VersionEx>10.0.0.%d</VersionEx>\n", version)
	b.WriteString("  <PlatformID>{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}</PlatformID>\n")
	fmt.Fprintf(&b, "  <PolicyID>%s</PolicyID>\n  <BasePolicyID>%s</BasePolicyID>\n", WDACPolicyID, WDACPolicyID)
	b.WriteString("  <Rules>\n")
	opts := []string{"Enabled:Unsigned System Integrity Policy", "Enabled:UMCI", "Disabled:Script Enforcement",
		"Enabled:Update Policy No Reboot"}
	if s.Mode != protocol.AppControlEnforce {
		opts = append(opts, "Enabled:Audit Mode")
	}
	for _, o := range opts {
		fmt.Fprintf(&b, "    <Rule><Option>%s</Option></Rule>\n", o)
	}
	b.WriteString("  </Rules>\n  <EKUs />\n  <FileRules>\n")
	b.WriteString(`    <Allow ID="ID_ALLOW_A_1" FriendlyName="Allow kernel drivers" FileName="*" />` + "\n")
	b.WriteString(`    <Allow ID="ID_ALLOW_A_2" FriendlyName="Allow everything not denied" FileName="*" />` + "\n")
	for i, d := range denies {
		fmt.Fprintf(&b, "    <Deny ID=\"ID_DENY_D_%d\" FriendlyName=\"%s\" FilePath=\"%s\" />\n", i+1, esc(RuleNamePrefix+d), esc(d))
	}
	b.WriteString("  </FileRules>\n  <Signers />\n  <SigningScenarios>\n")
	b.WriteString(`    <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1" FriendlyName="Kernel mode">` + "\n")
	b.WriteString("      <ProductSigners><FileRulesRef><FileRuleRef RuleID=\"ID_ALLOW_A_1\" /></FileRulesRef></ProductSigners>\n    </SigningScenario>\n")
	b.WriteString(`    <SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_WINDOWS" FriendlyName="User mode">` + "\n")
	b.WriteString("      <ProductSigners><FileRulesRef><FileRuleRef RuleID=\"ID_ALLOW_A_2\" />")
	for i := range denies {
		fmt.Fprintf(&b, "<FileRuleRef RuleID=\"ID_DENY_D_%d\" />", i+1)
	}
	b.WriteString("</FileRulesRef></ProductSigners>\n    </SigningScenario>\n  </SigningScenarios>\n")
	b.WriteString("  <UpdatePolicySigners />\n  <CiSigners />\n  <HvciOptions>0</HvciOptions>\n")
	b.WriteString(`  <Settings><Setting Provider="PolicyInfo" Key="Information" ValueName="Name"><Value><String>DSS One app control</String></Value></Setting></Settings>` + "\n")
	b.WriteString("</SiPolicy>\n")
	body := []byte(b.String())
	// The hash ignores the version, which changes on every apply.
	sum := sha256.Sum256([]byte(strings.Replace(b.String(), fmt.Sprintf("10.0.0.%d", version), "", 1)))
	return NativePolicy{Kind: NativeWDAC, XML: body, Hash: hex.EncodeToString(sum[:]), NotExpressed: skipped}, nil
}

// AppLockerEdition reports whether a Windows edition (the registry's
// EditionID) enforces AppLocker rules.
func AppLockerEdition(edition string) bool {
	e := strings.ToLower(edition)
	return strings.HasPrefix(e, "enterprise") || strings.HasPrefix(e, "education") ||
		strings.HasPrefix(e, "server") || strings.HasPrefix(e, "iotenterprise")
}
