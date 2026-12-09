package policy

import (
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
)

// Classification by actor (PRD 1.4): a rule that assigns a label to a file
// because of who or what wrote it, in addition to what is in it.
//
// Content classification answers "what is in this file"; these rules answer
// "whose work is this". Everything the finance department saves is
// confidential whether or not a detector recognises any of it, and every
// drawing a CAD tool writes is restricted. Like a label floor, a rule only
// ever raises a file's label: content that is more sensitive than the rule
// says keeps its own label.
//
// A rule applies where the endpoint sees a file written: a create, a modify,
// a write or a rename, by the process that did it. A copy of the file made
// later keeps the label through label inheritance (Bundle.LabelInheritance),
// not by matching the rule again, because the person copying it is not the
// person who wrote it.

// ClassificationRule labels a file by its writer. Users, Groups and Processes
// narrow each other: a rule naming users and processes needs both. Groups are
// directory groups -- the workspace's departments -- expanded into Users at
// compile time (ExpandClassificationGroups); a rule left with no user, group
// or process applies to nothing.
type ClassificationRule struct {
	ID        string   `json:"id"`
	Name      string   `json:"name,omitempty"`
	Label     string   `json:"label"`
	Users     []string `json:"users,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	Processes []string `json:"processes,omitempty"`
	// people is true when the rule named people at all (Users or Groups
	// before expansion), so a group that expanded to nobody narrows to
	// nobody rather than to everyone.
	People bool `json:"people,omitempty"`
}

// AuthoringOperations are the operations a classification rule applies to.
var AuthoringOperations = []string{"create", "modify", "write", "rename"}

// ContextLabel is the highest label any rule assigns to a file user wrote with
// process, the id of the rule that assigned it, and whether any did. Labels
// are resolved through the bundle's own custom labels; a rule naming a label
// the endpoint does not know assigns nothing.
func ContextLabel(b *Bundle, operation, user, process string) (detection.Label, string, bool) {
	if b == nil || len(b.ClassificationRules) == 0 || !containsFold(AuthoringOperations, operation) {
		return detection.Label{}, "", false
	}
	var (
		best   detection.Label
		ruleID string
		found  bool
	)
	for _, r := range b.ClassificationRules {
		if !r.applies(user, process, b.IdentityDomains) {
			continue
		}
		l, ok := detection.ParseLabelNameIn(b.Labels, r.Label)
		if !ok {
			continue
		}
		if !found || l.Rank > best.Rank {
			best, ruleID, found = l, r.ID, true
		}
	}
	return best, ruleID, found
}

func (r ClassificationRule) applies(user, process string, domains IdentityDomains) bool {
	people := r.People || len(r.Users) > 0 || len(r.Groups) > 0
	if !people && len(r.Processes) == 0 {
		return false
	}
	if people && !usersMatch(r.Users, user, domains) {
		return false
	}
	if len(r.Processes) > 0 {
		if !containsFold(r.Processes, process) && !containsFold(r.Processes, processFile(process)) &&
			!containsFold(r.Processes, strings.TrimSuffix(filepath.Base(processFile(process)), ".exe")) {
			return false
		}
	}
	return true
}

// ReferencedClassificationGroups lists the directory groups the rules name.
func ReferencedClassificationGroups(rules []ClassificationRule) []string {
	var out []string
	for _, r := range rules {
		out = appendUnique(out, r.Groups...)
	}
	return out
}

// ExpandClassificationGroups replaces each rule's group references with the
// groups' members, in place.
func ExpandClassificationGroups(rules []ClassificationRule, members map[string][]string) {
	for i := range rules {
		if len(rules[i].Groups) == 0 {
			continue
		}
		rules[i].People = true
		for _, g := range rules[i].Groups {
			rules[i].Users = appendUnique(rules[i].Users, members[g]...)
		}
		rules[i].Groups = nil
	}
}

// Label sources, carried on an event (protocol.Classification.Source) so the
// label history can say why a file has the label it has.
const (
	LabelSourceContent   = "content"
	LabelSourceFloor     = "floor"
	LabelSourceRule      = "rule"
	LabelSourceInherited = "inherited"
)
