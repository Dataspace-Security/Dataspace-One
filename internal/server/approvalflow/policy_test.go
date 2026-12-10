package approvalflow

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func person(role string, groups ...string) Person {
	return Person{UserID: uuid.New(), Email: role + "@x.example", Role: role, Groups: groups}
}

func TestDefaultPolicyIsTodaysRule(t *testing.T) {
	for _, typ := range Types {
		p := DefaultPolicy(typ)
		if err := Validate(p); err != nil {
			t.Fatalf("%s default does not validate: %v", typ, err)
		}
		if !p.IsDefaultRule() || p.AllowEmergency || len(p.Stages) != 1 {
			t.Errorf("%s default is not one stage of one source approval: %+v", typ, p)
		}
		st := p.Stages[0]
		// Anyone the source admits, alone, completes it.
		a, err := st.Place(Person{UserID: uuid.New(), SourceAdmits: true}, nil, false)
		if err != nil || !st.Satisfied([]Approval{a}) {
			t.Errorf("%s: one source-admitted approval does not complete the default: %v", typ, err)
		}
		// Nobody the source does not admit.
		if _, err := st.Place(Person{UserID: uuid.New()}, nil, false); !errors.Is(err, ErrNotEligible) {
			t.Errorf("%s: a person the source does not admit placed: %v", typ, err)
		}
	}
}

func TestValidateRefusesBadPolicies(t *testing.T) {
	good := Stage{Name: "Manager", Mode: ModeAny, Approvers: []Approver{{Kind: ApproverRole, Value: "admin"}}}
	cases := map[string]Policy{
		"unknown type":       {RequestType: "coffee", Stages: []Stage{good}},
		"no stages":          {RequestType: TypeDriver},
		"too many stages":    {RequestType: TypeDriver, Stages: []Stage{good, good, good, good, good, good}},
		"bad mode":           {RequestType: TypeDriver, Stages: []Stage{{Mode: "most", Approvers: good.Approvers}}},
		"no approvers":       {RequestType: TypeDriver, Stages: []Stage{{Mode: ModeAny}}},
		"bad role":           {RequestType: TypeDriver, Stages: []Stage{{Mode: ModeAny, Approvers: []Approver{{Kind: ApproverRole, Value: "root"}}}}},
		"empty group":        {RequestType: TypeDriver, Stages: []Stage{{Mode: ModeAny, Approvers: []Approver{{Kind: ApproverGroup}}}}},
		"unknown kind":       {RequestType: TypeDriver, Stages: []Stage{{Mode: ModeAny, Approvers: []Approver{{Kind: "manager"}}}}},
		"escalate no sla":    {RequestType: TypeDriver, Stages: []Stage{{Mode: ModeAny, Approvers: good.Approvers, EscalateTo: &Approver{Kind: ApproverRole, Value: "owner"}}}},
		"escalate to source": {RequestType: TypeDriver, Stages: []Stage{{Mode: ModeAny, Approvers: good.Approvers, SLAHours: 4, EscalateTo: &Approver{Kind: ApproverSource}}}},
		"all with count":     {RequestType: TypeDriver, Stages: []Stage{{Mode: ModeAll, MinApprovals: 1, Approvers: []Approver{{Kind: ApproverRole, Value: "admin"}, {Kind: ApproverRole, Value: "owner"}}}}},
		"sla too long":       {RequestType: TypeDriver, Stages: []Stage{{Mode: ModeAny, Approvers: good.Approvers, SLAHours: 10000}}},
		"expiry negative":    {RequestType: TypeDriver, ExpiryHours: -1, Stages: []Stage{good}},
	}
	for name, p := range cases {
		if err := Validate(p); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: Validate = %v, want ErrInvalidPolicy", name, err)
		}
	}
	ok := Policy{RequestType: TypeFirmware, AllowEmergency: true, ExpiryHours: 96, Stages: []Stage{
		{Name: "Team lead", Mode: ModeAny, MinApprovals: 1, Approvers: []Approver{{Kind: ApproverDepartment, Value: "IT"}},
			SLAHours: 8, ReminderHours: 2, EscalateTo: &Approver{Kind: ApproverRole, Value: "owner"}},
		{Name: "Security", Mode: ModeAll, Approvers: []Approver{{Kind: ApproverGroup, Value: "secops"}, {Kind: ApproverUser, Value: "ciso@x.example"}}},
	}}
	if err := Validate(ok); err != nil {
		t.Fatalf("a good policy does not validate: %v", err)
	}
	if ok.IsDefaultRule() {
		t.Error("a two-stage policy reads as the default rule")
	}
}

func TestMatchesEachApproverKind(t *testing.T) {
	p := Person{UserID: uuid.New(), Email: "Dana@X.example", Role: "analyst", Department: " Finance ",
		Groups: []string{"secops", "6f1c0d2e-0000-4000-8000-000000000001"}}
	yes := []Approver{
		{Kind: ApproverRole, Value: "Analyst"},
		{Kind: ApproverDepartment, Value: "finance"},
		{Kind: ApproverUser, Value: "dana@x.example"},
		{Kind: ApproverUser, Value: p.UserID.String()},
		{Kind: ApproverGroup, Value: "SecOps"},
		{Kind: ApproverGroup, Value: "6f1c0d2e-0000-4000-8000-000000000001"},
	}
	for _, a := range yes {
		if !Matches(a, p) {
			t.Errorf("%+v does not match %+v", a, p)
		}
	}
	no := []Approver{
		{Kind: ApproverRole, Value: "admin"},
		{Kind: ApproverDepartment, Value: "HR"},
		{Kind: ApproverUser, Value: "someone@x.example"},
		{Kind: ApproverGroup, Value: "auditors"},
		{Kind: ApproverSource}, // SourceAdmits is false
	}
	for _, a := range no {
		if Matches(a, p) {
			t.Errorf("%+v matches %+v", a, p)
		}
	}
	// An empty department matches no department rule.
	if Matches(Approver{Kind: ApproverDepartment, Value: ""}, Person{}) {
		t.Error("empty department matched")
	}
}

func TestAnyOfNeedsKDistinctPeople(t *testing.T) {
	st := Stage{Mode: ModeAny, MinApprovals: 2, Approvers: []Approver{{Kind: ApproverRole, Value: "admin"}}}
	a1, b := person("admin"), person("admin")
	x, err := st.Place(a1, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	got := []Approval{x}
	if st.Satisfied(got) {
		t.Fatal("one of two satisfied an any-of-2 stage")
	}
	if _, err := st.Place(a1, got, false); !errors.Is(err, ErrAlreadyApproved) {
		t.Fatalf("the same person twice: %v", err)
	}
	y, err := st.Place(b, got, false)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Satisfied(append(got, y)) {
		t.Error("two different admins did not satisfy an any-of-2 stage")
	}
	if _, err := st.Place(person("analyst"), got, false); !errors.Is(err, ErrNotEligible) {
		t.Errorf("an analyst placed in an admin stage: %v", err)
	}
}

func TestAllOfNeedsEveryEntryFilledByDifferentPeople(t *testing.T) {
	st := Stage{Mode: ModeAll, Approvers: []Approver{
		{Kind: ApproverGroup, Value: "secops"}, {Kind: ApproverRole, Value: "owner"},
	}}
	sec := person("analyst", "secops")
	// Someone in both: fills the first unfilled entry they match only.
	both := person("owner", "secops")
	x, err := st.Place(both, nil, false)
	if err != nil || x.Slot != 0 {
		t.Fatalf("place both = %+v, %v; want slot 0", x, err)
	}
	if st.Satisfied([]Approval{x}) {
		t.Fatal("one person satisfied an all-of-2 stage")
	}
	// Another secops member: the secops entry is filled and they are not
	// an owner, so they cannot help.
	if _, err := st.Place(sec, []Approval{x}, false); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("second secops member = %v, want ErrNotEligible", err)
	}
	owner := person("owner")
	y, err := st.Place(owner, []Approval{x}, false)
	if err != nil || y.Slot != 1 {
		t.Fatalf("owner = %+v, %v; want slot 1", y, err)
	}
	if !st.Satisfied([]Approval{x, y}) {
		t.Error("every entry filled but the stage is not satisfied")
	}
}

func TestEscalationApproverCompletesAStageOnlyOnceOpen(t *testing.T) {
	st := Stage{Mode: ModeAll, SLAHours: 4, EscalateTo: &Approver{Kind: ApproverRole, Value: "owner"},
		Approvers: []Approver{{Kind: ApproverDepartment, Value: "Finance"}, {Kind: ApproverGroup, Value: "cab"}}}
	owner := person("owner")
	if _, err := st.Place(owner, nil, false); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("escalation approver before the SLA lapsed: %v", err)
	}
	if st.Covers(owner, false) || !st.Covers(owner, true) {
		t.Error("Covers does not follow the escalation")
	}
	a, err := st.Place(owner, nil, true)
	if err != nil || !a.Escalated {
		t.Fatalf("escalation approver after the SLA = %+v, %v", a, err)
	}
	if !st.Satisfied([]Approval{a}) {
		t.Error("an escalated approval does not complete the stage alone")
	}
}

func TestSLAClock(t *testing.T) {
	entered := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	st := Stage{SLAHours: 8, ReminderHours: 3}
	if st.Overdue(entered, entered.Add(7*time.Hour+59*time.Minute)) {
		t.Error("overdue before the SLA")
	}
	if !st.Overdue(entered, entered.Add(8*time.Hour)) {
		t.Error("not overdue at the SLA")
	}
	if st.ReminderDue(entered, nil, entered.Add(2*time.Hour)) {
		t.Error("reminder before the first interval")
	}
	if !st.ReminderDue(entered, nil, entered.Add(3*time.Hour)) {
		t.Error("no reminder at the first interval")
	}
	last := entered.Add(3 * time.Hour)
	if st.ReminderDue(entered, &last, entered.Add(5*time.Hour)) {
		t.Error("reminder again before the next interval")
	}
	if !st.ReminderDue(entered, &last, entered.Add(6*time.Hour)) {
		t.Error("no reminder at the next interval")
	}
	if (Stage{}).ReminderDue(entered, nil, entered.Add(1000*time.Hour)) || (Stage{}).Overdue(entered, entered.Add(1000*time.Hour)) {
		t.Error("a stage with no SLA reminded or went overdue")
	}
}

func TestRequestTypeMappings(t *testing.T) {
	cases := map[string]string{
		"role.grant_admin": TypeAdminPrivilege, "access.jit": TypeAdminPrivilege, "breakglass.activate": TypeTemporaryAccess,
		"remote.unattended": TypeTemporaryAccess, "patch.expedite": TypePatch,
		"retention.change": TypeConfigChange, "enforcement.disable": TypeConfigChange,
	}
	for action, want := range cases {
		if got := ChangeRequestType(action); got != want {
			t.Errorf("ChangeRequestType(%s) = %s, want %s", action, got, want)
		}
	}
	if EndpointRequestType("exception", "usb") != TypeUSBAccess ||
		EndpointRequestType("exception", "browser_upload") != TypeDLPException ||
		EndpointRequestType("approval", "email") != TypeDataTransfer {
		t.Error("endpoint request types mapped wrong")
	}
}

func TestExpiry(t *testing.T) {
	if got := (Policy{}).Expiry(0); got != DefaultExpiry {
		t.Errorf("no window = %v", got)
	}
	if got := (Policy{}).Expiry(24 * time.Hour); got != 24*time.Hour {
		t.Errorf("source window = %v", got)
	}
	if got := (Policy{ExpiryHours: 96}).Expiry(24 * time.Hour); got != 96*time.Hour {
		t.Errorf("policy window = %v", got)
	}
}
