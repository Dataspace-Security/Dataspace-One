package policy

import (
	"encoding/json"
	"testing"
)

func blocking() Policy {
	return Policy{
		ID: "p1", Version: 3, Name: "Block payroll to USB", Enabled: true,
		Action: Action{Verdict: Block, NotifyUser: true, Message: "Not allowed.",
			CreateIncident: true, RedactContent: true, FailClosed: true},
	}
}

func TestEnforceCompilesExactlyAsBefore(t *testing.T) {
	// Bundles published before stages existed must hash the same afterwards,
	// or every policy would show as changed the moment this shipped.
	before, _ := json.Marshal(blocking())
	after, _ := json.Marshal(ApplyStage(blocking(), StageEnforce))
	if string(before) != string(after) {
		t.Fatalf("enforce changed the compiled policy:\n%s\n%s", before, after)
	}
	if string(before) != func() string { b, _ := json.Marshal(ApplyStage(blocking(), "")); return string(b) }() {
		t.Fatal("an empty stage changed the compiled policy")
	}
}

func TestSimulateLogsAndChangesNothingForTheUser(t *testing.T) {
	got := ApplyStage(blocking(), StageSimulate)
	if got.Action.Verdict != Log || got.IntendedVerdict != Block || got.Stage != StageSimulate {
		t.Fatalf("simulate = verdict %s intended %s stage %s", got.Action.Verdict, got.IntendedVerdict, got.Stage)
	}
	a := got.Action
	if a.NotifyUser || a.Message != "" || a.CreateIncident || a.RedactContent || a.FailClosed {
		t.Errorf("simulate left something user-visible or enforcing on: %+v", a)
	}
}

func TestNotifyWarnsWithAMessage(t *testing.T) {
	p := blocking()
	p.Action.Message = ""
	got := ApplyStage(p, StageNotify)
	if got.Action.Verdict != Warn || got.IntendedVerdict != Block || !got.Action.NotifyUser {
		t.Fatalf("notify = %+v", got)
	}
	if got.Action.Message == "" {
		t.Error("notify with no policy message shows the user nothing")
	}
	if got.Action.CreateIncident || got.Action.FailClosed {
		t.Errorf("notify kept an enforcing action: %+v", got.Action)
	}
	// The author's own message is kept.
	if kept := ApplyStage(blocking(), StageNotify); kept.Action.Message != "Not allowed." {
		t.Errorf("message = %q, want the policy's own", kept.Action.Message)
	}
}

func TestAStageNeverStrengthensAVerdict(t *testing.T) {
	p := blocking()
	p.Action.Verdict = Log
	if got := ApplyStage(p, StageNotify); got.Action.Verdict != Log || got.IntendedVerdict != "" {
		t.Errorf("notify on a log policy = %+v", got)
	}
	p.Action.Verdict = Warn
	if got := ApplyStage(p, StageNotify); got.Action.Verdict != Warn || !got.Action.CreateIncident {
		t.Errorf("notify on a warn policy changed it: %+v", got.Action)
	}
}
