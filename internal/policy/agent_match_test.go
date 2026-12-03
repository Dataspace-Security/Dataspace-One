package policy

import "testing"

func TestAnAgentConditionMatchesOnlyAListedProcess(t *testing.T) {
	yes := true
	in := Input{Process: `/opt/bin/server.exe`, MCPProcesses: []string{"server.exe"}}
	if !(ApplicationSel{Agent: &yes}).matches(in) {
		t.Fatal("a listed process did not match")
	}
	in.Process = "chrome.exe"
	if (ApplicationSel{Agent: &yes}).matches(in) {
		t.Fatal("an unlisted process matched")
	}
	in.MCPProcesses = nil
	in.Process = "server.exe"
	if (ApplicationSel{Agent: &yes}).matches(in) {
		t.Fatal("an empty list matched")
	}
}
