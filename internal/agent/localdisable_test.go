package agent

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

func TestLocalHardDisableBeatsTheServer(t *testing.T) {
	a := &Agent{cfg: config.Config{ScriptsDisabled: true, RemoteSessionsDisabled: true}}
	if a.scriptExecutionOn(context.Background()) {
		t.Fatal("scripts_disabled in config.json must refuse scripts")
	}
	if a.remoteConnectOn(context.Background()) {
		t.Fatal("remote_sessions_disabled in config.json must refuse remote sessions")
	}
}
