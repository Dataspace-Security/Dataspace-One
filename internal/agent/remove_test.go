package agent

import (
	"context"
	"log/slog"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

func TestRemoveAgentRequiresAReason(t *testing.T) {
	a := &Agent{log: slog.New(slog.DiscardHandler), cfg: config.Config{DataDir: t.TempDir()}}
	got := a.answerRemoveAgent(context.Background(), []byte(`{"reason":" "}`))
	if got.Error != "a reason is required" {
		t.Fatalf("error = %q", got.Error)
	}
}

func TestRemoveAgentReportsAfterTheServiceIsGone(t *testing.T) {
	dir := t.TempDir()
	called := false
	prev := removeInstalledAgent
	removeInstalledAgent = func(userMode bool, dataDir string) error {
		called = true
		if userMode || dataDir != dir {
			t.Errorf("remove(%v, %s)", userMode, dataDir)
		}
		return nil
	}
	t.Cleanup(func() { removeInstalledAgent = prev })

	a := &Agent{log: slog.New(slog.DiscardHandler), cfg: config.Config{DataDir: dir}}
	got := a.answerRemoveAgent(context.Background(), []byte(`{"reason":"laptop returned"}`))
	if got.Error != "" {
		t.Fatal(got.Error)
	}
	if !called {
		t.Fatal("the service was not removed")
	}
	if string(got.Result) != `{"removed":true}` {
		t.Fatalf("result = %s", got.Result)
	}
}
