package agent_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/tamper"
)

// runFromDisk starts an agent the way `run` does -- identity and
// configuration read from the data directory -- and returns a stop that
// waits for it to finish.
func (h *harness) runFromDisk(t *testing.T) (*agent.Agent, func()) {
	t.Helper()
	id, err := config.LoadIdentity(h.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFromDataDir(h.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	a, err := agent.New(agent.Options{
		Config: cfg, Identity: id, Version: "test", Log: slog.New(slog.DiscardHandler),
		Collectors: []collector.Collector{collectors.NewFileCollector([]string{h.watchDir},
			func() collector.Actor { return collector.Actor{User: "samiran@bank.example", Process: "explorer.exe"} })},
	})
	if err != nil {
		t.Fatalf("new agent: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- a.Run(ctx) }()
	var once bool
	stop := func() {
		if once {
			return
		}
		once = true
		cancel()
		select {
		case err := <-stopped:
			if err != nil {
				t.Errorf("agent shutdown: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("agent did not stop within 30s of cancellation")
		}
	}
	t.Cleanup(stop)
	return a, stop
}

// Deleting signed_settings and editing config.json beside it -- mode to
// monitor, server_url to somewhere else -- does not get either past the
// restarted agent: it runs enforcing, against the control plane it last had
// a verified document from, which reports the tampering and sends the
// document back.
func TestWithSettingsDeletedTheAgentKeepsItsPinnedModeAndServer(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	svc := tamper.New(h.env.DB, h.sealer, h.bundles, nil, nil)
	h.server.SetTamper(svc)
	if _, err := svc.SetTamperProtection(ctx, h.tenant.ID, true, nil); err != nil {
		t.Fatal(err)
	}

	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	if err := config.Save(h.dataDir, cfg); err != nil {
		t.Fatal(err)
	}
	_, stop := h.runFromDisk(t)
	waitFor(t, "the signed settings and their floor and pin", 20*time.Second, func() bool {
		id, err := config.LoadIdentity(h.dataDir)
		disk, derr := config.LoadFromDataDir(h.dataDir)
		return err == nil && derr == nil && disk.SignedSettings != nil && id.SettingsSeq > 0 &&
			id.SettingsPin != nil && id.SettingsPin.TamperProtection
	})
	stop()
	id, _ := config.LoadIdentity(h.dataDir)
	if p := id.SettingsPin; p.ServerURL != h.httpsrv.URL || p.Mode != config.ModeEnforce {
		t.Fatalf("pin %+v, want %s and enforce", p, h.httpsrv.URL)
	}

	disk, err := config.LoadFromDataDir(h.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	disk.SignedSettings, disk.Mode, disk.ServerURL = nil, config.ModeMonitor, "https://127.0.0.1:1"
	if err := config.Save(h.dataDir, disk); err != nil {
		t.Fatal(err)
	}

	a, _ := h.runFromDisk(t)
	if run := a.RunningConfig(); run.Mode != config.ModeEnforce || run.ServerURL != h.httpsrv.URL {
		t.Fatalf("agent runs with mode %q server %q, want enforce against %s", run.Mode, run.ServerURL, h.httpsrv.URL)
	}
	waitFor(t, "the control plane to send the document back", 20*time.Second, func() bool {
		d, err := config.LoadFromDataDir(h.dataDir)
		return err == nil && d.SignedSettings != nil
	})
	waitFor(t, "the tamper report", 20*time.Second, func() bool {
		reports, err := h.env.DB.ListTamperReports(ctx, h.tenant.ID, nil, false, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range reports {
			if r.Kind == protocol.TamperConfigChanged && strings.Contains(r.Detail, "mode") {
				return true
			}
		}
		return false
	})
	if d, _ := config.LoadFromDataDir(h.dataDir); d.Mode != config.ModeEnforce || d.ServerURL != h.httpsrv.URL {
		t.Fatalf("config.json left at mode %q server %q", d.Mode, d.ServerURL)
	}
}
