package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"runtime"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/isolation"
)

// releaseWait is how long `isolation release` waits for the running agent.
const releaseWait = 15 * time.Second

// runIsolation is `dssone-agent isolation status|release`.
//
// release leaves the code for the running agent, which checks it exactly as
// it checks one typed into the browser block panel. When no agent answers
// (the service is stopped), this process checks the code itself against the
// agent's saved, signed state and takes the rules out; the agent reports the
// release when it next runs.
func runIsolation(args []string, log *slog.Logger) error {
	if len(args) == 0 {
		return errors.New("usage: dssone-agent isolation status|release -code <release-code> [-data-dir <path>]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("isolation "+sub, flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "agent state directory")
	code := fs.String("code", "", "the release code your helpdesk gave you")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	id, err := config.LoadIdentity(*dataDir)
	if err != nil {
		return fmt.Errorf("this device is not enrolled here (%s): %w", *dataDir, err)
	}

	switch sub {
	case "status":
		st, err := isolation.ReadStatus(*dataDir, id.BundleSigningKey, id.DeviceID)
		if err != nil {
			return err
		}
		if !st.Isolated {
			fmt.Println("not isolated")
			return nil
		}
		by := st.OrgName
		if by == "" {
			by = "your organisation"
		}
		fmt.Printf("isolated by %s until %s\n", by, st.Until.Local().Format("15:04 on Mon 2 Jan 2006"))
		fmt.Printf("isolation_id: %s\n", st.IsolationID)
		fmt.Printf("since:        %s\n", st.AppliedAt.Local().Format(time.RFC3339))
		fmt.Printf("backend:      %s\n", st.Backend)
		if st.Scope != "" {
			fmt.Printf("control path: reachable by %s\n", st.Scope)
		}
		if w := isolation.ScopeWords(st.Scope); w != "" {
			fmt.Println("warning: " + w)
		}
		if !st.Verified {
			fmt.Println("warning: the saved ops document does not verify; the agent will lift this isolation")
		}
		if st.Pending > 0 {
			fmt.Printf("reports waiting for the control plane: %d\n", st.Pending)
		}
		return nil

	case "release":
		if *code == "" {
			return errors.New("give the release code: dssone-agent isolation release -code XXXX-XXXX-XXXX")
		}
		res, answered, err := isolation.RequestRelease(*dataDir, *code, releaseWait)
		if err != nil {
			return fmt.Errorf("could not reach the agent (run this as administrator or root): %w", err)
		}
		if answered {
			if !res.OK {
				return errors.New(res.Message)
			}
			fmt.Println(res.Message)
			return nil
		}
		// No agent running: check the code here and take the rules out.
		cfg, _ := config.LoadFromDataDir(*dataDir)
		m := isolation.Open(isolation.Options{
			Dir: *dataDir, DeviceID: id.DeviceID, Pinned: ed25519.PublicKey(id.BundleSigningKey),
			ServerURL: cfg.ServerURL, Proxy: cfg.Proxy, Log: log,
		})
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := m.ReleaseWithCode(ctx, *code); err != nil {
			return errors.New(isolation.ReleaseMessage(err))
		}
		fmt.Println(isolation.ReleaseMessage(nil) + " (the agent was not running; it reports this when it starts)")
		return nil
	}
	return fmt.Errorf("unknown isolation command %q: use status or release", sub)
}

// removeIsolation takes every isolation rule out on uninstall, whatever the
// agent's state says: an uninstalled agent can no longer end an isolation on
// time, so it must not leave one behind.
func removeIsolation(dataDir string, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	m := isolation.Open(isolation.Options{Dir: dataDir, Log: log})
	if err := isolation.RemoveAll(ctx, runtime.GOOS, nil, nil, m); err != nil {
		log.Warn("could not remove every isolation rule; check the firewall", "err", err)
	}
}
