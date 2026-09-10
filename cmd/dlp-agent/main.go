// Command dlp-agent is the endpoint agent.
//
// M1 is user-mode and monitor-only on Windows: the decision loop produces a
// verdict for every observation and records it, but nothing is blocked. The
// kernel minifilter that applies verdicts lands in M2, after the detection
// engine's false-positive rate has been measured against real traffic. See
// docs/adr/0002-monitor-before-block.md.
//
//	dlp-agent enroll -server https://dlp.example.com:8443 -token dsdlp_ent_...
//	dlp-agent run
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/dataspace-security/dlp/internal/agent"
	"github.com/dataspace-security/dlp/internal/agent/client"
	"github.com/dataspace-security/dlp/internal/agent/collectors"
	"github.com/dataspace-security/dlp/internal/agent/config"
)

var version = "0.0.0-dev"

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "enroll":
		err = runEnroll(os.Args[2:], log)
	case "run":
		err = runAgent(os.Args[2:], log)
	case "status":
		err = runStatus(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "dlp-agent: unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `dlp-agent - Dataspace DLP endpoint agent

Usage:
  dlp-agent enroll -server <url> -token <enrollment-token> [-data-dir <path>]
  dlp-agent run [-data-dir <path>] [-config <path>]
  dlp-agent status [-data-dir <path>]

The agent runs in monitor mode: it evaluates policy and reports, and blocks
nothing. Enforcement arrives with the kernel filter in M2.
`)
}

// defaultDataDir is where identity, policy, and the spool live.
//
// Under ProgramData on Windows rather than a user profile: the agent runs as a
// service, must survive a user profile being deleted, and its state must not be
// writable by the user it is watching.
func defaultDataDir() string {
	if runtime.GOOS == "windows" {
		if base := os.Getenv("ProgramData"); base != "" {
			return filepath.Join(base, "Dataspace", "DLP")
		}
		return `C:\ProgramData\Dataspace\DLP`
	}
	if base, err := os.UserConfigDir(); err == nil {
		return filepath.Join(base, "dataspace-dlp")
	}
	return "/var/lib/dataspace-dlp"
}

func runEnroll(args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	server := fs.String("server", "", "control plane agent listener, e.g. https://dlp.example.com:8443")
	token := fs.String("token", "", "enrollment token (or set DLP_ENROLLMENT_TOKEN)")
	dataDir := fs.String("data-dir", defaultDataDir(), "agent state directory")
	insecure := fs.Bool("insecure", false, "DEVELOPMENT ONLY: skip server certificate verification")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *token == "" {
		*token = os.Getenv("DLP_ENROLLMENT_TOKEN")
	}
	if *server == "" || *token == "" {
		return errors.New("enroll: -server and -token are required")
	}

	// Refuse to overwrite a working identity. Re-enrolling supersedes the
	// device's certificates, so doing it by accident takes a healthy endpoint
	// offline until the new one syncs.
	if existing, err := config.LoadIdentity(*dataDir); err == nil {
		return fmt.Errorf("enroll: already enrolled as device %s; remove %s to re-enrol",
			existing.DeviceID, config.IdentityPath(*dataDir))
	}

	machineID, err := collectors.MachineID()
	if err != nil {
		return err
	}
	hostname, _ := os.Hostname()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	identity, err := client.Enroll(ctx, *server, *token, client.MachineInfo{
		MachineID:    machineID,
		Hostname:     hostname,
		OS:           runtime.GOOS,
		OSVersion:    osVersion(),
		AgentVersion: version,
	}, *insecure)
	if err != nil {
		return err
	}

	if err := config.SaveIdentity(*dataDir, identity); err != nil {
		return err
	}

	log.Info("enrolled",
		"device_id", identity.DeviceID,
		"machine_id", machineID,
		"data_dir", *dataDir,
		"pinned_signing_key", len(identity.BundleSigningKey) > 0)

	if len(identity.BundleSigningKey) == 0 {
		log.Warn("the control plane did not supply a bundle signing key; policy cannot be verified and will not be installed")
	}
	return nil
}

func runAgent(args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "agent state directory")
	configPath := fs.String("config", "", "optional JSON configuration file")
	server := fs.String("server", "", "override the control plane URL")
	watch := fs.String("watch", "", "comma-separated directories to watch (default: user profile folders)")
	insecure := fs.Bool("insecure", false, "DEVELOPMENT ONLY: skip server certificate verification")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := config.Default()
	if *configPath != "" {
		loaded, err := config.Load(*configPath)
		if err != nil {
			return err
		}
		cfg = loaded
	}
	cfg.DataDir = *dataDir
	if *server != "" {
		cfg.ServerURL = *server
	}
	if *insecure {
		cfg.InsecureSkipVerify = true
	}
	if *watch != "" {
		cfg.WatchPaths = splitList(*watch)
	}

	identity, err := config.LoadIdentity(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("run: not enrolled (%w); run `dlp-agent enroll` first", err)
	}
	if cfg.ServerURL == "" {
		return errors.New("run: -server is required, or set server_url in the config file")
	}

	a, err := agent.New(agent.Options{
		Config: cfg, Identity: identity, Version: version, Log: log,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// On Windows the service control manager owns the lifecycle; runService
	// hands back a context that is cancelled on a stop request. Elsewhere it is
	// a no-op and signals do the same job.
	ctx, done := runService(ctx, log)
	defer done()

	return a.Run(ctx)
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "agent state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	identity, err := config.LoadIdentity(*dataDir)
	if err != nil {
		fmt.Println("not enrolled")
		return nil
	}

	fmt.Printf("device_id:   %s\n", identity.DeviceID)
	fmt.Printf("machine_id:  %s\n", identity.MachineID)
	fmt.Printf("enrolled_at: %s\n", identity.EnrolledAt.Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("data_dir:    %s\n", *dataDir)
	fmt.Printf("pinned_key:  %v\n", len(identity.BundleSigningKey) > 0)
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, part := range filepath.SplitList(s) {
		if part != "" {
			out = append(out, part)
		}
	}
	if len(out) == 0 {
		// SplitList uses the OS path separator; fall back to commas so the flag
		// behaves the same everywhere.
		for _, part := range splitComma(s) {
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}
