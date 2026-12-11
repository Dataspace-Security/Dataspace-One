// Command dssone-agent is the endpoint agent.
//
// M1 is user-mode and monitor-only on Windows: the decision loop produces a
// verdict for every observation and records it, but nothing is blocked. The
// kernel minifilter that applies verdicts lands in M2, after the detection
// engine's false-positive rate has been measured against real traffic. See
// docs/adr/0002-monitor-before-block.md.
//
//	dssone-agent enroll -server https://dlp.example.com:8443 -token dsdlp_ent_...
//	dssone-agent run
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/agent/browserinstall"
	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/instance"
	"github.com/dataspace-security/dssone/internal/agent/isolation"
	"github.com/dataspace-security/dssone/internal/agent/selfupdate"
	"github.com/dataspace-security/dssone/internal/agent/service"
	"github.com/dataspace-security/dssone/internal/doctor"
	"github.com/dataspace-security/dssone/internal/enrolcode"
	"github.com/dataspace-security/dssone/internal/installtag"
)

// Stamped at link time by scripts/build-release.sh. A binary that cannot say
// which source it came from is not much use in an incident.
var (
	version = "0.0.0-dev"
	commit  = "unknown"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	// The agent's folder is DSSONE (C:\ProgramData\DSSONE and the
	// equivalents) and its service DSSOneAgent (dssone-agent on Linux). An
	// agent installed before the rename has its state in the legacy folder
	// until this moves it -- at install, upgrade or service start, whichever
	// runs first with the rights to -- and a service registered then, which
	// names the legacy folder, is pointed at the new one. After the move
	// nothing reads the legacy folder (config/migrate.go).
	//
	// An install stops and deletes the old DataspaceDLPAgent service first:
	// the old agent holds files in the folder, and Windows will not rename a
	// folder with open files.
	if os.Args[1] == "install" && !hasUserFlag(os.Args[2:]) {
		if err := service.RemoveLegacy(); err != nil {
			log.Warn("could not remove the previous agent service", "service", service.LegacyName, "err", err)
		}
	}
	for _, m := range config.MigrateDataDirs() {
		switch {
		case m.Err == nil:
			log.Info("moved the agent's folder to its DSS One name", "from", m.From, "to", m.To, "method", m.Method)
		case errors.Is(m.Err, os.ErrPermission) && os.Args[1] != "run" && os.Args[1] != "install":
			// A person's `status` or `doctor`: the service moves it.
		default:
			log.Warn("could not move the agent's folder to its DSS One name", "from", m.From, "to", m.To, "err", m.Err)
		}
	}
	migrateEnrolMark(log)
	os.Args = canonicalDataDirArgs(os.Args)

	var err error
	switch os.Args[1] {
	case "enroll":
		err = runEnroll(os.Args[2:], log)
	case "run":
		err = runAgent(os.Args[2:], log)
	case "status":
		err = runStatus(os.Args[2:])
	case "doctor":
		code, doctorErr := runDoctor(os.Args[2:])
		if doctorErr != nil {
			log.Error("fatal", "err", doctorErr)
			os.Exit(1)
		}
		os.Exit(code)
	case "isolation":
		err = runIsolation(os.Args[2:], log)
	case "install":
		err = runInstall(os.Args[2:], log)
		if err != nil {
			// An installer (the MSI's custom action) shows only "a program
			// did not finish as expected". Leave the reason where a person
			// can find it.
			reportInstallFailure(err)
		}
	case "uninstall":
		err = runUninstall(os.Args[2:], log)
	case "open":
		err = runOpen(os.Args[2:])
	case "find-download-code":
		err = runFindDownloadCode(os.Args[2:])
	case "prompt-organisation-link":
		err = runPromptOrganisationLink(os.Args[2:])
	case "connect":
		err = runConnect(os.Args[2:])
	case "session":
		err = runSession(os.Args[2:], log)
	case "version":
		// Exactly the version and nothing else: self-update runs a new
		// binary with this to prove it runs here and is what it claims.
		fmt.Println(version)
		return
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "dssone-agent: unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if errors.Is(err, selfupdate.ErrRestart) {
		// A new binary is in place (or the previous one was put back), or
		// the console asked for a restart: exit so the service manager
		// starts it. Non-zero, which is what makes Windows service recovery
		// act.
		log.Info("exiting so the service manager restarts the agent")
		os.Exit(selfupdate.RestartExitCode)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `dssone-agent - Dataspace One endpoint agent

Usage:
  dssone-agent install <enrolment-code> [-user] [-data-dir <path>] [-extension-update-url <url>] [-no-git-hook]
  dssone-agent install -server <url> -token <enrollment-token> [-user] [-data-dir <path>]
  dssone-agent install <enrolment-code> -golden-image [-vdi-pool <name> [-non-persistent]] [-instance-kind cloud]
  dssone-agent uninstall [-code <uninstall-code>] [-user] [-purge] [-keep-browser]
  dssone-agent enroll <enrolment-code> [-data-dir <path>]
  dssone-agent enroll -server <url> -token <enrollment-token> [-data-dir <path>]
  dssone-agent run [-data-dir <path>] [-config <path>]
  dssone-agent status [-data-dir <path>]
  dssone-agent doctor [-data-dir <path>] [-fix]
  dssone-agent isolation status [-data-dir <path>]
  dssone-agent isolation release -code XXXX-XXXX-XXXX [-data-dir <path>]
  dssone-agent open <file.dssenc> [-o <output>]
  dssone-agent version

An enrolment code (dsone1.…, shown in the console beside the token) carries the
control plane address, so the code alone is enough, right after the command.
(-token <code> works too.) Run it from Command Prompt, a shell, or any elevated
terminal; nothing here needs PowerShell.

install is the one an installer calls: it enrols, remembers where, registers
the agent as a system service and starts it. enroll and run are the same thing
in two steps, for a person debugging.

install also sets up the DSS ONE browser extension: it registers the native
host the extension talks to (dssone-browser-host, beside this binary) with
Chrome, Edge, Chromium and Brave, and with -extension-update-url
https://<console>/downloads/extension/update.xml writes Chrome and Edge's
force-install policy. On Windows, Chrome and Edge honour that policy only on a
machine joined to a domain or Entra ID, enrolled in MDM, or in Chrome Browser
Cloud Management; on macOS it has to come from an MDM profile instead.
uninstall removes both.

install -user is for a machine where you cannot get administrator rights. The
agent is registered for you alone and starts when you sign in. It runs only
while you are signed in, sees only the files you can read, you can stop it, and
the console marks the device "user mode". Where IT can deploy software, use the
MSI or run the installer as administrator instead.

With tamper protection on (console: Settings, Security controls), uninstall
needs this device's uninstall code, shown on the device's page in the console:
  dssone-agent uninstall -code XXXX-XXXX-XXXX-XXXX
A device that was never protected needs no code. See docs/TAMPER_PROTECTION.md.

The agent runs in monitor mode: it evaluates policy and reports, and blocks
nothing. Enforcement arrives with the kernel filter in M2.
`)
}

// defaultDataDir is where identity, policy, and the spool live.
//
// Under ProgramData on Windows rather than a user profile: the agent runs as a
// service, must survive a user profile being deleted, and its state must not be
// writable by the user it is watching.
// defaultDataDir delegates so that this binary and dssone-browser-host cannot
// disagree about where the agent keeps its socket.
func defaultDataDir() string { return config.DefaultDataDir() }

// hasUserFlag reports -user among a command's arguments: a per-user install
// has no system service of its own to replace.
func hasUserFlag(args []string) bool {
	for _, a := range args {
		switch a {
		case "-user", "--user", "-user=true", "--user=true":
			return true
		}
	}
	return false
}

// canonicalDataDirArgs maps a legacy folder given as -data-dir to the one
// in use now.
func canonicalDataDirArgs(args []string) []string {
	out := append([]string(nil), args...)
	for i := 1; i < len(out); i++ {
		a := out[i]
		switch {
		case a == "-data-dir" || a == "--data-dir":
			if i+1 < len(out) {
				out[i+1] = config.CanonicalDataDir(out[i+1])
			}
		case strings.HasPrefix(a, "-data-dir="), strings.HasPrefix(a, "--data-dir="):
			k, v, _ := strings.Cut(a, "=")
			out[i] = k + "=" + config.CanonicalDataDir(v)
		}
	}
	return out
}

// tokenArg lets the enrolment code or token follow the command directly:
// `dssone-agent install dsone1.…`. A flag is still accepted (-token), which is
// what the MSI and older instructions use, so nothing already written breaks.
// The token is taken only from the first word, and only when that word is not
// a flag, so `install -data-dir x <code>` is refused rather than guessed at.
func tokenArg(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

// settleToken joins a token given after the command with one given as -token,
// and refuses leftover words: a mistyped flag must not be silently ignored on
// a command that installs a system service.
func settleToken(flagToken, positional string, extra []string) (string, error) {
	if len(extra) > 0 {
		return "", fmt.Errorf("unexpected argument %q (put the enrolment code right after the command, then any -flags)", extra[0])
	}
	switch {
	case positional == "":
		return flagToken, nil
	case flagToken == "" || flagToken == positional:
		return positional, nil
	default:
		return "", errors.New("give the token once, either after the command or with -token")
	}
}

// Instance flags on enroll and install (PRD 32).
const (
	instanceKindUsage  = "vdi or cloud: what this machine is, when it is not a machine of its own (cloud is detected on Linux)"
	vdiPoolUsage       = "the VDI pool this desktop belongs to; its identity is then the pool and its name, so every session is the same device"
	nonPersistentUsage = "the VDI desktop is reset each session: events are uploaded within seconds, before a logout discards them"
)

// retryForUsage describes -retry-for on enroll and install.
const retryForUsage = "how long to keep retrying when the control plane is throttling enrolments " +
	"from this network address (many machines behind one NAT); 0 tries once"

func runEnroll(args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	server := fs.String("server", "", "control plane agent listener, e.g. https://dlp.example.com:8443")
	token := fs.String("token", "", "enrollment token (or set DLP_ENROLLMENT_TOKEN)")
	dataDir := fs.String("data-dir", defaultDataDir(), "agent state directory")
	insecure := fs.Bool("insecure", false, "DEVELOPMENT ONLY: skip server certificate verification")
	userMode := fs.Bool("user", false, "enrol for a per-user install (see install -user)")
	proxy := fs.String("proxy", "", proxyUsage)
	retryFor := fs.Duration("retry-for", client.DefaultEnrollRetryBudget, retryForUsage)
	instanceKind := fs.String("instance-kind", "", instanceKindUsage)
	vdiPool := fs.String("vdi-pool", "", vdiPoolUsage)
	nonPersistent := fs.Bool("non-persistent", false, nonPersistentUsage)
	positional, args := tokenArg(args)
	if err := fs.Parse(args); err != nil {
		return err
	}
	var terr error
	if *token, terr = settleToken(*token, positional, fs.Args()); terr != nil {
		return fmt.Errorf("enroll: %w", terr)
	}
	if *userMode && !flagSet(fs, "data-dir") {
		if *dataDir = config.UserDataDir(); *dataDir == "" {
			return errNoProfile
		}
	}

	if *token == "" {
		*token = os.Getenv("DLP_ENROLLMENT_TOKEN")
	}
	// The token takes either a plain token (then -server is needed) or an
	// enrolment code, which carries the address too.
	var err error
	if *server, *token, err = enrolcode.Resolve(*server, *token); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if *server == "" || *token == "" {
		return errors.New("enroll: an enrolment code, or -server and -token, is required")
	}
	if err := refuseInsecureRelease(*insecure); err != nil {
		return err
	}
	if err := client.SetProxy(proxyOr(*proxy)); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}

	// Refuse to overwrite a working identity. Re-enrolling supersedes the
	// device's certificates, so doing it by accident takes a healthy endpoint
	// offline until the new one syncs.
	if existing, err := config.LoadIdentity(*dataDir); err == nil {
		return fmt.Errorf("enroll: already enrolled as device %s; remove %s to re-enrol",
			existing.DeviceID, config.IdentityPath(*dataDir))
	}

	inst, err := instanceFrom(*instanceKind, *vdiPool, *nonPersistent)
	if err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	machineID, err := machineIDFor(inst)
	if err != nil {
		return err
	}
	hostname, _ := os.Hostname()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	info := client.MachineInfo{
		MachineID:    machineID,
		Hostname:     hostname,
		OS:           runtime.GOOS,
		OSVersion:    osVersion(),
		AgentVersion: version,
		Instance:     inst,
	}
	budget := *retryFor
	if budget == 0 {
		budget = -1 // -retry-for 0: one attempt, no waiting
	}
	identity, err := client.EnrollWithRetry(ctx, client.EnrollRetry{Budget: budget, Log: log},
		func(ctx context.Context) (config.Identity, error) {
			return client.Enroll(ctx, *server, *token, info, *insecure)
		})
	if err != nil {
		return err
	}

	if err := config.SaveIdentity(*dataDir, identity); err != nil {
		return err
	}

	// Remember where we enrolled. Written after the identity, because a config
	// pointing at a control plane we hold no credential for is worse than no
	// config: `run` would start, fail to authenticate, and report a server
	// problem for what is actually an incomplete enrollment.
	settings := config.Default()
	settings.DataDir = *dataDir
	settings.ServerURL = *server
	settings.InsecureSkipVerify = *insecure
	settings.UserMode = *userMode
	settings.Proxy = strings.TrimSpace(*proxy)
	settings.Instance = inst
	if err := config.Save(*dataDir, settings); err != nil {
		return err
	}

	log.Info("enrolled",
		"device_id", identity.DeviceID,
		"machine_id", machineID,
		"data_dir", *dataDir,
		"pinned_signing_key", len(identity.BundleSigningKey) > 0,
		"pinned_patch_keys", len(identity.PatchSigningKeys))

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
	proxy := fs.String("proxy", "", proxyUsage)
	if err := fs.Parse(args); err != nil {
		return err
	}
	applyResourceBudget(log) // Part L / Rule 21
	// The identity still in the legacy folder (the move above failed): run
	// with none and the device would look unenrolled. Exit and say why; the
	// service manager restarts the agent, which tries the move again.
	if err := config.PendingMigration(*dataDir); err != nil {
		return fmt.Errorf("run: %w", err)
	}

	// An explicit -config wins; otherwise use what enrollment wrote in the data
	// directory. That is what lets a service definition be `dssone-agent run` with
	// no arguments, which is what the installers register.
	cfg := config.Default()
	switch {
	case *configPath != "":
		loaded, err := config.Load(*configPath)
		if err != nil {
			return err
		}
		cfg = loaded
	default:
		loaded, err := config.LoadFromDataDir(*dataDir)
		if err == nil {
			cfg = loaded
		} else if !errors.Is(err, os.ErrNotExist) {
			// A corrupt config is reported rather than silently replaced by
			// defaults: the alternative is an agent that starts talking to
			// nowhere and looks healthy doing it.
			return err
		}
	}
	cfg.DataDir = *dataDir
	if *server != "" {
		cfg.ServerURL = *server
	}
	if *insecure {
		cfg.InsecureSkipVerify = true
	}
	if err := refuseInsecureRelease(cfg.InsecureSkipVerify); err != nil {
		return err
	}
	if *proxy != "" {
		cfg.Proxy = *proxy
	}
	if err := client.SetProxy(proxyOr(cfg.Proxy)); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	if cfg.UserMode && runtime.GOOS == "windows" {
		// The per-user agent on Windows is the windowed build, started at
		// sign-in: it has no console, so without a file everything it logs is
		// lost, including why it never checked in.
		fileLog, closeLog, err := fileLogger(cfg.DataDir)
		if err != nil {
			return err
		}
		defer closeLog()
		log = fileLog
	}
	if *watch != "" {
		cfg.WatchPaths = splitList(*watch)
	}

	// One agent per state directory: a per-user install starts at every
	// sign-in, and two agents on one spool would each upload and trim what the
	// other is using.
	// Before the identity is read: a golden-image template waits here,
	// unenrolled, as a running service (enrollFromGoldenImage).
	lock, err := instance.AcquireWait(cfg.DataDir, 3*time.Second)
	if errors.Is(err, instance.ErrRunning) {
		return fmt.Errorf("run: an agent is already running on %s (pid %d)", cfg.DataDir, instance.PID(cfg.DataDir))
	}
	if err != nil {
		return err
	}
	defer lock.Release()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// On Windows the service control manager owns the lifecycle; runService
	// hands back a context that is cancelled on a stop request. Elsewhere it is
	// a no-op and signals do the same job.
	ctx, done, power := runService(ctx, log)
	defer done()

	identity, err := config.LoadIdentity(cfg.DataDir)
	if err != nil {
		g, golden := loadGolden(cfg.DataDir)
		if !golden {
			return fmt.Errorf("run: not enrolled (%w); run `dssone-agent enroll` first", err)
		}
		// PRD 32: installed into a golden image. Enrol now if this is a
		// copy; wait if it is the template.
		if gerr := enrollFromGoldenImage(ctx, cfg.DataDir, g, log); gerr != nil {
			if errors.Is(gerr, context.Canceled) {
				return nil
			}
			return gerr
		}
		if identity, err = config.LoadIdentity(cfg.DataDir); err != nil {
			return fmt.Errorf("run: enrolled from the golden image but cannot read the identity: %w", err)
		}
		if loaded, lerr := config.LoadFromDataDir(cfg.DataDir); lerr == nil && cfg.ServerURL == "" {
			cfg.ServerURL = loaded.ServerURL
		}
	}
	// The sign-in check runs as the person, who cannot see into the data
	// directory; keep the public marker that says this machine is enrolled.
	config.MarkEnrolled(cfg.DataDir)
	identityCopied := checkIdentityMachine(cfg.DataDir, cfg.Instance, &identity, log)
	if cfg.Instance != nil && cfg.Instance.NonPersistent && (cfg.UploadInterval <= 0 || cfg.UploadInterval > agent.NonPersistentUpload) {
		// PRD 32: this desktop's queue is discarded at logout.
		cfg.UploadInterval = agent.NonPersistentUpload
	}
	if cfg.ServerURL == "" {
		return errors.New("run: no control plane address; re-run `dssone-agent enroll` " +
			"or pass -server")
	}
	if identityCopied {
		// PRD 32: ask for a device of our own. Until that succeeds the copy
		// keeps running as the original and says so on every heartbeat.
		if next, ok := reidentifyCopy(cfg, identity, log); ok {
			identity, identityCopied = next, false
			cfg.SignedSettings = nil // the original's; see forgetOriginalState
		}
	}
	warnInsecure(log, cfg)

	// A binary swapped in by self-update counts its own starts until it has
	// proved itself, and puts the previous one back if it keeps failing.
	// After the service has started, so that the exit which follows a
	// restore is a failure the service manager answers by starting again.
	exe := selfExecutable()
	if exe != "" {
		res, err := selfupdate.OnStart(cfg.DataDir, exe, version, runtime.GOOS == "windows", time.Now(), log)
		if err != nil {
			log.Warn("could not check for a pending agent update", "err", err)
		}
		if res == selfupdate.StartRestored {
			return selfupdate.ErrRestart
		}
	}

	opts := agent.Options{
		Config: cfg, Identity: identity, IdentityCopied: identityCopied, PowerEvents: power, Version: version, Log: log,
		Executable: exe, Supervised: supervised(),
	}
	// Service hardening is for the system service only: a per-user agent is the
	// user's to stop, and an agent run by hand from a console is not the one the
	// service control manager runs.
	if !cfg.UserMode && runningAsService() {
		opts.Harden, opts.Hardened = service.Harden, service.Hardened
	}
	a, err := agent.New(opts)
	if err != nil {
		return err
	}
	releaseProtection = a.ReleaseProtection
	if !cfg.UserMode {
		go ensureGitHook(exe, log)
	}

	return a.Run(ctx)
}

// selfExecutable is the path the service manager starts, with symlinks
// resolved so a swap replaces the file and not a link to it. "" when it
// cannot be found, which leaves self-update off. It is isolation.AgentImage,
// the path the Windows isolation permit matches the agent by: the updater
// swaps the new binary in at this one path, so an updated agent still
// matches a permit written before the update.
func selfExecutable() string { return isolation.AgentImage() }

// runDoctor prints one line per check. -fix re-enables a stopped agent
// service and turns automatic time on. It does not set the clock and it
// does not issue a certificate. A remaining attention or failed line exits 1.
func runDoctor(args []string) (int, error) {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "agent state directory")
	fix := fs.Bool("fix", false, "re-enable the agent service, or turn on automatic time")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	report, err := doctor.Examine(ctx, doctor.Options{DataDir: *dataDir, Fix: *fix})
	if err != nil {
		return 1, err
	}
	for _, f := range report.Findings {
		fmt.Printf("%s\t%s\t%s\n", f.Name, f.State, f.Detail)
	}
	if len(report.Repaired) > 0 {
		fmt.Printf("repaired\t%s\n", strings.Join(report.Repaired, ","))
	}
	return doctorExit(report.Findings), nil
}

// doctorExit is 0 when every line is ok or fixed. Attention and failed stay
// visible to a script.
func doctorExit(findings []doctor.Finding) int {
	for _, f := range findings {
		if f.State == doctor.StateAttention || f.State == doctor.StateFailed {
			return 1
		}
	}
	return 0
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
	fmt.Printf("patch_keys:  %d\n", len(identity.PatchSigningKeys))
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

// runInstall is the whole endpoint-side deployment in one command.
//
// It exists because the two-step enrol-then-run is a shape only a person at a
// keyboard can use. An installer -- an MSI custom action, a Jamf policy, a
// configuration-management run -- gets one chance, unattended, and has to leave
// behind a machine that is still reporting after a reboot.
//
// Re-runnable on purpose. An install that failed after enrolling but before
// registering the service must be fixable by running the same command again,
// so an existing identity is reused rather than refused. That is the opposite
// of what bare `enroll` does, and deliberately: re-enrolling supersedes the
// device's certificates, which is a thing to refuse by accident and to allow
// when an installer is retrying.
func runInstall(args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	server := fs.String("server", "", "control plane agent listener, e.g. https://dlp.example.com:8443")
	token := fs.String("token", "", "enrollment token (or set DLP_ENROLLMENT_TOKEN)")
	dataDir := fs.String("data-dir", "", "agent state directory (default: the system location, or the user's own with -user)")
	insecure := fs.Bool("insecure", false, "DEVELOPMENT ONLY: skip server certificate verification")
	userMode := fs.Bool("user", false, "install for the signed-in user only, without administrator rights")
	proxy := fs.String("proxy", "", proxyUsage)
	extUpdate := fs.String("extension-update-url", "", extensionUpdateURLUsage)
	noGitHook := fs.Bool("no-git-hook", false, "do not install the system-wide git pre-push hook (the code_push channel)")
	retryFor := fs.Duration("retry-for", client.DefaultEnrollRetryBudget, retryForUsage)
	instanceKind := fs.String("instance-kind", "", instanceKindUsage)
	vdiPool := fs.String("vdi-pool", "", vdiPoolUsage)
	nonPersistent := fs.Bool("non-persistent", false, nonPersistentUsage)
	golden := fs.Bool("golden-image", false, "prepare a template for imaging: install without enrolling; each copy enrols on its first start (PRD 32)")
	tokenStdin := fs.Bool("token-stdin", false, "read the enrolment code (or link) from standard input, never the command line (the Linux connect window)")
	positional, args := tokenArg(args)
	if err := fs.Parse(args); err != nil {
		return err
	}
	var terr error
	if *token, terr = settleToken(*token, positional, fs.Args()); terr != nil {
		return fmt.Errorf("install: %w", terr)
	}
	if *dataDir == "" {
		if *dataDir = installDataDir(*userMode); *dataDir == "" {
			return errNoProfile
		}
	}
	if *token == "" {
		*token = os.Getenv("DLP_ENROLLMENT_TOKEN")
	}
	if *tokenStdin && *token == "" {
		line, _ := bufio.NewReader(io.LimitReader(os.Stdin, 4096)).ReadString('\n')
		*token = installtag.CodeIn([]byte(line))
		if *token == "" {
			return errors.New("install: standard input held no enrolment code or link")
		}
	}
	// An enrolment code supplies the address as well; a blank -server (an MSI
	// installed without SERVER passes one) then falls through to it.
	if *token != "" {
		var rerr error
		if *server, *token, rerr = enrolcode.Resolve(*server, *token); rerr != nil {
			return fmt.Errorf("install: %w", rerr)
		}
	}

	// The absolute path of this binary, resolved now. A service definition
	// pointing at a relative path, or at a temporary directory the installer is
	// about to delete, registers cleanly and never starts.
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("install: locate this binary: %w", err)
	}
	if exe, err = filepath.Abs(exe); err != nil {
		return fmt.Errorf("install: resolve %s: %w", exe, err)
	}
	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return fmt.Errorf("install: resolve %s: %w", *dataDir, err)
	}
	// Enrolling into the new folder while the identity is still in the
	// legacy one would make this machine a second device.
	if err := config.PendingMigration(absData); err != nil {
		return fmt.Errorf("install: %w", err)
	}

	switch _, err := config.LoadIdentity(absData); {
	case *golden && err == nil:
		return errors.New("install: -golden-image on a machine that is already enrolled; " +
			"uninstall with -purge first, or every copy of the image would carry this device's identity")
	case *golden:
		if _, err := instanceFrom(*instanceKind, *vdiPool, *nonPersistent); err != nil {
			return fmt.Errorf("install: %w", err)
		}
		if err := prepareGoldenImage(absData, *server, *token, *insecure, *proxy, goldenInstance{
			Kind: *instanceKind, Pool: *vdiPool, NonPersistent: *nonPersistent,
		}); err != nil {
			return err
		}
		if err := recordUserMode(absData, *userMode); err != nil {
			return err
		}
		log.Info("golden image prepared: this machine is not enrolled; each copy enrols itself on its first start", "data_dir", absData)
	case err == nil:
		// Already enrolled: an earlier attempt got this far. Keep the identity
		// and carry on to the service, which is what makes a retry safe.
		log.Info("already enrolled; reusing the existing identity", "data_dir", absData)
		// Upgrades come through here, as root outside the service sandbox:
		// the place to add the public enrolled marker to older enrolments.
		config.MarkEnrolled(absData)
		// Enrolment is skipped, so the settings it wrote still say how the
		// agent was first installed. Make them say how it is installed now,
		// or every heartbeat reports the wrong kind of install.
		if err := recordUserMode(absData, *userMode); err != nil {
			return err
		}
		if err := recordProxy(absData, *proxy); err != nil {
			return err
		}
	case *server == "" || *token == "":
		return errors.New("install: an enrolment code, or -server and -token, is required for a first install")
	default:
		if err := runEnroll([]string{
			"-server", *server, "-token", *token, "-data-dir", absData,
			fmt.Sprintf("-insecure=%t", *insecure), fmt.Sprintf("-user=%t", *userMode),
			"-proxy", *proxy, "-retry-for", retryFor.String(),
			"-instance-kind", *instanceKind, "-vdi-pool", *vdiPool, fmt.Sprintf("-non-persistent=%t", *nonPersistent),
		}, log); err != nil {
			return err
		}
	}

	def := service.Definition{Executable: exe, DataDir: absData, User: *userMode}
	if err := service.Install(def); err != nil {
		return err
	}
	installBrowsers(browserinstall.DefaultEnv(), exe, absData, *userMode, *extUpdate, log)
	// System-wide git configuration is an administrator's to change: not for
	// a per-user install.
	if !*userMode && !*noGitHook {
		installGitHook(exe, log)
	}
	if *userMode {
		log.Info("installed for this user", "executable", exe, "data_dir", absData,
			"limits", "runs only while you are signed in, sees only your files, and you can stop it")
		return nil
	}
	clearInstallFailure()
	if id, err := config.LoadIdentity(absData); err == nil {
		markEnrolled(id.DeviceID, log)
	}
	registerSessionHelper(exe, log)
	installEnforcementDriver(exe, log)
	log.Info("installed", "service", service.Name, "executable", exe, "data_dir", absData)
	return nil
}

// errNoProfile is returned when a per-user install cannot find the user's
// profile directory to keep its state in.
var errNoProfile = errors.New("cannot find your profile directory (HOME, or LOCALAPPDATA on Windows, is not set); pass -data-dir")

// installDataDir is where install keeps state when -data-dir is not given, and
// where uninstall looks for it. Empty when a per-user install has no profile
// directory to use.
//
// A per-user install cannot write the system location (ProgramData on
// Windows), so it uses the user's own. A system install uses the fixed system
// location, except on macOS and Linux where an agent installed before that
// location existed keeps the state it enrolled into (the root user's config
// directory, or under `sudo` on macOS the invoking user's): moving it would
// enrol the machine again as a new device. A per-user agent's state there is
// never taken over by a system install.
func installDataDir(user bool) string {
	if user {
		return config.UserDataDir()
	}
	if runtime.GOOS != "windows" {
		if legacy := config.UserDataDir(); config.EnrolledIn(legacy) && !config.UserModeIn(legacy) {
			return legacy
		}
	}
	return config.SystemDataDir()
}

// recordUserMode makes the saved settings in dataDir say whether this is a
// per-user install. A missing settings file is left alone: run reports that.
func recordUserMode(dataDir string, user bool) error {
	cfg, err := config.LoadFromDataDir(dataDir)
	if err != nil || cfg.UserMode == user {
		return nil
	}
	cfg.UserMode = user
	if err := config.Save(dataDir, cfg); err != nil {
		return fmt.Errorf("install: record the install mode: %w", err)
	}
	return nil
}

const proxyUsage = `HTTP(S) proxy to the control plane, "host:port" or a URL; "pac:<url>" for a proxy auto-config file; "wpad" to discover one; "none" to connect directly (default: DSSONE_PROXY, then HTTPS_PROXY, then the system proxy or its PAC)`

// proxyOr is the explicit proxy: the flag or saved setting, else DSSONE_PROXY.
func proxyOr(s string) string {
	if s = strings.TrimSpace(s); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv("DSSONE_PROXY"))
}

// recordProxy saves a proxy given to a re-run install, so an agent already
// enrolled picks it up on its next start. An empty flag changes nothing.
func recordProxy(dataDir, proxy string) error {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		return nil
	}
	if err := client.ValidateProxy(proxy); err != nil {
		return fmt.Errorf("install: %w", err)
	}
	cfg, err := config.LoadFromDataDir(dataDir)
	if err != nil || cfg.Proxy == proxy {
		return nil
	}
	cfg.Proxy = proxy
	if err := config.Save(dataDir, cfg); err != nil {
		return fmt.Errorf("install: record the proxy: %w", err)
	}
	return nil
}

// runUninstall removes the service. It leaves the enrolled identity unless
// -purge is given.
//
// Leaving it is the safer default: the identity is what lets a machine come
// back as itself after a reinstall rather than as a new device, consuming a
// second licence seat and orphaning its history. Retiring a device is a separate,
// deliberate act in the console, and an uninstaller is not the place to do it
// implicitly.
func runUninstall(args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	dataDir := fs.String("data-dir", defaultDataDir(), "agent state directory")
	purge := fs.Bool("purge", false, "also delete the agent's state, including its enrolled identity")
	userMode := fs.Bool("user", false, "remove a per-user install (install -user)")
	code := fs.String("code", "", "this device's uninstall code, needed while tamper protection is on")
	upgrade := fs.Bool("upgrade", false, "called by the MSI during an upgrade: keep a protected service registered for the new version to adopt")
	keepBrowser := fs.Bool("keep-browser", false, "leave the browser extension's policy and native host in place (an installer replacing the agent)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Uninstall looks where install put the state, not wherever an agent
	// happens to be enrolled: without -user it must never pick up a per-user
	// agent's directory, which -purge would then delete.
	if !flagSet(fs, "data-dir") {
		if *dataDir = installDataDir(*userMode); *dataDir == "" {
			return errNoProfile
		}
	}

	// Tamper protection: decided before anything is touched, and reported
	// either way. See uninstall.go.
	keep, err := authorizeUninstall(*dataDir, *code, *upgrade, *userMode, log)
	if err != nil {
		return err
	}
	if keep {
		log.Info("upgrade: tamper protection is on, so the service stays registered for the new version to take over")
		return nil
	}

	if *userMode {
		if err := service.UninstallUser(*dataDir); err != nil {
			return err
		}
		log.Info("per-user agent removed")
	} else {
		if err := service.Uninstall(); err != nil {
			return err
		}
		log.Info("service removed", "service", service.Name)
		if !*upgrade {
			clearEnrolled()
			unregisterSessionHelper()
			removeEnforcementDriver(log)
		}
		// With the agent gone nothing would end an isolation on time, so its
		// rules go with it. An upgrade keeps them: the new agent takes over.
		if !*upgrade {
			removeIsolation(*dataDir, log)
		}
	}
	// An upgrade or a re-run installer puts the agent straight back. Taking
	// the force-install policy away in between makes the browser uninstall
	// the extension, and its local state with it, only to install it again.
	//
	// DSSONE_KEEP_BROWSER=1 says the same as -keep-browser. The installers use
	// it because the binary they call is the one already installed, which may
	// predate the flag: an agent that does not know a flag refuses the whole
	// command, and the old service would then never be stopped. An unknown
	// environment variable is simply ignored.
	if os.Getenv("DSSONE_KEEP_BROWSER") == "1" {
		*keepBrowser = true
	}
	if !*keepBrowser && !*upgrade {
		if exe, err := os.Executable(); err == nil {
			uninstallBrowsers(browserinstall.DefaultEnv(), exe, *userMode, log)
		}
	}
	// The hook runs the host binary beside the agent; with the agent gone it
	// would only ever fail open, but git configuration pointing at a
	// directory of DSS ONE scripts is not something to leave behind. An
	// upgrade keeps it: the new agent's start puts it straight back.
	if !*upgrade && !*userMode {
		if exe, err := os.Executable(); err == nil {
			uninstallGitHook(exe, log)
		}
	}

	if *purge {
		if err := os.RemoveAll(*dataDir); err != nil {
			return fmt.Errorf("uninstall: remove %s: %w", *dataDir, err)
		}
		config.ClearEnrolled(*dataDir)
		log.Info("state removed", "data_dir", *dataDir,
			"note", "this machine will enrol as a new device if the agent is reinstalled")
	}
	return nil
}

// maxLogBytes bounds agent.log: past it the file is started again at the next
// start, keeping the previous one as agent.log.1.
const maxLogBytes = 10 << 20

// fileLogger logs to agent.log in the data directory.
func fileLogger(dataDir string) (*slog.Logger, func(), error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, nil, err
	}
	path := filepath.Join(dataDir, "agent.log")
	if info, err := os.Stat(path); err == nil && info.Size() > maxLogBytes {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("run: open %s: %w", path, err)
	}
	return slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelInfo})),
		func() { _ = f.Close() }, nil
}

func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// devVersion is the version a binary carries when it was not built by
// scripts/build-release.sh, which stamps a real one with -ldflags.
const devVersion = "0.0.0-dev"

// refuseInsecureRelease makes the promise in config.InsecureSkipVerify true.
//
// That comment said "the agent refuses to start with it set outside a dev
// build" and nothing implemented it -- the phrase "dev build" appeared nowhere
// else in the repository. A release binary would disable certificate
// verification because somebody typed a flag, with no more ceremony than that.
//
// The build's own version is the signal, and it is the honest one available: a
// release is stamped by the release script, so anything still carrying the
// default was not built by it. An attacker who can set ldflags can already
// replace the binary, so this is a guard against a mistake rather than against
// an adversary -- which is what it needs to be, because the mistake is the
// thing that actually happens.
func refuseInsecureRelease(insecure bool) error {
	if !insecure || version == devVersion {
		return nil
	}
	return fmt.Errorf("refusing -insecure: this is a release build (%s), and "+
		"skipping certificate verification would send this endpoint's event "+
		"metadata to whatever answers, and let it disable enforcement here "+
		"while the console still shows this device enforcing. Point -server at "+
		"a host whose certificate this machine trusts", version)
}

// warnInsecure says so on every start, not just the one where it was chosen.
//
// The setting is persisted at enrollment so that the service can run with no
// arguments. That is the right design and it is exactly why this exists: the
// operator who typed -insecure during a pilot is not the person reading the
// logs three months later, and nothing else on the endpoint or in the console
// would have mentioned it.
func warnInsecure(log *slog.Logger, cfg config.Config) {
	if !cfg.InsecureSkipVerify {
		return
	}
	log.Warn("certificate verification is DISABLED for the control plane connection",
		"server", cfg.ServerURL,
		"exposure", "event metadata and redacted evidence go to whoever answers; "+
			"the heartbeat response can disable enforcement on this endpoint",
		"safe", "policy bundles are still verified against the key pinned at enrollment",
		"fix", "re-enrol without -insecure once the server has a certificate this machine trusts")
}
