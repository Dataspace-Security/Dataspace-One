package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// dssonectl upgrade plan | apply | rollback (PRD 36).
//
// The on-prem upgrade path, in the order an operator runs it, with the
// dssonectl of the release being upgraded TO -- it carries that release's
// migrations:
//
//	plan      what the upgrade would apply; refuses a downgrade; rehearses the
//	          pending migrations in a transaction that is rolled back.
//	apply     plan again, take a pre-upgrade backup with the server's own
//	          backup (internal/server/backup, through `dssone-server -backup`),
//	          record it, apply the migrations, and optionally start the new
//	          image with docker compose.
//	rollback  restore the pre-upgrade backup into a recreated database and
//	          start the previous image. Prints the steps; runs them only with
//	          -execute.
//
// A migration is never reversed by another migration: a schema change that
// dropped or rewrote data cannot be undone that way. Rollback is a restore
// of the backup taken minutes before, which is why apply refuses to run
// without one.

// upgradeRecord is what apply leaves in the state directory for rollback.
type upgradeRecord struct {
	ID              string    `json:"id"`
	StartedAt       time.Time `json:"started_at"`
	FinishedAt      time.Time `json:"finished_at,omitzero"`
	State           string    `json:"state"` // backed_up | migrating | applied | failed | rolled_back
	FromVersion     string    `json:"from_version,omitempty"`
	ToVersion       string    `json:"to_version"`
	FromMigration   string    `json:"from_migration"`
	ToMigration     string    `json:"to_migration"`
	Applied         []string  `json:"applied"`
	BackupID        string    `json:"backup_id"`
	BackupPath      string    `json:"backup_path,omitempty"`
	BackupCommand   string    `json:"backup_command"`
	ComposeFile     string    `json:"compose_file,omitempty"`
	Error           string    `json:"error,omitempty"`
	RollbackRunbook []string  `json:"rollback_runbook"`
}

// runShell runs one operator-configured command line. A variable so tests
// can stand in for docker and dssone-server.
var runShell = func(ctx context.Context, line string, env []string, stdout io.Writer) error {
	cmd := exec.CommandContext(ctx, "sh", "-c", line) // #nosec G204 -- the operator's own command line
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout = stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// connectMigrate opens the migration-role connection.
var connectMigrate = func(ctx context.Context, url string) (*pgx.Conn, error) {
	return pgx.Connect(ctx, url)
}

func runUpgrade(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: dssonectl upgrade plan | apply | rollback [flags]")
	}
	switch args[0] {
	case "plan":
		return upgradePlan(args[1:], os.Stdout)
	case "apply":
		return upgradeApply(args[1:], os.Stdout)
	case "rollback":
		return upgradeRollback(args[1:], os.Stdout)
	default:
		return fmt.Errorf("upgrade: unknown subcommand %q (plan, apply, rollback)", args[0])
	}
}

type upgradeFlags struct {
	databaseURL string
	stateDir    string
	backupDir   string
	asJSON      bool
	dryRun      bool
}

func (u *upgradeFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&u.databaseURL, "database-url", os.Getenv("DLP_MIGRATE_DATABASE_URL"),
		"the dlp_migrate connection string (default $DLP_MIGRATE_DATABASE_URL)")
	fs.StringVar(&u.stateDir, "state-dir", envOr("DSSONE_UPGRADE_DIR", "/var/lib/dssone/upgrades"),
		"where upgrade records are kept for rollback")
	fs.StringVar(&u.backupDir, "backup-dir", os.Getenv("DLP_BACKUP_DIR"),
		"the server's backup directory (default $DLP_BACKUP_DIR), to name the backup file in the record")
	fs.BoolVar(&u.asJSON, "json", false, "print JSON")
	fs.BoolVar(&u.dryRun, "dry-run", true, "rehearse the pending migrations in a rolled-back transaction")
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type planReport struct {
	Plan   store.MigrationPlan `json:"plan"`
	DryRun []store.DryRunStep  `json:"dry_run,omitempty"`
	Ready  bool                `json:"ready"`
	Reason string              `json:"reason,omitempty"`
}

func makePlan(ctx context.Context, u upgradeFlags) (planReport, error) {
	if u.databaseURL == "" {
		return planReport{}, errors.New("set -database-url or DLP_MIGRATE_DATABASE_URL to the dlp_migrate connection string")
	}
	conn, err := connectMigrate(ctx, u.databaseURL)
	if err != nil {
		return planReport{}, fmt.Errorf("connect: %w", err)
	}
	defer conn.Close(context.WithoutCancel(ctx))
	plan, err := store.PlanMigrations(ctx, conn)
	if err != nil {
		return planReport{}, err
	}
	rep := planReport{Plan: plan, Ready: true}
	if plan.Downgrade() {
		rep.Ready = false
		rep.Reason = "the database was migrated by a newer release (" + strings.Join(plan.Unknown, ", ") +
			"); a downgrade is a restore of the pre-upgrade backup: use `dssonectl upgrade rollback`"
		return rep, nil
	}
	if u.dryRun && len(plan.Pending) > 0 {
		steps, err := store.DryRunMigrations(ctx, conn)
		rep.DryRun = steps
		if err != nil {
			rep.Ready = false
			rep.Reason = "dry run: " + err.Error()
		}
	}
	return rep, nil
}

func printPlan(w io.Writer, rep planReport) {
	p := rep.Plan
	fmt.Fprintf(w, "database:   %d migrations applied, last %s\n", p.Applied+len(p.Unknown), orNone(p.LastApplied))
	fmt.Fprintf(w, "this build: latest migration %s (dssonectl %s)\n", p.Latest, version)
	fmt.Fprintf(w, "pending:    %d\n", len(p.Pending))
	for _, s := range rep.DryRun {
		line := fmt.Sprintf("  %-50s %s", s.Name, s.Outcome)
		if s.Outcome == "ok" {
			line += fmt.Sprintf(" (%s)", s.Duration.Round(time.Millisecond))
		}
		if s.Error != "" {
			line += ": " + s.Error
		}
		fmt.Fprintln(w, line)
	}
	if len(rep.DryRun) == 0 {
		for _, n := range p.Pending {
			fmt.Fprintf(w, "  %s\n", n)
		}
	}
	if len(p.NoTransaction) > 0 {
		fmt.Fprintf(w, "not rehearsable (run without a transaction): %s\n", strings.Join(p.NoTransaction, ", "))
	}
	if rep.Ready {
		fmt.Fprintln(w, "ready:      yes")
	} else {
		fmt.Fprintf(w, "ready:      NO -- %s\n", rep.Reason)
	}
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func upgradePlan(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("upgrade plan", flag.ContinueOnError)
	var u upgradeFlags
	u.register(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep, err := makePlan(context.Background(), u)
	if err != nil {
		return err
	}
	if u.asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		printPlan(w, rep)
	}
	if !rep.Ready {
		return errors.New("the upgrade is not ready")
	}
	return nil
}

var backupCreatedRe = regexp.MustCompile(`backup created: (\S+)`)

func upgradeApply(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("upgrade apply", flag.ContinueOnError)
	var u upgradeFlags
	u.register(fs)
	backupCmd := fs.String("backup-cmd", envOr("DSSONE_BACKUP_CMD", "dssone-server -backup"),
		"command that takes the pre-upgrade backup with the server's own backup and prints `backup created: <id>`")
	existingBackup := fs.String("existing-backup", "", "use a backup already taken (its id) instead of taking one")
	composeFile := fs.String("compose-file", "", "after migrating, `docker compose -f <file> up -d` with DSSONE_VERSION=-to-version")
	fromVersion := fs.String("from-version", "", "the image tag running now, recorded so rollback can start it again")
	toVersion := fs.String("to-version", version, "the image tag to start")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	rep, err := makePlan(ctx, u)
	if err != nil {
		return err
	}
	printPlan(w, rep)
	if !rep.Ready {
		return errors.New("refusing to upgrade: " + rep.Reason)
	}
	if err := os.MkdirAll(u.stateDir, 0o700); err != nil {
		return fmt.Errorf("state dir: %w", err)
	}

	rec := upgradeRecord{
		ID: time.Now().UTC().Format("20060102T150405Z"), StartedAt: time.Now().UTC(),
		FromVersion: *fromVersion, ToVersion: *toVersion,
		FromMigration: rep.Plan.LastApplied, ToMigration: rep.Plan.Latest,
		Applied: rep.Plan.Pending, BackupCommand: *backupCmd, ComposeFile: *composeFile,
	}

	// 1. The pre-upgrade backup. Not optional: it is the rollback.
	switch {
	case *existingBackup != "":
		rec.BackupID = *existingBackup
		rec.BackupCommand = "(existing backup)"
	default:
		fmt.Fprintf(w, "\ntaking the pre-upgrade backup: %s\n", *backupCmd)
		var out strings.Builder
		if err := runShell(ctx, *backupCmd, nil, io.MultiWriter(w, &out)); err != nil {
			return fmt.Errorf("pre-upgrade backup failed, nothing was changed: %w", err)
		}
		m := backupCreatedRe.FindStringSubmatch(out.String())
		if m == nil {
			return errors.New("the backup command did not print `backup created: <id>`; nothing was changed")
		}
		rec.BackupID = m[1]
	}
	if u.backupDir != "" {
		rec.BackupPath = filepath.Join(u.backupDir, rec.BackupID+".sql.enc")
	}
	rec.RollbackRunbook = rollbackRunbook(rec)
	rec.State = "backed_up"
	if err := writeRecord(u.stateDir, rec); err != nil {
		return err
	}

	// 2. Migrate.
	rec.State = "migrating"
	_ = writeRecord(u.stateDir, rec)
	conn, err := connectMigrate(ctx, u.databaseURL)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.Close(context.WithoutCancel(ctx))
	if err := store.ApplyMigrations(ctx, conn); err != nil {
		rec.State, rec.Error = "failed", err.Error()
		_ = writeRecord(u.stateDir, rec)
		return fmt.Errorf("migration failed; roll back with `dssonectl upgrade rollback -record %s`: %w",
			recordPath(u.stateDir, rec.ID), err)
	}

	// 3. Start the new image, when asked.
	if *composeFile != "" {
		line := fmt.Sprintf("docker compose -f %s up -d", shellQuote(*composeFile))
		fmt.Fprintf(w, "starting %s: %s\n", *toVersion, line)
		if err := runShell(ctx, line, []string{"DSSONE_VERSION=" + *toVersion}, w); err != nil {
			rec.State, rec.Error = "failed", "compose up: "+err.Error()
			_ = writeRecord(u.stateDir, rec)
			return fmt.Errorf("the database is migrated but the new image did not start: %w", err)
		}
	}
	rec.State, rec.FinishedAt = "applied", time.Now().UTC()
	if err := writeRecord(u.stateDir, rec); err != nil {
		return err
	}
	fmt.Fprintf(w, "\nupgraded: %d migrations applied, backup %s, record %s\n",
		len(rec.Applied), rec.BackupID, recordPath(u.stateDir, rec.ID))
	return nil
}

// rollbackRunbook is the restore, step by step, with this upgrade's values.
func rollbackRunbook(rec upgradeRecord) []string {
	compose := "docker compose -f " + orDefault(rec.ComposeFile, "deploy/production/docker-compose.yml")
	backup := orDefault(rec.BackupPath, "$DLP_BACKUP_DIR/"+rec.BackupID+".sql.enc")
	return []string{
		"1. Stop the console and ingest so nothing writes during the restore: " + compose + " stop server",
		"2. Recreate the database empty (roles are cluster-wide and stay): " +
			"psql \"$DLP_ADMIN_DATABASE_URL\" -c 'drop database dlp' -c 'create database dlp owner dlp_migrate'",
		"3. Restore the pre-upgrade backup with the server's own verified restore: dssone-server -backup-restore " + backup,
		"4. Start the previous release: DSSONE_VERSION=" + orDefault(rec.FromVersion, "<previous tag>") + " " + compose + " up -d",
		"5. Check: dssonectl upgrade plan shows the database at " + orDefault(rec.FromMigration, "the previous migration") + " and /readyz answers.",
	}
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func upgradeRollback(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("upgrade rollback", flag.ContinueOnError)
	var u upgradeFlags
	u.register(fs)
	recordFile := fs.String("record", "", "the upgrade record to roll back (default: the newest in -state-dir)")
	execute := fs.Bool("execute", false, "run the steps instead of printing them")
	stopCmd := fs.String("stop-cmd", "", "command that stops the server (default: compose stop server, with the record's compose file)")
	recreateCmd := fs.String("recreate-cmd", os.Getenv("DSSONE_RECREATE_DB_CMD"),
		"command that drops and recreates the empty database; required with -execute")
	restoreCmd := fs.String("restore-cmd", "dssone-server -backup-restore", "the server's restore command; the backup path is appended")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := *recordFile
	if path == "" {
		var err error
		if path, err = newestRecord(u.stateDir); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var rec upgradeRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if rec.State == "rolled_back" {
		return fmt.Errorf("%s was already rolled back", path)
	}
	fmt.Fprintf(w, "rolling back upgrade %s (%s -> %s), backup %s\n\n", rec.ID,
		orDefault(rec.FromVersion, rec.FromMigration), rec.ToVersion, rec.BackupID)
	for _, s := range rollbackRunbook(rec) {
		fmt.Fprintln(w, s)
	}
	if !*execute {
		fmt.Fprintln(w, "\nNothing was run. Re-run with -execute -recreate-cmd '<command>' to run steps 1-4.")
		return nil
	}
	if *recreateCmd == "" {
		return errors.New("-execute needs -recreate-cmd: dropping the database is not something to guess at")
	}
	backup := rec.BackupPath
	if backup == "" {
		if u.backupDir == "" {
			return errors.New("the record has no backup path; set -backup-dir")
		}
		backup = filepath.Join(u.backupDir, rec.BackupID+".sql.enc")
	}
	compose := ""
	if rec.ComposeFile != "" {
		compose = "docker compose -f " + shellQuote(rec.ComposeFile)
	}
	stop := *stopCmd
	if stop == "" && compose != "" {
		stop = compose + " stop server"
	}
	ctx := context.Background()
	steps := []struct {
		what, line string
		env        []string
	}{
		{"stop", stop, nil},
		{"recreate", *recreateCmd, nil},
		{"restore", *restoreCmd + " " + shellQuote(backup), nil},
	}
	if compose != "" && rec.FromVersion != "" {
		steps = append(steps, struct {
			what, line string
			env        []string
		}{"start previous", compose + " up -d", []string{"DSSONE_VERSION=" + rec.FromVersion}})
	}
	for _, s := range steps {
		if s.line == "" {
			fmt.Fprintf(w, "skip %s: no command\n", s.what)
			continue
		}
		fmt.Fprintf(w, "%s: %s\n", s.what, s.line)
		if err := runShell(ctx, s.line, s.env, w); err != nil {
			return fmt.Errorf("rollback stopped at %s: %w", s.what, err)
		}
	}
	rec.State, rec.FinishedAt = "rolled_back", time.Now().UTC()
	if err := writeRecordAt(path, rec); err != nil {
		return err
	}
	fmt.Fprintln(w, "rolled back")
	return nil
}

func recordPath(dir, id string) string { return filepath.Join(dir, "upgrade-"+id+".json") }

func writeRecord(dir string, rec upgradeRecord) error {
	return writeRecordAt(recordPath(dir, rec.ID), rec)
}

func writeRecordAt(path string, rec upgradeRecord) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func newestRecord(dir string) (string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "upgrade-*.json"))
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("no upgrade records in %s; pass -record", dir)
	}
	sort.Strings(matches)
	return matches[len(matches)-1], nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
