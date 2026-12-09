package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
)

// Golden-image mode (PRD 32).
//
// `dssone-agent install <code> -golden-image` installs and starts the service
// on a template machine without enrolling it. What it would have enrolled
// with is left in the data directory, with the template's own machine id.
// Every copy made from the image boots with a machine id of its own, finds
// the pending enrolment, and enrols itself as a separate device on its first
// start. The template, booting again to be updated, recognises itself and
// stays unenrolled, so it never becomes a device whose identity every copy
// then carries.
//
// The enrolment code is in the image, as it is in any unattended install:
// give the image a token with enough uses for the pool, an expiry that covers
// its life, and the device group the copies belong in.

const goldenFile = "golden-enrollment.json"

// goldenRetry is how long a copy waits between enrolment attempts that fail
// (the control plane unreachable, the token used up). The service stays up
// throughout, so the service manager does not loop restarting it.
var goldenRetry = 10 * time.Minute

type goldenEnrollment struct {
	Server            string         `json:"server"`
	Token             string         `json:"token"`
	Insecure          bool           `json:"insecure,omitempty"`
	Proxy             string         `json:"proxy,omitempty"`
	TemplateMachineID string         `json:"template_machine_id"`
	Instance          goldenInstance `json:"instance,omitempty"`
	PreparedAt        time.Time      `json:"prepared_at"`
}

// goldenInstance is the instance flags the copies enrol with.
type goldenInstance struct {
	Kind          string `json:"kind,omitempty"`
	Pool          string `json:"pool,omitempty"`
	NonPersistent bool   `json:"non_persistent,omitempty"`
}

func goldenPath(dataDir string) string { return filepath.Join(dataDir, goldenFile) }

// prepareGoldenImage records the pending enrolment for the copies.
func prepareGoldenImage(dataDir, server, token string, insecure bool, proxy string, inst goldenInstance) error {
	if server == "" || token == "" {
		return errors.New("install: -golden-image needs an enrolment code, or -server and -token, for the copies to enrol with")
	}
	machineID, err := collectors.MachineID()
	if err != nil {
		return fmt.Errorf("install: read this template's machine id: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("install: create %s: %w", dataDir, err)
	}
	body, err := json.MarshalIndent(goldenEnrollment{
		Server: server, Token: token, Insecure: insecure, Proxy: proxy,
		TemplateMachineID: machineID, PreparedAt: time.Now().UTC(), Instance: inst,
	}, "", "  ")
	if err != nil {
		return err
	}
	tmp := goldenPath(dataDir) + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return fmt.Errorf("install: write the pending enrolment: %w", err)
	}
	return os.Rename(tmp, goldenPath(dataDir))
}

func loadGolden(dataDir string) (goldenEnrollment, bool) {
	body, err := os.ReadFile(goldenPath(dataDir))
	if err != nil {
		return goldenEnrollment{}, false
	}
	var g goldenEnrollment
	if json.Unmarshal(body, &g) != nil || g.Server == "" || g.Token == "" {
		return goldenEnrollment{}, false
	}
	return g, true
}

// enrollFromGoldenImage runs when the service starts without an identity but
// with a pending golden-image enrolment. On the template it waits, enrolled
// as nothing; on a copy it enrols, retrying until it succeeds, and removes the
// pending enrolment once the identity is written. It returns nil once this
// machine is enrolled, or the context's error when the service is stopped.
//
// ctx is the running service's: the template stays a started service while it
// waits, so the service manager neither fails it nor restarts it in a loop.
func enrollFromGoldenImage(ctx context.Context, dataDir string, g goldenEnrollment, log *slog.Logger) error {
	for {
		current, err := collectors.MachineID()
		switch {
		case err != nil:
			log.Warn("golden image: cannot read this machine's id; waiting", "err", err)
		case current == g.TemplateMachineID:
			log.Info("golden image template: not enrolling this machine; capture the image, and each copy enrols itself on its first start",
				"prepared_at", g.PreparedAt)
		default:
			err := runEnroll([]string{
				"-server", g.Server, "-token", g.Token, "-data-dir", dataDir,
				fmt.Sprintf("-insecure=%t", g.Insecure), "-proxy", g.Proxy,
				"-instance-kind", g.Instance.Kind, "-vdi-pool", g.Instance.Pool,
				fmt.Sprintf("-non-persistent=%t", g.Instance.NonPersistent),
				// A non-persistent desktop re-enrols every session; one
				// attempt then the loop's own retry, not a long hold at boot.
				"-retry-for", "2m",
			}, log)
			if err == nil {
				if rerr := os.Remove(goldenPath(dataDir)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					log.Warn("golden image: enrolled, but could not remove the pending enrolment", "err", rerr)
				}
				log.Info("golden image copy enrolled on its first start")
				return nil
			}
			log.Warn("golden image copy could not enrol yet; trying again", "err", err, "retry_in", goldenRetry)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(goldenRetry):
		}
	}
}
