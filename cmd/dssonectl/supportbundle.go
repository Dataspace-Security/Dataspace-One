package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/supportbundle"
)

// dssonectl support-bundle (PRD 36, 46).
//
// Online (the default): asks the server for a consented support bundle with
// an owner's API key -- the same consent, redaction and audit as the
// console's button -- waits for it and saves the zip. -consent is required:
// running the command is not consent by itself.
//
// Offline (-offline): when the server is down and cannot build one, builds
// the same redacted archive on this host from the deployment's env file and
// `docker compose ps` / `logs`, with nothing sent anywhere.

func runSupportBundle(args []string) error {
	fs := flag.NewFlagSet("support-bundle", flag.ContinueOnError)
	server := fs.String("server", os.Getenv("DSSONE_URL"), "console URL, e.g. https://dss.bank.example (default $DSSONE_URL)")
	tokenFile := fs.String("token-file", os.Getenv("DSSONE_TOKEN_FILE"), "file holding an owner's API key")
	sections := fs.String("sections", "versions,health,migrations,queues,config,logs",
		"sections to include; config and logs exist only on a single-tenant deployment")
	consent := fs.Bool("consent", false, "I agree to produce this bundle (required)")
	reason := fs.String("reason", "", "the support ticket or reason, stored with the consent")
	out := fs.String("out", "", "where to write the zip (default dssone-support-<time>.zip)")
	offline := fs.Bool("offline", false, "build on this host without the server")
	envFile := fs.String("env-file", "deploy/production/.env", "offline: the deployment's env file (secrets are removed)")
	composeFile := fs.String("compose-file", "deploy/production/docker-compose.yml", "offline: the compose file for ps and logs")
	wait := fs.Duration("wait", 3*time.Minute, "how long to wait for the server to build it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*consent {
		return errors.New("a support bundle is produced only with consent: re-run with -consent after reading what each section holds (dssonectl support-bundle -h)")
	}
	if *out == "" {
		*out = "dssone-support-" + time.Now().UTC().Format("20060102-150405") + ".zip"
	}
	var list []string
	for _, s := range strings.Split(*sections, ",") {
		if s = strings.TrimSpace(s); s != "" {
			list = append(list, s)
		}
	}
	ctx := context.Background()
	if *offline {
		return offlineBundle(ctx, list, *envFile, *composeFile, *out, os.Stdout)
	}
	if *server == "" || *tokenFile == "" {
		return errors.New("set -server and -token-file (an owner's API key), or use -offline")
	}
	raw, err := os.ReadFile(*tokenFile) // #nosec G703 -- a path the operator typed on their own command line
	if err != nil {
		return err
	}
	c := &bundleClient{base: strings.TrimRight(*server, "/"), token: strings.TrimSpace(string(raw)), http: &http.Client{Timeout: time.Minute}}
	return c.fetch(ctx, list, *reason, *out, *wait, os.Stdout)
}

type bundleClient struct {
	base, token string
	http        *http.Client
	poll        time.Duration
}

func (c *bundleClient) do(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		// Safe to retry: the server stores the first answer for this key.
		req.Header.Set("Idempotency-Key", fmt.Sprintf("dssonectl-bundle-%d", time.Now().UnixNano()))
	}
	return c.http.Do(req)
}

func (c *bundleClient) fetch(ctx context.Context, sections []string, reason, out string, wait time.Duration, w io.Writer) error {
	resp, err := c.do(ctx, http.MethodPost, "/api/v1/support-bundles",
		map[string]any{"sections": sections, "consent": true, "reason": reason})
	if err != nil {
		return err
	}
	var created struct {
		ID    string `json:"id"`
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&created)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("the server refused the bundle (%d): %s", resp.StatusCode, created.Error)
	}
	fmt.Fprintf(w, "consent recorded, bundle %s is being built\n", created.ID)
	poll := c.poll
	if poll == 0 {
		poll = 2 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		resp, err := c.do(ctx, http.MethodGet, "/api/v1/support-bundles/"+created.ID, nil)
		if err != nil {
			return err
		}
		var st struct {
			State, Error string
			Redactions   int    `json:"redactions"`
			SHA256       string `json:"sha256"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st)
		resp.Body.Close()
		switch st.State {
		case "ready":
			return c.download(ctx, created.ID, st.SHA256, st.Redactions, out, w)
		case "failed":
			return fmt.Errorf("the server could not build the bundle: %s", st.Error)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the bundle was not ready after %s; download it later from the console", wait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

func (c *bundleClient) download(ctx context.Context, id, sha string, redactions int, out string, w io.Writer) error {
	resp, err := c.do(ctx, http.MethodGet, "/api/v1/support-bundles/"+id+"/download", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed (%d)", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); sha != "" && got != sha {
		return fmt.Errorf("the download's SHA-256 %s does not match the server's %s", got, sha)
	}
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(w, "saved %s (%d bytes, %d values redacted, sha256 %s)\nOpen it and check it before you send it to support.\n",
		out, len(raw), redactions, hex.EncodeToString(sum[:]))
	return nil
}

// offlineBundle builds the archive on this host. Versions come from this
// dssonectl and `docker compose images`; config from the env file; logs from
// `docker compose logs`. Everything goes through the same redactor.
func offlineBundle(ctx context.Context, sections []string, envFile, composeFile, out string, w io.Writer) error {
	in := supportbundle.Input{GeneratedAt: time.Now(), Tenant: "(offline, this host)", Sections: sections,
		Notes: []string{"Built offline by dssonectl on the deployment host, without the server."}}
	want := map[string]bool{}
	for _, s := range sections {
		want[s] = true
	}
	capture := func(line string) string {
		var b strings.Builder
		if err := runShell(ctx, line, nil, &b); err != nil {
			return fmt.Sprintf("(%s failed: %v)\n%s", line, err, b.String())
		}
		return b.String()
	}
	compose := "docker compose -f " + shellQuote(composeFile)
	if want[supportbundle.SectionVersions] {
		in.Versions = map[string]any{"dssonectl": version, "commit": commit, "images": capture(compose + " images")}
	}
	if want[supportbundle.SectionHealth] {
		in.Health = map[string]any{"compose_ps": capture(compose + " ps")}
	}
	if want[supportbundle.SectionConfig] {
		cfg, err := readEnvFile(envFile)
		if err != nil {
			in.Notes = append(in.Notes, "config: "+err.Error())
		}
		in.Config = cfg
	}
	if want[supportbundle.SectionLogs] {
		in.Logs = strings.Split(capture(compose+" logs --no-color --tail 2000"), "\n")
	}
	if want[supportbundle.SectionMigrations] || want[supportbundle.SectionQueues] {
		in.Notes = append(in.Notes, "migrations and queues need the database; run `dssonectl upgrade plan -dry-run=false` for the migration state.")
	}
	res, err := supportbundle.Build(in)
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, res.Archive, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(w, "saved %s (%d bytes, %d values redacted, sha256 %s)\nOpen it and check it before you send it to support.\n",
		out, len(res.Archive), res.Redactions, res.SHA256)
	return nil
}

func readEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return map[string]string{}, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out, sc.Err()
}
