// Package deploy holds no code. This test reads the deployment manifests beside
// it and checks them against the binary they are supposed to run.
//
// # Why this exists
//
// A compose file that sets DLP_DB_URL when the binary reads DLP_DATABASE_URL is
// wrong in a way nothing catches. It parses, it starts, and the server comes up
// with no database configuration and a message about a variable the operator did
// set -- in an air-gapped bank, three time zones away, during a change window.
// The same is true of a flag: `-metrics-address` is refused by Go's flag package
// with a usage dump and an exit code, which in compose is a container that
// restarts for ever.
//
// Neither mistake is catchable by running the manifest here, because there is no
// container runtime in this environment and there is certainly not a bank's. So
// the check is textual and structural: every DLP_ variable and every flag the
// manifests use has to exist in cmd/dssone-server, and the test fails the build if
// one drifts.
//
// It is the same technique as TestTheConsoleFilterOffersOnlyRealChannels, and for
// the same reason: two files that must agree, with nothing but discipline
// otherwise holding them together.
package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// manifests are every deployment file that configures the server.
var manifests = []string{
	"airgap/compose.yml",
	"docker-compose.yml",
	"production/docker-compose.yml",
	"ingest-host/docker-compose.yml",
}

// examples are opt-in compose OVERRIDES. They are deliberately not in
// manifests: an override cannot be parsed or rendered without the base file it
// extends, so the flag/env/digest checks above (which assume a whole manifest)
// do not apply to it. They have their own checks.
var examples = []string{
	"examples/compose.minio.yml",
}

// readManifests returns the manifests' contents, keyed by path.
func readManifests(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, name := range manifests {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		out[name] = string(raw)
	}
	return out
}

// serverSource is cmd/dssone-server, which is where both the flags and the
// environment variables are read.
func serverSource(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	entries, err := os.ReadDir(filepath.Join("..", "cmd", "dssone-server"))
	if err != nil {
		t.Fatalf("read cmd/dssone-server: %v", err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("..", "cmd", "dssone-server", e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		b.Write(raw)
	}
	return b.String()
}

var (
	// Flags as they appear in a compose command list: "-name" or "-name=value".
	manifestFlag = regexp.MustCompile(`"(-[a-z][a-z0-9-]*)(?:=[^"]*)?"`)
	// Flag declarations: flag.StringVar(&cfg.x, "name", ...
	declaredFlag = regexp.MustCompile(`flag\.\w+Var\([^,]+,\s*"([a-z][a-z0-9-]*)"`)

	// Variables the container is given: a YAML key under `environment:`.
	containerEnv = regexp.MustCompile(`(?m)^\s+(DLP_[A-Z0-9_]+):`)
	// Variables compose substitutes from .env before the container ever sees
	// them. These are not the binary's and must not be checked against it.
	composeVar = regexp.MustCompile(`\{(DLP_[A-Z0-9_]+)`)
	// os.Getenv("DLP_..."), and the prefixes the key-manager config builds from.
	sourceEnv = regexp.MustCompile(`"(DLP_[A-Z0-9_]*)"`)
)

// Every flag a manifest passes must be one the binary declares.
//
// An unknown flag is not a warning: Go's flag package prints usage and exits
// non-zero, so the container never starts and compose restarts it for ever.
func TestEveryFlagInAManifestExists(t *testing.T) {
	source := serverSource(t)

	declared := map[string]bool{}
	for _, m := range declaredFlag.FindAllStringSubmatch(source, -1) {
		declared[m[1]] = true
	}
	if len(declared) < 5 {
		t.Fatalf("only found %d declared flags; the pattern has stopped matching", len(declared))
	}

	for name, body := range readManifests(t) {
		for _, m := range manifestFlag.FindAllStringSubmatch(body, -1) {
			flag := strings.TrimPrefix(m[1], "-")
			if !declared[flag] {
				t.Errorf("%s passes -%s, which cmd/dssone-server does not declare; "+
					"the container would exit with a usage dump and restart for ever",
					name, flag)
			}
		}
	}
}

// Every DLP_ variable a manifest sets must be one the binary reads.
//
// The failure this prevents is quieter than a bad flag and therefore worse: the
// server starts, the variable is ignored, and the operator is looking at a
// configuration they can see in their own file and the product cannot.
func TestEveryEnvironmentVariableInAManifestIsRead(t *testing.T) {
	source := serverSource(t)

	read := map[string]bool{}
	for _, m := range sourceEnv.FindAllStringSubmatch(source, -1) {
		read[m[1]] = true
	}
	// The key-manager variables are built from a prefix and a suffix rather than
	// written out, so they are named here explicitly. Listing them is the point:
	// if the prefix scheme changes, this list is what fails.
	for _, v := range []string{
		"DLP_KMS_ADDR", "DLP_KMS_MOUNT", "DLP_KMS_KEY", "DLP_KMS_TOKEN",
		"DLP_KMS_TOKEN_FILE", "DLP_KMS_CA_CERT", "DLP_KMS_TIMEOUT",
		"DLP_KMS_NEXT_ADDR", "DLP_KMS_NEXT_KEY", "DLP_KMS_NEXT_TOKEN",
	} {
		read[v] = true
	}
	// secretFrom accepts a _FILE variant of anything it is given.
	for v := range read {
		read[v+"_FILE"] = true
	}

	if len(read) < 5 {
		t.Fatalf("only found %d variables; the pattern has stopped matching", len(read))
	}

	found := 0
	for name, body := range readManifests(t) {
		for _, m := range containerEnv.FindAllStringSubmatch(withoutComments(body), -1) {
			found++
			v := m[1]
			if !read[v] {
				t.Errorf("%s sets %s, which cmd/dssone-server never reads; the server would "+
					"start with that configuration silently ignored", name, v)
			}
		}
	}
	// A pattern that matches nothing makes this test pass for every manifest,
	// including a wrong one. Mutation testing caught exactly that: the expression
	// was anchored with ^ and no multiline flag, so it found none of them.
	if found < 3 {
		t.Fatalf("only matched %d variables across the manifests; the pattern has "+
			"stopped matching and this test proves nothing", found)
	}
}

// The air-gap manifest must not resolve a tag. A tag is a name that has to be
// looked up, and on the target network there is nowhere to look it up.
func TestTheAirgapManifestPinsEveryImageByDigest(t *testing.T) {
	body := readManifests(t)["airgap/compose.yml"]

	images := regexp.MustCompile(`(?m)^\s+image:\s*(\S+)`).FindAllStringSubmatch(body, -1)
	if len(images) == 0 {
		t.Fatal("no images found; the pattern has stopped matching")
	}
	for _, m := range images {
		if !strings.Contains(m[1], "@sha256:") {
			t.Errorf("image %q is not pinned by digest; an air-gapped host cannot "+
				"resolve a tag", m[1])
		}
	}
}

// And it must never try to pull. `pull_policy: never` turns a missing image into
// an error at start, which an operator sees, rather than a registry timeout,
// which looks like a hang.
func TestTheAirgapManifestNeverPulls(t *testing.T) {
	body := readManifests(t)["airgap/compose.yml"]

	clean := withoutComments(body)
	services := strings.Count(clean, "\n    image:")
	policies := strings.Count(clean, "pull_policy: never")
	if policies != services {
		t.Errorf("%d services have an image but only %d say pull_policy: never; "+
			"the others would reach for a registry that is not there", services, policies)
	}
}

// Secrets reach the container as files, not as environment variables.
//
// `docker inspect` prints a container's environment to anyone in the docker
// group, which in a bank is a team rather than a person. The key that opens
// every tenant CA does not belong there.
func TestSecretsAreMountedRatherThanPutInTheEnvironment(t *testing.T) {
	body := readManifests(t)["airgap/compose.yml"]

	// The KEK specifically: the variable that carries it inline must not appear.
	for _, forbidden := range []string{"DLP_CA_KEK:", "DLP_DEV_TOKEN"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("the air-gap manifest sets %s in the environment", forbidden)
		}
	}
	if !strings.Contains(body, "DLP_CA_KEK_FILE") {
		t.Error("the air-gap manifest does not mount the key encryption key as a file")
	}
}

// Metrics carry no authentication, so the manifest must not publish that port on
// every interface. This is the one mistake in a deployment file that hands an
// attacker the shape of the whole deployment for free.
func TestTheMetricsPortIsNotPublishedToEveryInterface(t *testing.T) {
	body := readManifests(t)["airgap/compose.yml"]

	for _, mapping := range portMappings(body) {
		if !strings.Contains(mapping, "9100") {
			continue
		}
		if !strings.HasPrefix(mapping, "127.0.0.1:") {
			t.Errorf("the metrics port is published as %q; it has no authentication "+
				"and must be bound to loopback", mapping)
		}
	}
}

// The optional ingest service must be scalable, so it may not publish a fixed
// host port: a second replica from `--scale ingest=N` would collide with the
// first. Ranges (or an unset host side) let each replica take the next free port.
func TestTheIngestServiceHasNoFixedHostPorts(t *testing.T) {
	body := readManifests(t)["airgap/compose.yml"]

	start := strings.Index(body, "\n  ingest:")
	if start < 0 {
		t.Fatal("airgap/compose.yml has no ingest service; this guard would pass vacuously")
	}
	block := body[start+1:]
	// The block ends at the next top-level service or the top-level secrets key.
	next := regexp.MustCompile(`(?m)^(  [a-z]|secrets:)`)
	if loc := next.FindStringIndex(block[len("  ingest:"):]); loc != nil {
		block = block[:len("  ingest:")+loc[0]]
	}

	mappings := portMappings(block)
	if len(mappings) == 0 {
		t.Fatal("the ingest service publishes no ports; this guard would pass vacuously")
	}
	for _, mapping := range mappings {
		parts := strings.Split(mapping, ":")
		if len(parts) < 2 {
			continue // container port only: compose picks an ephemeral host port
		}
		// Drop the container side; the host port is then the last remaining
		// part, with an optional leading ip.
		host := parts[len(parts)-2]
		if host == "" || strings.Contains(host, "-") {
			continue
		}
		t.Errorf("the ingest service publishes %q with a fixed host port; use a range "+
			"such as \"8444-8499:8443\" so `docker compose --profile ingest up -d "+
			"--scale ingest=N` can start every replica", mapping)
	}
}

// Migrations run as their own service, to completion, before the server starts.
//
// Two separate properties. The schema is owned by dlp_migrate, a role the
// long-running server deliberately does not have, so folding migration into
// startup would mean handing the server credentials it must not hold. And a
// server that starts against a half-migrated database fails in ways that look
// like anything but a missing migration.
func TestMigrationsRunToCompletionBeforeTheServer(t *testing.T) {
	body := readManifests(t)["airgap/compose.yml"]

	if !strings.Contains(body, "service_completed_successfully") {
		t.Error("the server does not wait for migrations to finish")
	}
	if !strings.Contains(body, "DLP_MIGRATE_DATABASE_URL") {
		t.Error("the migrate service does not use the migrate role")
	}
	// And the server must not be handed the migrate role.
	server := body[strings.Index(body, "  server:"):]
	if strings.Contains(server, "DLP_MIGRATE_DATABASE_URL") {
		t.Error("the server is given the schema-owning role; it must not be able to " +
			"alter the schema it is serving")
	}
}

// TestBootstrapScriptIsExecutable is what makes bootstrap.sh's own defensive
// choice not to `exec psql` matter rather than merely explain itself: if
// Postgres's docker-entrypoint-initdb.d ever sources this instead of running
// it as its own process, a plain psql call still returns control to the
// entrypoint afterward -- but only losing the executable bit gets the file
// into that state at all, and that is exactly the kind of thing a `cp`
// without `-p` loses silently. scripts/airgap-bundle.sh restores it with an
// explicit chmod after copying; this is what would catch that line being
// removed.
func TestBootstrapScriptIsExecutable(t *testing.T) {
	info, err := os.Stat("bootstrap.sh")
	if err != nil {
		t.Fatalf("stat bootstrap.sh: %v", err)
	}
	if info.Mode()&0o111 == 0 {
		t.Error("bootstrap.sh is not executable; Postgres's docker-entrypoint-initdb.d " +
			"would source it into the entrypoint's own shell instead of running it, " +
			"which is a difference this repository has no other way of catching")
	}
}

// TestBootstrapSQLIsNotDirectlyExecutableByPostgres: bootstrap.sql must be
// mounted somewhere Postgres's own init-script scanner will not also run
// unparameterised -- that scanner is a flat glob over
// /docker-entrypoint-initdb.d, not recursive, so a subdirectory is enough,
// but only as long as the mount actually names one. Mounting it back at the
// top level would not fail any other check here: the roles would simply get
// created by whichever of the two runs first, silently discarding the
// operator's own passwords in favour of the published default the moment
// bootstrap.sh's own -v flags lost the race.
func TestBootstrapSQLIsNotDirectlyExecutableByPostgres(t *testing.T) {
	body := readManifests(t)["airgap/compose.yml"]

	if !strings.Contains(body, "/docker-entrypoint-initdb.d/lib/bootstrap.sql") {
		t.Error("bootstrap.sql is not mounted inside a subdirectory of " +
			"/docker-entrypoint-initdb.d; Postgres's own init-script scanner would " +
			"run it directly, with none of bootstrap.sh's -v password overrides")
	}
	if strings.Contains(body, "/docker-entrypoint-initdb.d/bootstrap.sql") {
		t.Error("bootstrap.sql is also mounted directly under /docker-entrypoint-initdb.d")
	}
	if !strings.Contains(body, "/docker-entrypoint-initdb.d/10-bootstrap.sh") {
		t.Error("bootstrap.sh is not mounted as the init script Postgres actually runs")
	}
}

// Compose itself has to accept the file. This catches the ordinary YAML and
// schema mistakes that no amount of regular expressions will.
//
// Skipped when the docker CLI is not installed, because this is a check on the
// manifest rather than on the machine -- but it is not skipped in CI, where a
// manifest that does not parse must fail the build.
func TestComposeAcceptsTheManifests(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("docker is not installed: %v", err)
		}
		t.Skip("skipping: docker CLI not installed")
	}

	for _, name := range manifests {
		t.Run(name, func(t *testing.T) {
			// `config` renders and validates without contacting a daemon, which
			// is the only reason this can run at all in an environment with no
			// container runtime.
			cmd := exec.Command("docker", "compose", "-f", name, "config", "--quiet")
			// Every manifest's ${VAR:?} guards, as placeholders, so the test is
			// about structure rather than about a local .env file: the
			// air-gap-ish ones need the passwords and base URL, the production
			// one additionally its SMTP relay and the platform/status tokens.
			cmd.Env = append(os.Environ(),
				"DLP_MIGRATE_PASSWORD=x", "DLP_APP_PASSWORD=x",
				"DLP_SYSTEM_PASSWORD=x", "DLP_BASE_URL=https://dlp.example",
				"DLP_DATABASE_HOST=localhost", "DLP_DATABASE_HOSTS=localhost:5432,localhost:5433",
				"DLP_SMTP_HOST=smtp.example", "DLP_SMTP_FROM=noreply@example",
				"DLP_SMTP_USERNAME=u", "DLP_SMTP_PASSWORD=p",
				"DLP_PLATFORM_ADMIN_TOKEN=x", "DLP_STATUS_ADMIN_TOKEN=x",
				"DSSONE_IMAGE=dssone:test", "DLP_AGENT_URL=https://agents.example")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("compose rejected %s: %v\n%s", name, err, out)
			}
		})
	}
}

// The manifests must not name a service this codebase does not have.
//
// The roadmap line for this work asked for bundled MinIO, OpenSearch and NATS.
// OpenSearch, Elasticsearch, NATS, Redis and Kafka are referenced by no Go file:
// events are in PostgreSQL (plus the optional object-store log lake, ADR-0014),
// and there is no message bus. Shipping them would give a bank more services to
// patch, scan and get change-board approval for, in aid of components that do
// not exist -- and this test is what stops one being added back because a
// diagram said so.
//
// MinIO was on this list until the object store landed. It is now referenced by
// code (the internal/objstore S3 backend speaks to any S3-compatible service),
// but only as an opt-in: it is removed from this list deliberately, and
// TestMinioIsNeverInADefaultManifest keeps it out of every default manifest and
// behind a compose profile in the one example that mentions it.
func TestNoManifestBundlesAServiceNothingUses(t *testing.T) {
	unused := []string{"opensearch", "elasticsearch", "nats", "redis", "kafka"}

	for name, body := range readManifests(t) {
		lower := strings.ToLower(body)
		for _, svc := range unused {
			// In a comment explaining its absence is fine; as an image is not.
			for _, line := range strings.Split(lower, "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "image:") && strings.Contains(trimmed, svc) {
					t.Errorf("%s bundles %s, which no Go file in this repository "+
						"references", name, svc)
				}
			}
		}
	}
	// And the claim above stays true.
	if slices.Contains(unused, "postgres") {
		t.Fatal("postgres is not unused")
	}
}

// MinIO is an opt-in, never a default.
//
// The object store is a local directory unless the operator points it at an
// S3-compatible service, so no default manifest may start a MinIO. The one
// example that defines it must put every minio-image service behind the
// `objectstore` compose profile, which is what makes a plain `docker compose up`
// unable to start it even with the override file listed.
func TestMinioIsNeverInADefaultManifest(t *testing.T) {
	imageLine := regexp.MustCompile(`(?m)^\s+image:\s*(\S+)`)

	// Every default manifest: all three in `manifests` now (the production
	// one joined the air-gap and local ones when deploy_test started parsing
	// it, so its flags, env and images are mechanically checked there too).
	for _, name := range manifests {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, m := range imageLine.FindAllStringSubmatch(withoutComments(string(raw)), -1) {
			if strings.Contains(strings.ToLower(m[1]), "minio") {
				t.Errorf("%s has a minio image (%s); MinIO is opt-in via "+
					"examples/compose.minio.yml only", name, m[1])
			}
		}
	}

	// Every minio-image service in the examples must declare the objectstore
	// profile. Services are the two-space-indented keys under `services:`.
	serviceKey := regexp.MustCompile(`^  ([a-z][a-z0-9_-]*):\s*$`)
	profiles := regexp.MustCompile(`^\s+profiles:\s*\[(.*)\]`)
	sawMinio := false
	for _, name := range examples {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var (
			inServices bool
			service    string
			minio      = map[string]bool{}
			gated      = map[string]bool{}
		)
		for _, line := range strings.Split(withoutComments(string(raw)), "\n") {
			line = strings.TrimRight(line, "\r")
			if line != "" && !strings.HasPrefix(line, " ") {
				inServices = strings.HasPrefix(line, "services:")
				service = ""
				continue
			}
			if !inServices {
				continue
			}
			if m := serviceKey.FindStringSubmatch(line); m != nil {
				service = m[1]
				continue
			}
			if service == "" {
				continue
			}
			if m := imageLine.FindStringSubmatch(line); m != nil &&
				strings.Contains(strings.ToLower(m[1]), "minio") {
				minio[service] = true
			}
			if m := profiles.FindStringSubmatch(line); m != nil {
				for _, p := range strings.Split(m[1], ",") {
					if strings.TrimSpace(p) == "objectstore" {
						gated[service] = true
					}
				}
			}
		}
		for svc := range minio {
			sawMinio = true
			if !gated[svc] {
				t.Errorf("%s: service %s uses a minio image but does not declare "+
					"profiles: [objectstore]; a plain `docker compose up` could start it",
					name, svc)
			}
		}
	}
	if !sawMinio {
		t.Fatal("no minio service found in the examples; this guard would pass vacuously")
	}
}

// withoutComments drops whole-line comments.
//
// Necessary because the manifests explain themselves at length, and prose that
// mentions DLP_KMS_* or pull_policy is not configuration. An early version of
// this file matched inside comments and reported four `pull_policy: never` lines
// for three services.
func withoutComments(body string) string {
	var b strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

// portMappings returns the published mappings, which are the `- "..."` entries
// under a `ports:` key. Distinguished from a command's flags, which are `- "-x"`
// entries and look similar enough to have fooled the first version of this test
// into reading `-metrics-addr=0.0.0.0:9100` as a published port.
func portMappings(body string) []string {
	var out []string
	inPorts := false
	for _, line := range strings.Split(withoutComments(body), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "ports:":
			inPorts = true
		case inPorts && strings.HasPrefix(trimmed, `- "`):
			out = append(out, strings.Trim(trimmed[2:], `"`))
		case trimmed != "" && !strings.HasPrefix(trimmed, "-"):
			inPorts = false
		}
	}
	return out
}

// Every variable compose substitutes must be documented in .env.example.
//
// These are the ones an operator has to supply, and compose's `:?` guard turns a
// missing one into a refusal to start -- which is the right behaviour and a
// miserable way to discover that a variable exists. The example file is the list,
// and a variable added to the manifest without being added there is a variable
// nobody knows to set.
func TestEveryComposeVariableIsDocumented(t *testing.T) {
	body := withoutComments(readManifests(t)["airgap/compose.yml"])

	example, err := os.ReadFile("airgap/.env.example")
	if err != nil {
		t.Fatalf("read .env.example: %v", err)
	}

	seen := map[string]bool{}
	for _, m := range composeVar.FindAllStringSubmatch(body, -1) {
		if seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		if !strings.Contains(string(example), m[1]+"=") {
			t.Errorf("compose.yml substitutes %s but .env.example does not list it; "+
				"an operator finds out when the stack refuses to start", m[1])
		}
	}
	if len(seen) == 0 {
		t.Fatal("no substituted variables found; the pattern has stopped matching")
	}

	// And the reverse: a documented variable nothing uses is a line an operator
	// fills in for no reason and then wonders about.
	for _, line := range strings.Split(string(example), "\n") {
		name, _, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(name, "#") || name == "" {
			continue
		}
		if !seen[name] {
			t.Errorf(".env.example documents %s, which compose.yml does not use", name)
		}
	}
}
