package agent

import (
	"bufio"
	"context"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// Infrastructure inventory (PRD 7.10, 7.11, 7.14, 7.15): which database
// engines, web servers and middleware, CPU microcode revision and
// hypervisor this server runs, with versions. The server maps them to vendor
// security releases (internal/server/infrapatch) and drives patching through
// approved, windowed changes; the agent only reports here.
//
// Every reader is local and read-only: a "--version" style flag, a release
// file, /proc/cpuinfo, or (on Windows) the registry. Nothing connects to a
// database or asks for credentials, so the role of a database (primary or
// replica) is not inventory: the operator declares it on the cluster, and
// the pre-check script of a change confirms it before anything is touched.
// A tool that is absent or fails adds nothing rather than failing the
// inventory.

// Inventory kinds.
const (
	kindInfraDB    = "infra_db"   // ID: engine; Name: binary or instance; Version: engine version
	kindInfraWeb   = "infra_web"  // ID: product; Name: binary or path; Version
	kindMicrocode  = "microcode"  // ID: CPU signature vendor-family-model-stepping; Version: loaded revision; Name: model name
	kindHypervisor = "hypervisor" // ID: proxmox-ve | hyper-v; Version
)

// infraEnv is what the readers need from the host; tests replace all of it.
type infraEnv struct {
	run      nativeRunner
	readFile func(string) ([]byte, error)
	glob     func(string) ([]string, error)
}

var (
	pgVersionRe     = regexp.MustCompile(`\(PostgreSQL\)\s+(\d+(?:\.\d+)*)`)
	mysqlVersionRe  = regexp.MustCompile(`Ver\s+(\d+\.\d+\.\d+)(\S*)`)
	mongoVersionRe  = regexp.MustCompile(`db version v(\d+\.\d+\.\d+)`)
	redisVersionRe  = regexp.MustCompile(`v=(\d+\.\d+\.\d+)`)
	nginxVersionRe  = regexp.MustCompile(`nginx/(\d+\.\d+\.\d+)`)
	httpdVersionRe  = regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`)
	haproxyVerRe    = regexp.MustCompile(`(?i)HA-?Proxy version (\d+\.\d+\.\d+)`)
	envoyVersionRe  = regexp.MustCompile(`version: [0-9a-f]+/(\d+\.\d+\.\d+)`)
	tomcatNotesRe   = regexp.MustCompile(`Apache Tomcat Version (\d+\.\d+\.\d+)`)
	kafkaJarRe      = regexp.MustCompile(`kafka_[\d.]+-(\d+\.\d+\.\d+)\.jar$`)
	rabbitVersionRe = regexp.MustCompile(`^(\d+\.\d+\.\d+)`)
	pveVersionRe    = regexp.MustCompile(`pve-manager/(\d+\.\d+(?:\.\d+)?)`)
)

// firstMatch is the first submatch of re in out, or "".
func firstMatch(re *regexp.Regexp, out []byte) string {
	if m := re.FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return ""
}

// parseMySQLVersion reads `mysqld --version` / `mariadbd --version`:
//
//	/usr/sbin/mysqld  Ver 8.0.36-0ubuntu0.22.04.1 for Linux on x86_64 ((Ubuntu))
//	/usr/sbin/mariadbd  Ver 10.11.6-MariaDB-0+deb12u1 for debian-linux-gnu
//
// MariaDB names itself in the version suffix; the binary name alone is not
// enough (Debian ships a mysqld symlink to mariadbd).
func parseMySQLVersion(out []byte) (engine, version string) {
	m := mysqlVersionRe.FindSubmatch(out)
	if m == nil {
		return "", ""
	}
	if strings.Contains(strings.ToLower(string(m[2])), "mariadb") || strings.Contains(string(out), "MariaDB") {
		return "mariadb", string(m[1])
	}
	return "mysql", string(m[1])
}

// postgresBinaries are the server binaries to ask: the one on PATH and the
// versioned ones Debian/Ubuntu and the PGDG RPMs install off PATH.
func postgresBinaries(env infraEnv) []string {
	var out []string
	if env.run.LookPath("postgres") == nil {
		out = append(out, "postgres")
	}
	for _, pat := range []string{"/usr/lib/postgresql/*/bin/postgres", "/usr/pgsql-*/bin/postgres"} {
		if m, err := env.glob(pat); err == nil {
			out = append(out, m...)
		}
	}
	return out
}

// toolVersion runs `bin args...` and returns the first submatch of re in
// its output.
func toolVersion(ctx context.Context, env infraEnv, re *regexp.Regexp, bin string, args ...string) string {
	if !isAbsPath(bin) && env.run.LookPath(bin) != nil {
		return ""
	}
	return firstMatch(re, readTool2(ctx, env.run, bin, args...))
}

// readTool2 is readTool for a binary that may be an absolute path (from a
// glob): LookPath is not asked about it again.
func readTool2(ctx context.Context, r nativeRunner, name string, args ...string) []byte {
	if !isAbsPath(name) {
		return readTool(ctx, r, name, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, localInventoryTimeout)
	defer cancel()
	out, _, _ := r.Run(ctx, nil, name, args...)
	return out
}

// linuxDatabaseItems detects PostgreSQL, MySQL/MariaDB, MongoDB, Redis and
// SQL Server on Linux.
func linuxDatabaseItems(ctx context.Context, env infraEnv) []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	seen := map[string]bool{}
	add := func(engine, name, version string) {
		if version == "" || seen[engine+"|"+version] {
			return
		}
		seen[engine+"|"+version] = true
		items = append(items, patchtypes.InventoryItem{Kind: kindInfraDB, ID: engine, Name: name, Version: version})
	}
	for _, bin := range postgresBinaries(env) {
		add("postgresql", bin, firstMatch(pgVersionRe, readTool2(ctx, env.run, bin, "--version")))
	}
	for _, bin := range []string{"mariadbd", "mysqld"} {
		if env.run.LookPath(bin) != nil {
			continue
		}
		engine, v := parseMySQLVersion(readTool(ctx, env.run, bin, "--version"))
		add(engine, bin, v)
	}
	add("mongodb", "mongod", toolVersion(ctx, env, mongoVersionRe, "mongod", "--version"))
	add("redis", "redis-server", toolVersion(ctx, env, redisVersionRe, "redis-server", "--version"))
	// SQL Server on Linux: the version is the mssql-server package's, which
	// the package inventory already carries; the server maps it. Nothing to
	// run here.
	return items
}

// linuxWebItems detects Nginx, Apache httpd, HAProxy, Envoy, Tomcat, Kafka
// and RabbitMQ.
func linuxWebItems(ctx context.Context, env infraEnv) []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	add := func(product, name, version string) {
		if version != "" {
			items = append(items, patchtypes.InventoryItem{Kind: kindInfraWeb, ID: product, Name: name, Version: version})
		}
	}
	// nginx -v and httpd -v write to stderr; the runner merges both.
	add("nginx", "nginx", toolVersion(ctx, env, nginxVersionRe, "nginx", "-v"))
	for _, bin := range []string{"apache2", "httpd"} {
		if v := toolVersion(ctx, env, httpdVersionRe, bin, "-v"); v != "" {
			add("httpd", bin, v)
			break
		}
	}
	add("haproxy", "haproxy", toolVersion(ctx, env, haproxyVerRe, "haproxy", "-v"))
	add("envoy", "envoy", toolVersion(ctx, env, envoyVersionRe, "envoy", "--version"))
	// Tomcat and Kafka are usually unpacked tarballs, so read the release
	// notes and the jar name rather than starting a JVM.
	for _, pat := range []string{"/opt/tomcat*/RELEASE-NOTES", "/usr/share/tomcat*/RELEASE-NOTES", "/opt/apache-tomcat*/RELEASE-NOTES"} {
		files, _ := env.glob(pat)
		for _, f := range files {
			if b, err := env.readFile(f); err == nil {
				add("tomcat", filepath.Dir(f), firstMatch(tomcatNotesRe, b))
			}
		}
	}
	for _, pat := range []string{"/opt/kafka*/libs/kafka_*.jar", "/usr/share/kafka/libs/kafka_*.jar"} {
		jars, _ := env.glob(pat)
		for _, j := range jars {
			if m := kafkaJarRe.FindStringSubmatch(filepath.Base(j)); m != nil {
				add("kafka", filepath.Dir(filepath.Dir(j)), m[1])
			}
		}
	}
	// RabbitMQ: `rabbitmqctl version` reads only the local node's files
	// (no broker connection), but needs the Erlang cookie, so it may fail
	// for a non-root agent; the package inventory is the fallback.
	add("rabbitmq", "rabbitmqctl", firstMatch(rabbitVersionRe, []byte(strings.TrimSpace(string(readTool(ctx, env.run, "rabbitmqctl", "version"))))))
	return items
}

// parseCPUInfo reads /proc/cpuinfo into one microcode item per distinct CPU
// signature (a mixed-stepping machine reports each). The signature is
// vendor-family-model-stepping in decimal, as /proc/cpuinfo prints them;
// the revision is the "microcode" field (hex, the loaded revision).
func parseCPUInfo(b []byte) []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	seen := map[string]bool{}
	cur := map[string]string{}
	flush := func() {
		if cur["microcode"] == "" || cur["vendor_id"] == "" {
			cur = map[string]string{}
			return
		}
		sig := fmt.Sprintf("%s-%s-%s-%s", cur["vendor_id"], cur["cpu family"], cur["model"], cur["stepping"])
		rev := normaliseRevision(cur["microcode"])
		if !seen[sig+rev] {
			seen[sig+rev] = true
			items = append(items, patchtypes.InventoryItem{Kind: kindMicrocode, ID: sig, Name: cur["model name"], Version: rev})
		}
		cur = map[string]string{}
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		cur[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	flush()
	return items
}

// normaliseRevision writes a microcode revision as lower-case hex with a
// 0x prefix, whatever the source wrote ("0xB6", "b6", "182" from a decimal
// registry value is handled by the caller).
func normaliseRevision(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "0x")
	n, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return strings.TrimSpace(s)
	}
	return "0x" + strconv.FormatUint(n, 16)
}

// linuxInfraInventory is the Linux part: databases, web servers and
// middleware, microcode, and a Proxmox VE node.
func linuxInfraInventory(ctx context.Context, env infraEnv) []patchtypes.InventoryItem {
	var items []patchtypes.InventoryItem
	items = append(items, linuxDatabaseItems(ctx, env)...)
	items = append(items, linuxWebItems(ctx, env)...)
	if b, err := env.readFile("/proc/cpuinfo"); err == nil {
		items = append(items, parseCPUInfo(b)...)
	}
	if v := toolVersion(ctx, env, pveVersionRe, "pveversion"); v != "" {
		items = append(items, patchtypes.InventoryItem{Kind: kindHypervisor, ID: "proxmox-ve", Name: "pveversion", Version: v})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Kind < items[j].Kind })
	return items
}

// Windows helpers, here (untagged) so they are tested on every platform.

var winCPUIdentRe = regexp.MustCompile(`Family (\d+) Model (\d+) Stepping (\d+)`)

// windowsCPUSignature turns the registry's processor Identifier ("Intel64
// Family 6 Model 140 Stepping 1") and VendorIdentifier into the same
// signature Linux reports, so one advisory entry matches both.
func windowsCPUSignature(identifier, vendor string) string {
	m := winCPUIdentRe.FindStringSubmatch(identifier)
	if m == nil || strings.TrimSpace(vendor) == "" {
		return ""
	}
	return fmt.Sprintf("%s-%s-%s-%s", strings.TrimSpace(vendor), m[1], m[2], m[3])
}

// windowsUpdateRevision reads the "Update Revision" REG_BINARY value: eight
// bytes, little-endian, whose high 32 bits are the loaded microcode
// revision on Intel (AMD writes it in the low 32 bits and leaves the high
// ones zero).
func windowsUpdateRevision(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	lo := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
	hi := uint32(b[4]) | uint32(b[5])<<8 | uint32(b[6])<<16 | uint32(b[7])<<24
	rev := hi
	if rev == 0 {
		rev = lo
	}
	if rev == 0 {
		return ""
	}
	return "0x" + strconv.FormatUint(uint64(rev), 16)
}

// iisVersion is "major.minor" from InetStp's MajorVersion/MinorVersion, or
// "" when IIS is not installed.
func iisVersion(major, minor uint64) string {
	if major == 0 {
		return ""
	}
	return fmt.Sprintf("%d.%d", major, minor)
}

// isAbsPath reports whether p is an absolute path on the host this inventory
// reads. The Linux readers are handed slash paths (a glob of
// /usr/lib/postgresql/*/bin/postgres), so a leading slash counts everywhere;
// on Windows a drive path counts too.
func isAbsPath(p string) bool { return path.IsAbs(p) || filepath.IsAbs(p) }
