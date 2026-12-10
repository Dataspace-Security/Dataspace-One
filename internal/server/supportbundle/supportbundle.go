// Package supportbundle builds the diagnostic archive a customer chooses to
// send to the vendor's support team (PRD 36, 46).
//
// # What makes it safe to send
//
//   - Consent. Nothing here runs on its own. An owner asks for a bundle,
//     sees the list of sections and what each contains, ticks the ones to
//     include and confirms; the consent, its wording and its sections are
//     stored with the bundle and written to the audit log (the API layer).
//   - Redaction. Every byte that goes into the archive passes through Redact
//     first: secrets by variable name and by shape (passwords in URLs, bearer
//     tokens, private keys, cloud access keys, JWTs, our own token prefixes),
//     and email addresses, which are personal data the support team does not
//     need. The count of redactions is recorded, and the archive carries a
//     REDACTIONS.txt saying what was removed and why, so the customer can
//     check before sending.
//   - Scope. On the shared service a tenant's bundle holds only that
//     tenant's view: versions, its own health and queues, the migration
//     state. The deployment's configuration and logs mention other tenants
//     and are included only on a single-tenant (private) deployment, where
//     the owner is the operator.
//
// The archive is a zip of text and JSON files, readable with any tool, so
// the customer can open it and read exactly what they are about to send.
package supportbundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Section names. Stable: the API, the console and the audit log use them.
const (
	SectionVersions   = "versions"
	SectionHealth     = "health"
	SectionMigrations = "migrations"
	SectionQueues     = "queues"
	SectionConfig     = "config"
	SectionLogs       = "logs"
)

// SectionInfo describes a section for the consent screen.
type SectionInfo struct {
	Name     string `json:"name"`
	Title    string `json:"title"`
	Contains string `json:"contains"`
	// PrivateOnly sections exist only on a single-tenant deployment.
	PrivateOnly bool `json:"private_only"`
}

// Sections lists every section in display order.
func Sections() []SectionInfo {
	return []SectionInfo{
		{SectionVersions, "Versions", "Server version and build, Go version, operating system, the agent versions your devices run and how many run each.", false},
		{SectionHealth, "Health", "Readiness checks, the licence state, and the state of each outbound integration's circuit breaker (SIEM, ticketing, connectors, key manager).", false},
		{SectionMigrations, "Database migrations", "Which schema migrations are applied and which are pending. No table contents.", false},
		{SectionQueues, "Queue depths", "How many background jobs and patch installs are waiting, running or failed, by kind. No job contents.", false},
		{SectionConfig, "Configuration", "The server's DLP_* settings and command-line options, with every secret and address credential removed.", true},
		{SectionLogs, "Recent logs", "The server's last 2,000 log lines, with secrets and email addresses removed.", true},
	}
}

// ValidSection reports whether name is a section.
func ValidSection(name string) bool {
	for _, s := range Sections() {
		if s.Name == name {
			return true
		}
	}
	return false
}

// ConsentText is the statement the owner agrees to. Stored verbatim with the
// bundle so the record shows what was agreed, not what the console says now.
const ConsentText = "I agree to produce a support bundle containing the selected sections. " +
	"Secrets and email addresses are removed before it is stored. It stays in this workspace " +
	"for 7 days and is sent to the vendor only if I download it and send it myself."

// secretName matches the name of a variable or field whose value is a
// secret: the whole value goes, whatever it looks like.
var secretName = regexp.MustCompile(`(?i)(pass(word|phrase)?|secret|token|private|credential|api[_-]?key|access[_-]?key|kek|_key$|_key_pem$|_pem$|cookie|authorization|session|dsn|database_url|signing)`)

type pattern struct {
	re   *regexp.Regexp
	repl string
	why  string
}

// patterns find secrets by shape in free text. Order matters: the PEM block
// goes before anything that could match inside it.
var patterns = []pattern{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), "[REDACTED PRIVATE KEY]", "private keys"},
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`), "${1}[REDACTED]@", "credentials in URLs"},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "$1 [REDACTED]", "authorization headers"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "[REDACTED JWT]", "JSON web tokens"},
	{regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`), "[REDACTED AWS KEY ID]", "cloud access keys"},
	{regexp.MustCompile(`\b(dss_[a-z]+_|dsssa_|dlp_[a-z]+_)[A-Za-z0-9_-]{12,}\b`), "[REDACTED TOKEN]", "DSS One tokens"},
	{regexp.MustCompile(`(?i)("?(?:[a-z0-9_]*(?:pass(?:word|phrase)?|secret|token|api_?key|private_?key|credential|cookie|authorization)[a-z0-9_]*)"?\s*[:=]\s*)("[^"]*"|[^\s,;}&]+)`), `$1"[REDACTED]"`, "secret fields"},
	{regexp.MustCompile(`(?i)\b(password|pwd|sslpassword)=[^\s&]+`), "$1=[REDACTED]", "passwords in connection strings"},
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), "[email]", "email addresses"},
}

// Redactor counts what it removes.
type Redactor struct {
	Count int
	Kinds map[string]int
}

// NewRedactor returns an empty redactor.
func NewRedactor() *Redactor { return &Redactor{Kinds: map[string]int{}} }

// Text redacts free text.
func (r *Redactor) Text(s string) string {
	for _, p := range patterns {
		n := len(p.re.FindAllStringIndex(s, -1))
		if n == 0 {
			continue
		}
		s = p.re.ReplaceAllString(s, p.repl)
		r.Count += n
		r.Kinds[p.why] += n
	}
	return s
}

// Setting redacts one named setting: the whole value when the name says it
// is a secret, otherwise the value as free text. An empty value stays empty,
// so the bundle still shows which settings are unset.
func (r *Redactor) Setting(name, value string) string {
	if value == "" {
		return ""
	}
	if secretName.MatchString(name) {
		r.Count++
		r.Kinds["secret settings"]++
		return "[REDACTED, set]"
	}
	return r.Text(value)
}

// RedactArgs removes the values of secret command-line flags, in both the
// "-flag=value" and the "-flag value" forms. The second form is invisible to
// the free-text patterns: nothing in "value" says it is a secret.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	for i := 0; i < len(out); i++ {
		a := out[i]
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, _, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !secretName.MatchString(name) {
			continue
		}
		if hasValue {
			out[i] = a[:strings.Index(a, "=")+1] + "[REDACTED]"
		} else if i+1 < len(out) && !strings.HasPrefix(out[i+1], "-") {
			out[i+1] = "[REDACTED]"
			i++
		}
	}
	return out
}

// Input is what the API layer collected for each consented section. A nil
// field for a consented section is written as "not available".
type Input struct {
	GeneratedAt time.Time
	Tenant      string // slug
	Sections    []string
	Versions    any
	Health      any
	Migrations  any
	Queues      any
	Config      map[string]string
	Logs        []string
	// Notes are lines for README.txt: what was left out and why.
	Notes []string
}

// Result is the built archive.
type Result struct {
	Archive    []byte
	SHA256     string
	Redactions int
}

// Build writes the archive. Only consented sections are written, and every
// file passes through the redactor.
func Build(in Input) (Result, error) {
	red := NewRedactor()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name, body string) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: in.GeneratedAt})
		if err != nil {
			return err
		}
		_, err = w.Write([]byte(body))
		return err
	}
	writeJSON := func(name string, v any) error {
		if v == nil {
			return write(name, `{"available": false}`+"\n")
		}
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return write(name, red.Text(string(raw))+"\n")
	}

	consented := map[string]bool{}
	for _, s := range in.Sections {
		consented[s] = true
	}
	var files []string
	for _, s := range Sections() {
		if !consented[s.Name] {
			continue
		}
		var err error
		switch s.Name {
		case SectionVersions:
			err = writeJSON("versions.json", in.Versions)
		case SectionHealth:
			err = writeJSON("health.json", in.Health)
		case SectionMigrations:
			err = writeJSON("migrations.json", in.Migrations)
		case SectionQueues:
			err = writeJSON("queues.json", in.Queues)
		case SectionConfig:
			keys := make([]string, 0, len(in.Config))
			for k := range in.Config {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&b, "%s=%s\n", k, red.Setting(k, in.Config[k]))
			}
			err = write("config.env", b.String())
		case SectionLogs:
			var b strings.Builder
			for _, l := range in.Logs {
				b.WriteString(red.Text(l))
				b.WriteByte('\n')
			}
			err = write("logs.jsonl", b.String())
		}
		if err != nil {
			return Result{}, err
		}
		files = append(files, s.Name)
	}

	var readme strings.Builder
	fmt.Fprintf(&readme, "DSS One support bundle\nworkspace: %s\ngenerated: %s\nsections: %s\n\n",
		in.Tenant, in.GeneratedAt.UTC().Format(time.RFC3339), strings.Join(files, ", "))
	readme.WriteString("Produced with the workspace owner's consent. Open any file to check it before sending.\n")
	for _, n := range in.Notes {
		readme.WriteString("\n- " + n)
	}
	readme.WriteString("\n")
	if err := write("README.txt", red.Text(readme.String())); err != nil {
		return Result{}, err
	}
	var rb strings.Builder
	fmt.Fprintf(&rb, "%d values were removed before this bundle was stored.\n\n", red.Count)
	kinds := make([]string, 0, len(red.Kinds))
	for k := range red.Kinds {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Fprintf(&rb, "%-36s %d\n", k, red.Kinds[k])
	}
	if err := write("REDACTIONS.txt", rb.String()); err != nil {
		return Result{}, err
	}
	if err := zw.Close(); err != nil {
		return Result{}, err
	}
	sum := sha256.Sum256(buf.Bytes())
	return Result{Archive: buf.Bytes(), SHA256: hex.EncodeToString(sum[:]), Redactions: red.Count}, nil
}
