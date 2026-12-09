package supportbundle

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func TestRedactRemovesSecretsByShape(t *testing.T) {
	r := NewRedactor()
	in := strings.Join([]string{
		`postgres://dlp_app:hunter2hunter2@db:5432/dlp`,
		`Authorization: Bearer abcdefghijklmnop123`,
		`{"client_secret":"s3cr3t-value","name":"ok"}`,
		`aws AKIAABCDEFGHIJKLMNOP done`,
		`token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`,
		`user alice@bank.example signed in`,
		"-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----",
		`host=db password=pa55word sslmode=require`,
	}, "\n")
	out := r.Text(in)
	for _, leak := range []string{"hunter2", "abcdefghijklmnop123", "s3cr3t-value", "AKIAABCDEFGHIJKLMNOP",
		"eyJhbGciOiJIUzI1NiJ9", "alice@bank.example", "MIIabc", "pa55word"} {
		if strings.Contains(out, leak) {
			t.Errorf("%q survived redaction:\n%s", leak, out)
		}
	}
	for _, keep := range []string{"db:5432/dlp", `"name":"ok"`, "signed in", "sslmode=require"} {
		if !strings.Contains(out, keep) {
			t.Errorf("%q was removed but is not a secret:\n%s", keep, out)
		}
	}
	if r.Count < 8 {
		t.Fatalf("count = %d", r.Count)
	}
}

func TestSettingRedactsByName(t *testing.T) {
	r := NewRedactor()
	if got := r.Setting("DLP_SMTP_PASSWORD", "x"); got != "[REDACTED, set]" {
		t.Fatalf("password setting = %q", got)
	}
	if got := r.Setting("DLP_DATABASE_URL", "postgres://a@b/c"); got != "[REDACTED, set]" {
		t.Fatalf("database url = %q", got)
	}
	if got := r.Setting("DLP_SMTP_HOST", "smtp.bank.example"); got != "smtp.bank.example" {
		t.Fatalf("host = %q", got)
	}
	if got := r.Setting("DLP_PLATFORM_ADMIN_TOKEN", ""); got != "" {
		t.Fatalf("unset stays visible as empty, got %q", got)
	}
}

func TestRedactArgs(t *testing.T) {
	got := strings.Join(RedactArgs([]string{"dssone-server", "-platform-admin-token", "abc", "-listen", ":8080",
		"-smtp-password=xyz", "-tenancy", "single"}), " ")
	want := "dssone-server -platform-admin-token [REDACTED] -listen :8080 -smtp-password=[REDACTED] -tenancy single"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestBuildWritesOnlyConsentedSections(t *testing.T) {
	res, err := Build(Input{
		GeneratedAt: time.Unix(1_800_000_000, 0),
		Tenant:      "acme",
		Sections:    []string{SectionVersions, SectionConfig},
		Versions:    map[string]string{"server": "2026.12.1", "owner": "bob@acme.example"},
		Config:      map[string]string{"DLP_KMS_TOKEN": "s.vaulttoken", "DLP_SMTP_HOST": "mail"},
		Logs:        []string{"should not appear"},
		Health:      map[string]string{"db": "ok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(res.Archive), int64(len(res.Archive)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = string(b)
	}
	for _, want := range []string{"versions.json", "config.env", "README.txt", "REDACTIONS.txt"} {
		if _, ok := files[want]; !ok {
			t.Errorf("missing %s", want)
		}
	}
	for _, not := range []string{"logs.jsonl", "health.json"} {
		if _, ok := files[not]; ok {
			t.Errorf("%s written without consent", not)
		}
	}
	all := strings.Join(func() []string {
		var v []string
		for _, s := range files {
			v = append(v, s)
		}
		return v
	}(), "\n")
	if strings.Contains(all, "s.vaulttoken") || strings.Contains(all, "bob@acme.example") {
		t.Fatalf("secret in archive:\n%s", all)
	}
	if res.Redactions < 2 || len(res.SHA256) != 64 {
		t.Fatalf("result = %d redactions, sha %q", res.Redactions, res.SHA256)
	}
}
