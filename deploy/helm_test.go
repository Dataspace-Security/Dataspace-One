package deploy_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"text/template"
)

// The Helm chart's real checks are `helm lint` and `helm template` against
// every size's values, which the "Helm chart" CI job runs on an ubuntu
// runner (.github/workflows/ci.yml). These tests are the cheap guards that
// run everywhere `go test` does, without helm:
//
//   - every template parses (a missing {{ end }} fails here, before CI);
//   - every DLP_* name the chart documents as a Secret key is one the server
//     actually reads, so the chart and the binary cannot drift apart;
//   - every size has its values file and the sizing guide names it.
//
// They do not render the chart: Helm's function library is not Go's, and
// pretending a stub render is `helm template` would be the false comfort the
// CI job exists to avoid.

func chartDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("helm", "dssone")
	if _, err := os.Stat(filepath.Join(dir, "Chart.yaml")); err != nil {
		t.Fatalf("chart not found: %v", err)
	}
	return dir
}

func TestHelmTemplatesParse(t *testing.T) {
	stub := func(...any) any { return "" }
	fm := template.FuncMap{}
	for _, n := range []string{"include", "required", "toYaml", "nindent", "indent", "quote", "default", "trunc",
		"trimSuffix", "contains", "replace", "ternary", "dict", "list", "append", "int", "gt", "fail", "ne"} {
		fm[n] = stub
	}
	files, err := filepath.Glob(filepath.Join(chartDir(t), "templates", "*"))
	if err != nil || len(files) < 8 {
		t.Fatalf("templates: %v (%d files)", err, len(files))
	}
	root := template.New("chart").Funcs(fm)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := root.New(filepath.Base(f)).Parse(string(raw)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestHelmSecretKeysAreTheServersOwnEnvNames(t *testing.T) {
	values, err := os.ReadFile(filepath.Join(chartDir(t), "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The block documenting the Secret's keys.
	start := strings.Index(string(values), "existingSecret")
	block := string(values)[max(0, start-1200):start]
	names := regexp.MustCompile(`DLP_[A-Z_]+[A-Z]`).FindAllString(block, -1)
	if len(names) < 6 {
		t.Fatalf("found only %v in the Secret documentation", names)
	}
	sources, err := filepath.Glob(filepath.Join("..", "cmd", "dssone-server", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var server []byte
	for _, f := range sources {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		server = append(server, raw...)
	}
	for _, n := range names {
		if strings.HasSuffix(n, "_") {
			continue
		}
		if !strings.Contains(string(server), `"`+n+`"`) && !strings.Contains(string(server), n+"_FILE") &&
			!strings.Contains(string(server), `"`+strings.TrimSuffix(n, "_*")) {
			t.Errorf("values.yaml documents %s as a Secret key but cmd/dssone-server does not read it", n)
		}
	}
}

func TestEverySizeHasValuesAndIsInTheSizingGuide(t *testing.T) {
	guide, err := os.ReadFile(filepath.Join("..", "docs", "deploy", "SIZING.md"))
	if err != nil {
		t.Fatal(err)
	}
	var sizes []string
	for _, size := range []string{"small", "medium", "large", "100k"} {
		f := filepath.Join(chartDir(t), "values-"+size+".yaml")
		if _, err := os.Stat(f); err != nil {
			t.Errorf("missing %s", f)
		}
		if !strings.Contains(string(guide), "values-"+size+".yaml") {
			t.Errorf("SIZING.md does not name values-%s.yaml", size)
		}
		sizes = append(sizes, size)
	}
	sort.Strings(sizes)
}
