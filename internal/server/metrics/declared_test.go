package metrics_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The guard for the defect this file was written after.
//
// `dlp_events_total` and `dlp_enrollments_total` were declared in this package's
// const block from the day it was written, and nothing anywhere incremented
// them. Nothing said so. They are not in the README's table, no test referred to
// them, and a scrape simply did not contain them -- an absent series and a
// series sitting at zero look the same to a human skimming /metrics, and the
// same to a dashboard that was never built because the data was not there.
//
// A metric name is a promise about what an operator can alert on. This test
// checks that every name declared here is referenced by something outside its
// own declaration, which is the cheapest available proxy for "somebody emits
// it". It cannot prove the emitter is on a live path -- the per-package tests
// that read a rendered scrape do that -- but it does catch the exact shape of
// the original bug, which is a name and no user.
//
// Structural tests that read source are unusual and this repository has one
// other, for the renewal ordering in the agent. The justification is the same:
// the property is about the shape of the code, and asserting it any other way
// would be asserting something weaker.

func TestEveryDeclaredMetricIsReferencedSomewhere(t *testing.T) {
	root := repoRoot(t)
	declared := declaredMetricNames(t, filepath.Join(root, "internal", "server", "metrics"))
	if len(declared) < 10 {
		t.Fatalf("found only %d metric name constants; the parser is not finding the "+
			"const block and this test is not checking anything", len(declared))
	}

	sources := goSources(t, root)
	for ident, value := range declared {
		if used := referencesOutsideDeclaration(t, sources, ident); used == 0 {
			t.Errorf("metrics.%s (%s) is declared and referenced by nothing: it can never "+
				"appear in a scrape, so an operator alerting on it is alerting on a series "+
				"that does not exist. Emit it, or delete the constant.", ident, value)
		}
	}
}

// declaredMetricNames returns constant name to string value for every `dlp_`
// metric declared in the package.
func declaredMetricNames(t *testing.T, dir string) map[string]string {
	t.Helper()

	out := map[string]string{}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, dir, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", dir, err)
	}

	for name, pkg := range pkgs {
		if strings.HasSuffix(name, "_test") {
			continue
		}
		for _, file := range pkg.Files {
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.CONST {
					continue
				}
				for _, spec := range gen.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, ident := range vs.Names {
						if i >= len(vs.Values) {
							continue
						}
						lit, ok := vs.Values[i].(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							continue
						}
						value := strings.Trim(lit.Value, `"`)
						if strings.HasPrefix(value, "dlp_") {
							out[ident.Name] = value
						}
					}
				}
			}
		}
	}
	return out
}

// goSources lists every .go file in the module, skipping worktrees and
// vendored trees.
func goSources(t *testing.T, root string) []string {
	t.Helper()

	var out []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", "vendor", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

// referencesOutsideDeclaration counts uses of a metric constant anywhere but the
// line that declares it.
func referencesOutsideDeclaration(t *testing.T, sources []string, ident string) int {
	t.Helper()

	count := 0
	for _, path := range sources {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for _, line := range strings.Split(string(body), "\n") {
			// The declaration itself: `Name = "dlp_..."` or `const Name = ...`.
			if strings.Contains(line, ident) && strings.Contains(line, `"dlp_`) {
				continue
			}
			if containsIdentifier(line, ident) {
				count++
			}
		}
	}
	return count
}

// containsIdentifier avoids matching a longer name that merely contains this
// one -- EventsTotal inside EventsTotalSomething, or a word inside a comment's
// prose. Boundaries are checked rather than using a regexp so the intent is
// visible.
func containsIdentifier(line, ident string) bool {
	for i := 0; ; {
		j := strings.Index(line[i:], ident)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(ident)
		beforeOK := start == 0 || !isIdentRune(line[start-1])
		afterOK := end == len(line) || !isIdentRune(line[end])
		if beforeOK && afterOK {
			return true
		}
		i = end
	}
}

func isIdentRune(c byte) bool {
	return c == '_' ||
		(c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z')
}

// repoRoot walks up to the directory holding go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()

	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find go.mod above the working directory")
		}
		dir = parent
	}
}
