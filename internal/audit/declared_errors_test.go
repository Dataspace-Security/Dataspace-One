package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Every exported error a package declares must be one that package can actually
// return.
//
// The defect this was written after, found by reading rather than by any test:
//
//	var (
//	    ErrNoClientCert     = errors.New("enrollment: no client certificate presented")
//	    ErrUnknownCA        = errors.New("enrollment: ...")
//	    ErrCertNotRecorded  = errors.New("enrollment: ...")
//	    ErrCertRevoked      = errors.New("enrollment: ...")
//	    ErrDeviceQuarantine = errors.New("enrollment: device is quarantined")
//	)
//
// Four of those are returned by Authenticate. The fifth was returned by
// nothing, anywhere, ever. Read as a list -- which is how anyone deciding what
// this product does with a quarantined device would read it -- it says a
// quarantined device is refused at the door. It is not: quarantine is
// deliberately an alert and not an enforcement action, and the console says so.
// The declaration asserted a security control the product had chosen not to
// have.
//
// That is the general shape and why this is worth a test. A declared error is a
// claim about the situations a package distinguishes. Callers write
// errors.Is against it, operators read the list to learn the failure modes, and
// an error nothing returns makes both of them wrong -- silently, because an
// errors.Is branch that never fires looks exactly like one whose condition is
// rare.
//
// "Returned" here means the identifier appears somewhere that turns it into a
// value: a return statement, an assignment, a composite-literal field, or an
// argument to fmt.Errorf or errors.Join. An appearance inside errors.Is or
// errors.As deliberately does not count -- testing for an error is precisely the
// use that a never-returned error supports while meaning nothing.
//
// Only non-test sources count on both sides. A fake in a test that returns
// ErrX proves the test can construct the case, not that the product ever does.
//
// Which of those rules the module actually exercises, from mutating each one in
// turn and watching what changed, because a rule nothing exercises is the same
// unfounded claim this test is about:
//
//   - return statements: load-bearing, 42 of the module's 68 sentinels reach
//     nothing else.
//   - fmt.Errorf / errors.Join: load-bearing for exactly one, licensing.ErrRefused.
//   - the errors.Is and errors.As prune: load-bearing. Without it a sentinel
//     used only in the branch that can never fire vouches for itself.
//   - per-package keys: load-bearing. The module declares ErrClosed, ErrFull,
//     ErrRejected, ErrBadSignature and ErrMalformed in more than one package,
//     and a bare-name key lets a returned one vouch for an orphan elsewhere.
//   - skipping _test.go: load-bearing. A test fake returning a sentinel
//     otherwise satisfies the check on the product's behalf.
//   - the minimum count: load-bearing. Blinding the declaration walk makes this
//     fail loudly instead of passing with nothing to check.
//   - assignments, composite-literal fields, and constructsError: NOT exercised
//     today. Nothing in the module reaches a sentinel only that way, and no
//     Err-named var is built from anything but errors.New or fmt.Errorf. They
//     are here so that a package written tomorrow is not falsely accused, which
//     is what gets a test like this deleted rather than fixed.
func TestEveryDeclaredErrorIsReturnedBySomething(t *testing.T) {
	files := parseModule(t, repoRoot(t))

	declared := declaredErrors(files)
	if len(declared) < 40 {
		t.Fatalf("found only %d exported error declarations; this module has many more, "+
			"so the parser is not finding them and this test is checking nothing",
			len(declared))
	}

	produced := producedErrors(files)

	var orphans []string
	for name, where := range declared {
		if !produced[name] {
			orphans = append(orphans, name+" ("+where+")")
		}
	}
	sort.Strings(orphans)

	for _, orphan := range orphans {
		t.Errorf("%s is declared and returned by nothing. Every errors.Is against it is "+
			"a branch that cannot fire, and anyone reading the package's error list "+
			"believes it distinguishes a case it does not. Return it, or delete it.",
			orphan)
	}
}

// --- Parsing ---------------------------------------------------------------

// parsedFile is one non-test source file, with enough context to resolve what
// package a qualified reference like `store.ErrNoTenant` names.
type parsedFile struct {
	path string
	pkg  string
	file *ast.File
	// imports maps the name a file refers to a package by -- its alias, or the
	// last element of the path -- to that package's name.
	imports map[string]string
}

func parseModule(t *testing.T, root string) []parsedFile {
	t.Helper()

	var out []parsedFile
	fset := token.NewFileSet()

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// .claude holds other sessions' worktrees: whole copies of this
			// module, whose declarations are not this module's.
			switch d.Name() {
			case ".git", ".claude", "node_modules", "vendor", "dist", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}

		// ParseComments is off: this walks expressions, and a mention in a
		// doc comment is exactly what must not count as a use.
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			// A file that only builds under another platform's tags still
			// parses; a genuine syntax error is worth failing on.
			t.Fatalf("parse %s: %v", path, perr)
		}
		out = append(out, parsedFile{
			path: path, pkg: f.Name.Name, file: f, imports: importNames(f),
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

// importNames maps each import's local name to the package name it denotes.
//
// Without an alias the local name is the last path element, which is the
// package name for every import in this module and for the standard library.
// An import whose package name differs from its directory would be resolved
// wrongly here; the module has none, and the minimum-count assertion above
// would not catch it, so this is stated rather than assumed.
func importNames(f *ast.File) map[string]string {
	out := map[string]string{}
	for _, imp := range f.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		name := path
		if i := strings.LastIndex(path, "/"); i >= 0 {
			name = path[i+1:]
		}
		local := name
		if imp.Name != nil {
			local = imp.Name.Name
		}
		out[local] = name
	}
	return out
}

// --- Declarations ----------------------------------------------------------

// declaredErrors returns "package.Ident" to the file that declares it, for
// every exported package-level error built from errors.New or fmt.Errorf.
//
// Keyed by package as well as identifier because the module declares ErrClosed,
// ErrRejected, ErrBadSignature and ErrMalformed in more than one package each.
// Keying by the bare identifier would let a returned spool.ErrClosed vouch for
// a browser.ErrClosed that nothing returns, which is the exact failure this
// test exists to catch.
func declaredErrors(files []parsedFile) map[string]string {
	out := map[string]string{}
	for _, f := range files {
		for _, decl := range f.file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, ident := range vs.Names {
					if i >= len(vs.Values) || !isErrorName(ident.Name) {
						continue
					}
					if !constructsError(vs.Values[i]) {
						continue
					}
					out[f.pkg+"."+ident.Name] = relative(f.path)
				}
			}
		}
	}
	return out
}

// constructsError reports whether an expression is errors.New(...) or
// fmt.Errorf(...) -- a sentinel, rather than a variable that happens to be
// named like one.
func constructsError(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	return callsAny(call, map[string][]string{
		"errors": {"New"},
		"fmt":    {"Errorf"},
	})
}

func isErrorName(name string) bool {
	return strings.HasPrefix(name, "Err") && name != "Err" &&
		name[3] >= 'A' && name[3] <= 'Z'
}

// --- Uses ------------------------------------------------------------------

// producedErrors returns the set of "package.Ident" that some expression turns
// into a value.
func producedErrors(files []parsedFile) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		collectProduced(f, out)
	}
	return out
}

func collectProduced(f parsedFile, out map[string]bool) {
	// record walks a subtree whose value becomes an error somebody can receive,
	// noting every sentinel in it.
	record := func(n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok && isComparison(call) {
				// errors.Is(err, ErrX) asks whether this happened. It is not a
				// way for it to happen, and counting it would make every
				// orphaned sentinel look used by the very branch it strands.
				return false
			}
			switch e := n.(type) {
			case *ast.SelectorExpr:
				if !isErrorName(e.Sel.Name) {
					return true
				}
				if pkgIdent, ok := e.X.(*ast.Ident); ok {
					if pkg, ok := f.imports[pkgIdent.Name]; ok {
						out[pkg+"."+e.Sel.Name] = true
					}
					// A selector on anything else is a field, not a package
					// sentinel; either way its X is not a use of one.
					return false
				}
			case *ast.Ident:
				if isErrorName(e.Name) {
					out[f.pkg+"."+e.Name] = true
				}
			}
			return true
		})
	}

	ast.Inspect(f.file, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				record(r)
			}
		case *ast.AssignStmt:
			// err = ErrX, later returned.
			for _, r := range s.Rhs {
				record(r)
			}
		case *ast.KeyValueExpr:
			// A sentinel carried in a struct field, as ingest's Rejection does.
			record(s.Value)
		case *ast.CallExpr:
			if isWrapper(s) {
				for _, a := range s.Args {
					record(a)
				}
			}
		}
		return true
	})
}

// isComparison reports whether a call tests an error rather than producing one.
func isComparison(call *ast.CallExpr) bool {
	return callsAny(call, map[string][]string{"errors": {"Is", "As"}})
}

// isWrapper reports whether a call yields a new error carrying its arguments.
func isWrapper(call *ast.CallExpr) bool {
	return callsAny(call, map[string][]string{
		"fmt":    {"Errorf"},
		"errors": {"Join"},
	})
}

// callsAny reports whether call is pkg.Fn for one of the listed functions.
//
// Matched on the written name rather than on resolved types: this package holds
// no type information, and nothing in the module shadows errors or fmt.
func callsAny(call *ast.CallExpr, want map[string][]string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	for _, fn := range want[pkg.Name] {
		if sel.Sel.Name == fn {
			return true
		}
	}
	return false
}

// --- Paths -----------------------------------------------------------------

func relative(path string) string {
	if i := strings.Index(path, "/internal/"); i >= 0 {
		return path[i+1:]
	}
	return filepath.Base(path)
}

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
