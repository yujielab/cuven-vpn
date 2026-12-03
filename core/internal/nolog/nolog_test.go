package nolog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/yujielab/cuven-vpn/core"

// bound are the packages gomobile binds into the two frameworks (scripts/build-core.sh).
var bound = []string{"./mobile", "./mobileenroll", "./mobileexempt", "./mobilespeed", "./mobilemodules"}

// iosTargets are the GOOS/GOARCH pairs of gomobile's -target=ios,iossimulator.
var iosTargets = [][2]string{{"ios", "arm64"}, {"ios", "amd64"}}

type listedPackage struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	CgoFiles   []string
	Standard   bool
	Error      *struct{ Err string }
}

// linkedFiles returns the non-test Go files of every first-party package in the frameworks' import closure, for
// every iOS target, keyed by package import path.
func linkedFiles(t *testing.T) map[string][]string {
	t.Helper()
	files := map[string][]string{}
	for _, target := range iosTargets {
		cmd := exec.Command("go", append([]string{"list", "-deps", "-e", "-json=ImportPath,Dir,GoFiles,CgoFiles,Standard,Error"},
			bound...)...)
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = append(os.Environ(), "GOOS="+target[0], "GOARCH="+target[1], "CGO_ENABLED=1")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list for %s/%s: %v", target[0], target[1], err)
		}
		for decoder := json.NewDecoder(bytes.NewReader(out)); decoder.More(); {
			var p listedPackage
			if err := decoder.Decode(&p); err != nil {
				t.Fatal(err)
			}
			if p.Error != nil {
				t.Fatalf("go list %s: %s", p.ImportPath, p.Error.Err)
			}
			if p.Standard || (p.ImportPath != module && !strings.HasPrefix(p.ImportPath, module+"/")) {
				continue // The standard library and third-party code, the quic-go fork included.
			}
			for _, name := range slices.Concat(p.GoFiles, p.CgoFiles) {
				path := filepath.Join(p.Dir, name)
				if !slices.Contains(files[p.ImportPath], path) {
					files[p.ImportPath] = append(files[p.ImportPath], path)
				}
			}
		}
	}
	return files
}

// TestLinkedCodeNeverLogs parses every linked first-party file and requires no finding.
func TestLinkedCodeNeverLogs(t *testing.T) {
	files := linkedFiles(t)
	for _, want := range []string{"/mobile", "/mobilemodules", "/wg", "/cuventransport", "/internal/quiet"} {
		if _, ok := files[module+want]; !ok {
			t.Fatalf("%s is not in the linked closure: the listing is wrong", module+want)
		}
	}
	count := 0
	for pkg, paths := range files {
		fset := token.NewFileSet()
		var parsed []*ast.File
		for _, path := range paths {
			// Object resolution stays on: checkFile tells a package name from a local variable by it.
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			parsed = append(parsed, f)
		}
		declared := packageFuncs(parsed)
		for _, f := range parsed {
			count++
			for _, finding := range checkFile(fset, f, declared) {
				t.Errorf("%s: %s", pkg, finding)
			}
		}
	}
	if count < 100 {
		t.Fatalf("only %d files checked", count)
	}
	t.Logf("%d first-party files in %d linked packages write no log", count, len(files))
}

// packageFuncs returns the names declared at package level, so a package's own print or println is not mistaken
// for the builtin.
func packageFuncs(files []*ast.File) map[string]bool {
	declared := map[string]bool{}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					declared[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.ValueSpec:
						for _, n := range s.Names {
							declared[n.Name] = true
						}
					case *ast.TypeSpec:
						declared[s.Name.Name] = true
					}
				}
			}
		}
	}
	return declared
}

// Allowed uses of package log: configuration and the types, never output. SetOutput and New are allowed only with
// io.Discard as the writer (checkFile checks the argument).
var logAllowed = map[string]bool{
	"Writer": true, "Flags": true, "Prefix": true, "SetFlags": true, "SetPrefix": true, "Logger": true,
	"Ldate": true, "Ltime": true, "Lmicroseconds": true, "Llongfile": true, "Lshortfile": true, "LUTC": true,
	"Lmsgprefix": true, "LstdFlags": true,
}

// forbiddenImports may not be imported at all: structured logging and the system log.
var forbiddenImports = map[string]bool{"log/slog": true, "log/syslog": true}

// dotChecked are packages whose names checkFile resolves; a dot import would hide them.
var dotChecked = map[string]bool{
	"log": true, "fmt": true, "os": true, "syscall": true, "golang.org/x/sys/unix": true, "runtime/debug": true, "io": true,
}

// checkFile returns every way f could write a log line: output functions of package log (or SetOutput and New with
// any writer but io.Discard), log/slog and log/syslog, fmt.Print*, os.Stdout and os.Stderr, the stdout and stderr
// descriptors of syscall and x/sys/unix (named or as literal 1 and 2 to Write), runtime/debug.PrintStack and the
// builtins print and println.
func checkFile(fset *token.FileSet, f *ast.File, declared map[string]bool) []string {
	imports := map[string]string{} // local name → import path
	var findings []string
	report := func(n ast.Node, format string, args ...any) {
		findings = append(findings, fmt.Sprintf("%s: %s", fset.Position(n.Pos()), fmt.Sprintf(format, args...)))
	}
	for _, spec := range f.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		if forbiddenImports[path] {
			report(spec, "imports %s", path)
		}
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "." && dotChecked[path] {
			report(spec, "dot-imports %s", path)
		}
		imports[name] = path
	}
	// pkgOf returns the import path when e is a package-qualified name.
	pkgOf := func(e ast.Expr) (string, string, bool) {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return "", "", false
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Obj != nil {
			return "", "", false
		}
		path, ok := imports[id.Name]
		return path, sel.Sel.Name, ok
	}
	isDiscard := func(e ast.Expr) bool {
		path, name, ok := pkgOf(e)
		return ok && path == "io" && name == "Discard"
	}
	checked := map[ast.Node]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok && (id.Name == "print" || id.Name == "println") && id.Obj == nil && !declared[id.Name] {
				report(n, "calls the builtin %s, which writes to stderr", id.Name)
			}
			path, name, ok := pkgOf(n.Fun)
			if !ok {
				break
			}
			switch {
			case path == "log" && (name == "SetOutput" || name == "New"):
				checked[n.Fun] = true
				if len(n.Args) == 0 || !isDiscard(n.Args[0]) {
					report(n, "log.%s with a writer other than io.Discard", name)
				}
			case (path == "syscall" || path == "golang.org/x/sys/unix") && name == "Write" && len(n.Args) > 0:
				if lit, ok := n.Args[0].(*ast.BasicLit); ok && (lit.Value == "1" || lit.Value == "2") {
					report(n, "writes to descriptor %s", lit.Value)
				}
			}
		case *ast.SelectorExpr:
			if checked[n] {
				break
			}
			path, name, ok := pkgOf(n)
			if !ok {
				break
			}
			switch path {
			case "log":
				if !logAllowed[name] {
					report(n, "uses log.%s", name)
				}
			case "fmt":
				if name == "Print" || name == "Printf" || name == "Println" {
					report(n, "uses fmt.%s, which writes to stdout", name)
				}
			case "os":
				if name == "Stdout" || name == "Stderr" {
					report(n, "uses os.%s", name)
				}
			case "syscall", "golang.org/x/sys/unix":
				if name == "Stdout" || name == "Stderr" {
					report(n, "uses %s.%s", path, name)
				}
			case "runtime/debug":
				if name == "PrintStack" {
					report(n, "uses debug.PrintStack, which writes to stderr")
				}
			}
		}
		return true
	})
	return findings
}

// TestCheckerFindsEveryWriter is the oracle of the oracle: each must-fail fixture is found, each must-pass
// fixture is not.
func TestCheckerFindsEveryWriter(t *testing.T) {
	mustFail := map[string]string{
		"log.Printf":           `import "log"; func f() { log.Printf("%s", "192.0.2.1") }`,
		"log.Println aliased":  `import stdlog "log"; func f() { stdlog.Println("x") }`,
		"log.Fatal":            `import "log"; func f() { log.Fatal("x") }`,
		"log.Default":          `import "log"; func f() { log.Default().Print("x") }`,
		"log.Output":           `import "log"; func f() { _ = log.Output(1, "x") }`,
		"log.SetOutput stderr": `import ("log"; "os"); func f() { log.SetOutput(os.Stderr) }`,
		"log.SetOutput writer": `import ("bytes"; "log"); func f(b *bytes.Buffer) { log.SetOutput(b) }`,
		"log.New stdout":       `import ("log"; "os"); var l = log.New(os.Stdout, "", 0)`,
		"log.SetOutput value":  `import "log"; var set = log.SetOutput`,
		"slog":                 `import "log/slog"; func f() { slog.Info("x") }`,
		"syslog":               `import "log/syslog"; var _ = syslog.LOG_INFO`,
		"fmt.Println":          `import "fmt"; func f() { fmt.Println("x") }`,
		"fmt.Printf":           `import "fmt"; func f() { fmt.Printf("%d", 1) }`,
		"fmt.Fprintln stderr":  `import ("fmt"; "os"); func f() { fmt.Fprintln(os.Stderr, "x") }`,
		"os.Stdout.Write":      `import "os"; func f() { os.Stdout.Write(nil) }`,
		"os.Stderr value":      `import "os"; var w = os.Stderr`,
		"syscall.Stderr":       `import "syscall"; func f() { syscall.Write(syscall.Stderr, nil) }`,
		"syscall.Write 2":      `import "syscall"; func f() { syscall.Write(2, nil) }`,
		"unix.Write 1":         `import "golang.org/x/sys/unix"; func f() { unix.Write(1, nil) }`,
		"debug.PrintStack":     `import "runtime/debug"; func f() { debug.PrintStack() }`,
		"println":              `func f() { println("x") }`,
		"print":                `func f() { print("x") }`,
		"dot import fmt":       `import . "fmt"; func f() { Println("x") }`,
	}
	mustPass := map[string]string{
		"discard":            `import ("io"; "log"); func f() { log.SetOutput(io.Discard) }`,
		"discard logger":     `import ("io"; "log"); var l = log.New(io.Discard, "", 0)`,
		"log reads":          `import ("io"; "log"); func f() bool { return log.Writer() == io.Discard && log.Flags() == log.LstdFlags }`,
		"logger type":        `import "log"; type s struct{ ErrorLog *log.Logger }`,
		"fmt formatting":     `import "fmt"; func f() error { _ = fmt.Sprintf("%d", 1); return fmt.Errorf("x") }`,
		"stdin":              `import "os"; var r = os.Stdin`,
		"own println":        `func println(string) {}; func f() { println("x") }`,
		"shadowed fmt":       `import "fmt"; type printer struct{}; func (printer) Println(string) {}; func f() { _ = fmt.Sprint(); fmt := printer{}; fmt.Println("x") }`,
		"method named Print": `type p struct{}; func (p) Print() {}; func f(v p) { v.Print() }`,
		"syscall.Write fd":   `import "syscall"; func f(fd int) { syscall.Write(fd, nil) }`,
	}
	run := func(name, src string) []string {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name+".go", "package p; "+src, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return checkFile(fset, f, packageFuncs([]*ast.File{f}))
	}
	for name, src := range mustFail {
		if findings := run(name, src); len(findings) == 0 {
			t.Errorf("must-fail fixture %q passed", name)
		}
	}
	for name, src := range mustPass {
		if findings := run(name, src); len(findings) != 0 {
			t.Errorf("must-pass fixture %q failed: %v", name, findings)
		}
	}
}
