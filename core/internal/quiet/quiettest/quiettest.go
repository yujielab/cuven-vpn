// Package quiettest checks, for the tests of a gomobile package, that every exported entry silences the loggers
// (core/internal/quiet). Only test binaries import it.
package quiettest

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/quiet"
	gvlog "gvisor.dev/gvisor/pkg/log"
)

// appBuild is the build gomobile makes for the app (scripts/build-core.sh: -target=ios,iossimulator, no -tags): the
// files it matches are the package's real entries. A lab-only file (//go:build fieldlab) is never in CuvenCore, so
// it is not an entry; darwin and ios files are, wherever the test runs.
var appBuild = func() build.Context {
	c := build.Default
	c.GOOS, c.GOARCH, c.CgoEnabled, c.BuildTags = "ios", "arm64", true, nil
	return c
}()

// Entries parses the non-test Go files of the package in dir that the app's build compiles (appBuild) and returns
// its exported entries, "Func" or "Type.Method" (methods of exported types only), sorted, and those whose body does
// not begin with quiet() or quiet.Silence().
func Entries(t testing.TB, dir string) (all, unquiet []string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		if ok, err := appBuild.MatchFile(filepath.Dir(path), filepath.Base(path)); err != nil {
			t.Fatal(err)
		} else if !ok {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !fn.Name.IsExported() {
				continue
			}
			name := fn.Name.Name
			if fn.Recv != nil {
				receiver := receiverName(fn.Recv.List[0].Type)
				if !ast.IsExported(receiver) {
					continue
				}
				name = receiver + "." + name
			}
			all = append(all, name)
			if !startsQuiet(fn.Body) {
				unquiet = append(unquiet, name)
			}
		}
	}
	slices.Sort(all)
	slices.Sort(unquiet)
	return all, unquiet
}

func receiverName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverName(e.X)
	case *ast.IndexExpr:
		return receiverName(e.X)
	case *ast.Ident:
		return e.Name
	}
	return ""
}

func startsQuiet(body *ast.BlockStmt) bool {
	if body == nil || len(body.List) == 0 {
		return false
	}
	stmt, ok := body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := stmt.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name == "quiet"
	case *ast.SelectorExpr:
		pkg, ok := fun.X.(*ast.Ident)
		return ok && pkg.Name == "quiet" && fun.Sel.Name == "Silence"
	}
	return false
}

// Reset points the standard logger and gVisor's logger at stderr again, as gomobile and gVisor set them up, so that a
// test can see the next entry silence them.
func Reset() {
	log.SetOutput(os.Stderr)
	gvlog.SetTarget(gvlog.GoogleEmitter{Writer: &gvlog.Writer{Next: os.Stderr}})
}

// Run checks the package in dir: every exported entry begins with the silencing call, calls names exactly the
// exported entries, and after each call (made with the loggers reset) the standard logger is io.Discard, gVisor's
// logger discards and the quic-go fork is silenced.
func Run(t *testing.T, dir string, calls map[string]func()) {
	t.Helper()
	all, unquiet := Entries(t, dir)
	if len(all) == 0 {
		t.Fatal("no exported entries found")
	}
	if len(unquiet) > 0 {
		t.Errorf("exported entries that do not begin with quiet(): %v", unquiet)
	}
	if names := slices.Sorted(maps.Keys(calls)); !slices.Equal(names, all) {
		t.Fatalf("the test calls %v; the exported entries are %v", names, all)
	}
	defer quiet.Silence()
	for _, name := range all {
		Reset()
		calls[name]()
		if log.Writer() != io.Discard || !quiet.Silent() {
			t.Errorf("%s left a logger writing", name)
		}
	}
}
