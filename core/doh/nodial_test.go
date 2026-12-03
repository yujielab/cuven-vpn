package doh

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// sourceFiles returns the non-test Go files of the given package directories (relative to core/) and single files.
func sourceFiles(t *testing.T, paths ...string) []string {
	t.Helper()
	var files []string
	for _, p := range paths {
		full := filepath.Join("..", p)
		info, err := os.Stat(full)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() {
			files = append(files, full)
			continue
		}
		err = filepath.WalkDir(full, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && path != full && (d.Name() == "testdata" || d.Name() == "vendor" || d.Name() == "third_party" || strings.HasSuffix(d.Name(), "test")) {
				return filepath.SkipDir // test-only packages (dohtest, tunneltest) are not linked into a framework
			}
			if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// forbidden are the calls and types that reach the network or the system without the tunnel: DESIGN13 I1's
// TestResolverNoDial list, extended to the TLS and HTTP helpers that dial for themselves.
var forbidden = map[string][]string{
	"net":  {"Dial", "DialTCP", "DialUDP", "DialIP", "DialUnix", "DialTimeout", "Dialer", "Listen", "ListenTCP", "ListenUDP", "ListenIP", "ListenPacket", "ListenUnix", "ListenUnixgram", "ListenMulticastUDP", "ListenConfig", "Resolver", "DefaultResolver", "LookupHost", "LookupIP", "LookupAddr", "LookupCNAME", "LookupMX", "LookupNS", "LookupTXT", "LookupSRV", "LookupPort", "ResolveTCPAddr", "ResolveUDPAddr", "ResolveIPAddr", "FileConn", "FilePacketConn", "FileListener"},
	"tls":  {"Dial", "DialWithDialer", "Dialer", "Listen", "NewListener"},
	"http": {"Get", "Post", "Head", "PostForm", "DefaultClient", "Client", "Transport", "DefaultTransport", "ListenAndServe", "ListenAndServeTLS"},
}

// TestResolverNoDial (DESIGN13 I1): the resolver, the DoH client and the core's client stack contain no call or type
// that opens a socket, listens or resolves a name outside the tunnel, and import no syscall package.
func TestResolverNoDial(t *testing.T) {
	files := sourceFiles(t, "resolver", "doh", "tunnel/client.go")
	if len(files) < 5 {
		t.Fatalf("only %d files checked", len(files))
	}
	fset := token.NewFileSet()
	for _, path := range files {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		local := map[string]string{} // local package name → import path
		for _, imp := range f.Imports {
			ip, _ := strconv.Unquote(imp.Path.Value)
			name := filepath.Base(ip)
			if imp.Name != nil {
				name = imp.Name.Name
			}
			local[name] = ip
			switch ip {
			case "syscall", "golang.org/x/sys/unix", "net/http", "os/exec", "unsafe":
				t.Errorf("%s imports %s", path, ip)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			ip := local[pkg.Name]
			short := filepath.Base(ip)
			names, listed := forbidden[short]
			if !listed || ip != short && ip != "crypto/tls" && ip != "net/http" {
				return true
			}
			for _, name := range names {
				if sel.Sel.Name == name {
					t.Errorf("%s: %s.%s reaches the network outside the tunnel", fset.Position(sel.Pos()), pkg.Name, name)
				}
			}
			return true
		})
	}
}

// TestDialerOnlyInTunnel (DESIGN13 I1): the resolver's way out is a type only the core's client stack builds. The
// DoH client's configuration takes a *tunnel.Client and no function or interface that could dial, nothing in core/doh
// accepts a dial function, and tunnel.NewClient is called only where the resolver is wired (core/mobile/resolver.go).
func TestDialerOnlyInTunnel(t *testing.T) {
	field, ok := reflect.TypeFor[Config]().FieldByName("Stack")
	if !ok || field.Type != reflect.TypeFor[*tunnel.Client]() {
		t.Fatalf("doh.Config.Stack is %v, not *tunnel.Client", field.Type)
	}
	for i := range reflect.TypeFor[Config]().NumField() {
		f := reflect.TypeFor[Config]().Field(i)
		if f.Type.Kind() == reflect.Func || f.Type.Kind() == reflect.Interface {
			t.Errorf("doh.Config.%s is a %v: a way out that is not the client stack", f.Name, f.Type.Kind())
		}
	}
	fset := token.NewFileSet()
	for _, path := range sourceFiles(t, "doh") {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if ft, ok := n.(*ast.FuncType); ok && ft.Params != nil {
				for _, p := range ft.Params.List {
					if inner, ok := p.Type.(*ast.FuncType); ok && inner.Results != nil {
						t.Errorf("%s: a parameter of function type: a dialer could be passed in", fset.Position(inner.Pos()))
					}
				}
			}
			return true
		})
	}
	// Every call of tunnel.NewClient in the module's non-test code.
	var callers []string
	for _, path := range sourceFiles(t, ".") {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				if x, ok := fn.X.(*ast.Ident); ok && x.Name == "tunnel" && fn.Sel.Name == "NewClient" {
					callers = append(callers, filepath.ToSlash(path))
				}
			}
			return true
		})
	}
	if len(callers) != 1 || callers[0] != "../mobile/resolver.go" {
		t.Fatalf("tunnel.NewClient is called from %v; only core/mobile/resolver.go may build the client stack", callers)
	}
}
