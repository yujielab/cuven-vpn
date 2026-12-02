package shield

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/yujielab/cuven-vpn/core"

// allowedInternal are the module's packages the shield may import (DESIGN13 I1, ROADMAP16 decision 23): its own
// parsers and the stdlib-only leaves the gates and the sketch need.
var allowedInternal = []string{
	module + "/internal/tlshello",
	module + "/internal/quicinitial",
	module + "/internal/namefeat",
	module + "/tinynn",
}

// allowedExternal are the third-party packages the shield may import: the DNS message codec of the Go team.
var allowedExternal = []string{"golang.org/x/net/dns/dnsmessage"}

// deniedDirect are standard library packages the shield must not import itself: they open sockets, run programs,
// read files, reach the system or log.
var deniedDirect = []string{
	"os", "os/exec", "os/signal", "os/user", "syscall", "unsafe", "plugin", "runtime/cgo", "runtime/debug",
	"crypto/tls", "crypto/x509", "log", "log/slog", "log/syslog", "io/ioutil", "path/filepath",
}

// deniedAnywhere may not appear in the dependency closure of the shield at all, however indirectly: with them a
// package could dial, listen, run a program or speak TLS.
var deniedAnywhere = []string{"net", "net/http", "crypto/tls", "os/exec", "crypto/x509", "log/syslog", "plugin"}

type listed struct {
	ImportPath string
	Imports    []string
	Deps       []string
	Error      *struct{ Err string }
}

// goList lists packages with their direct imports and their dependency closure. A listed package that does not
// exist is left out when missing is true (allowed packages that are not written yet), else it fails the test.
func goList(t *testing.T, missing bool, patterns ...string) []listed {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-e", "-json=ImportPath,Imports,Deps,Error"}, patterns...)...)
	cmd.Dir = ".."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	var packages []listed
	for decoder := json.NewDecoder(bytes.NewReader(out)); decoder.More(); {
		var p listed
		if err := decoder.Decode(&p); err != nil {
			t.Fatal(err)
		}
		if p.Error != nil {
			if missing {
				continue
			}
			t.Fatalf("go list %s: %s", p.ImportPath, p.Error.Err)
		}
		packages = append(packages, p)
	}
	return packages
}

func isStandard(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
}

// violations returns how p breaks I1: a direct import outside the allowed set, or a denied package anywhere in its
// dependency closure.
func violations(p listed) []string {
	var out []string
	for _, imp := range p.Imports {
		switch {
		case strings.HasPrefix(imp, module+"/shield"):
		case slices.Contains(allowedInternal, imp), slices.Contains(allowedExternal, imp):
		case isStandard(imp):
			if slices.Contains(deniedDirect, imp) || imp == "net" || strings.HasPrefix(imp, "net/") && imp != "net/netip" {
				out = append(out, p.ImportPath+" imports "+imp)
			}
		default:
			out = append(out, p.ImportPath+" imports "+imp+", which the shield may not use")
		}
	}
	for _, dep := range p.Deps {
		if slices.Contains(deniedAnywhere, dep) {
			out = append(out, p.ImportPath+" depends on "+dep)
		}
	}
	return out
}

// TestShieldImports enforces I1 on the packages of core/shield and on the module packages they may import: direct
// imports only from the allowed set, and none of the dialing, listening, executing or TLS packages anywhere in the
// dependency closure. The test files are not part of the shield and are not checked.
func TestShieldImports(t *testing.T) {
	shield := goList(t, false, module+"/shield/...")
	if len(shield) == 0 {
		t.Fatal("go list found no shield package")
	}
	for _, p := range append(shield, goList(t, true, allowedInternal...)...) {
		for _, v := range violations(p) {
			t.Error(v)
		}
	}
}

// TestImportRulesBite applies the rules to packages that must break them, so that TestShieldImports cannot pass by
// checking nothing: the exemption code dials, and the mobile engine also reaches the system.
func TestImportRulesBite(t *testing.T) {
	for _, p := range goList(t, false, module+"/exempt", module+"/mobile") {
		if len(violations(p)) == 0 {
			t.Errorf("%s passes the shield's import rules", p.ImportPath)
		}
	}
}
