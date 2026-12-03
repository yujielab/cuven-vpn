package resolver

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/yujielab/cuven-vpn/core"

// The resolver keeps the shield's I1 rules (DESIGN13 §2.2): it holds an Upstream interface and nothing that could
// reach the network itself.
var (
	deniedDirect = []string{
		"os", "os/exec", "os/signal", "os/user", "syscall", "unsafe", "plugin", "runtime/cgo", "runtime/debug",
		"crypto/tls", "crypto/x509", "log", "log/slog", "log/syslog", "io/ioutil", "path/filepath",
	}
	deniedAnywhere = []string{"net", "net/http", "crypto/tls", "os/exec", "crypto/x509", "log/syslog", "plugin"}
)

type listed struct {
	ImportPath string
	Imports    []string
	Deps       []string
}

func goList(t *testing.T, patterns ...string) []listed {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-json=ImportPath,Imports,Deps"}, patterns...)...)
	cmd.Dir = ".."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	var packages []listed
	for d := json.NewDecoder(bytes.NewReader(out)); d.More(); {
		var p listed
		if err := d.Decode(&p); err != nil {
			t.Fatal(err)
		}
		packages = append(packages, p)
	}
	return packages
}

func violations(p listed) []string {
	var out []string
	for _, imp := range p.Imports {
		first, _, _ := strings.Cut(imp, "/")
		switch {
		case strings.HasPrefix(imp, module+"/resolver"):
		case !strings.Contains(first, "."):
			if slices.Contains(deniedDirect, imp) || imp == "net" || strings.HasPrefix(imp, "net/") && imp != "net/netip" {
				out = append(out, p.ImportPath+" imports "+imp)
			}
		default:
			out = append(out, p.ImportPath+" imports "+imp+", which the resolver may not use")
		}
	}
	for _, dep := range p.Deps {
		if slices.Contains(deniedAnywhere, dep) {
			out = append(out, p.ImportPath+" depends on "+dep)
		}
	}
	return out
}

// TestResolverImports: the resolver imports only the standard library without the packages that dial, listen,
// execute, speak TLS or read files, and nothing of those anywhere in its closure.
func TestResolverImports(t *testing.T) {
	packages := goList(t, module+"/resolver/...")
	if len(packages) == 0 {
		t.Fatal("go list found no resolver package")
	}
	for _, p := range packages {
		for _, v := range violations(p) {
			t.Error(v)
		}
	}
	// The rules bite: the DoH client dials (through the tunnel) and speaks TLS.
	for _, p := range goList(t, module+"/doh") {
		if len(violations(p)) == 0 {
			t.Errorf("%s passes the resolver's import rules", p.ImportPath)
		}
	}
}
