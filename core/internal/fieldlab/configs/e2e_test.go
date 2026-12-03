//go:build fieldlab

package configs

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The end-to-end check of every configuration, on Linux as root with FIELDLAB_BIN naming a directory of the pinned
// binaries (by their versions.txt names): two network namespaces on a veth pair, the lab site in the server's, each
// protocol's server and client, and one fetch of the target through the tunnel. FIELDLAB_ONLY=a,b limits the
// protocols; FIELDLAB_KEEP=DIR keeps each render and its logs.
func TestEndToEnd(t *testing.T) {
	bin := os.Getenv("FIELDLAB_BIN")
	if bin == "" || os.Geteuid() != 0 {
		t.Skip("set FIELDLAB_BIN (a directory of the lab binaries) and run as root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 is not installed")
	}
	site := BuildSite(t)
	for _, p := range Selected() {
		t.Run(string(p), func(t *testing.T) {
			if p == Naive && !fileExists(filepath.Join(bin, "naive")) {
				t.Skip("no naive binary (its release asset cannot be fetched in this container)")
			}
			lab := DefaultLab(t.TempDir())
			lab.UpMbps, lab.DownMbps = 1000, 1000 // an unshaped veth
			if keep := os.Getenv("FIELDLAB_KEEP"); keep != "" {
				lab.Dir = filepath.Join(keep, string(p))
				os.RemoveAll(lab.Dir)
				os.MkdirAll(lab.Dir, 0o755)
			}
			setup, err := Render(p, lab)
			if err != nil {
				t.Fatal(err)
			}
			n, err := NewNet(lab, bin)
			if err != nil {
				t.Fatal(err)
			}
			defer n.Close()
			if err := StartSite(n, site); err != nil {
				t.Fatal(err)
			}
			if err := n.RunSide("server", "server", setup.Server, filepath.Join(lab.Dir, "run-server")); err != nil {
				t.Fatal(err)
			}
			if err := n.RunSide("client", "client", setup.Client, filepath.Join(lab.Dir, "run-client")); err != nil {
				t.Fatal(err)
			}
			body, err := n.Fetch(setup.Access, "/")
			if err != nil || !bytes.Contains(body, []byte("Field lab")) {
				t.Fatalf("fetch through %s: %v\n%s", p, err, body)
			}
			// The request must have crossed the tunnel: a proxy's server fetches from its own address, the WireGuard
			// family's from the client's tunnel address; the client's lab address would be a direct request.
			want := lab.ServerIP
			if setup.Access.SOCKS == "" {
				want = lab.TunnelClientIP
			}
			if via, err := n.Via(setup.Access); err != nil || via != want {
				t.Fatalf("%s: the request came from %q, want %s (through the tunnel): %v", p, via, want, err)
			}
		})
	}
}

// Selected returns the protocols FIELDLAB_ONLY names, or all.
func Selected() []Protocol {
	only := os.Getenv("FIELDLAB_ONLY")
	if only == "" {
		return All
	}
	var out []Protocol
	for _, p := range strings.Split(only, ",") {
		out = append(out, Protocol(p))
	}
	return out
}

// BuildSite builds configs/site for a test.
func BuildSite(t *testing.T) string {
	t.Helper()
	site := filepath.Join(t.TempDir(), "site")
	if out, err := exec.Command("go", "build", "-tags", "fieldlab", "-o", site, "./site").CombinedOutput(); err != nil {
		t.Fatalf("build the site: %v\n%s", err, out)
	}
	return site
}
