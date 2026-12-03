package cuventls

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestUpstreamUnchanged fails when the toolchain's crypto/tls (or the TLS
// 1.2/1.3 key schedules this fork copies) differs from the sources the fork
// was made from (UPSTREAM.txt). A Go security release that touches crypto/tls
// therefore fails CI until the fork is redone (CUVEN.md, "Updating").
func TestUpstreamUnchanged(t *testing.T) {
	f, err := os.Open("UPSTREAM.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	root := runtime.GOROOT()
	if root == "" {
		t.Skip("no GOROOT")
	}
	scanner := bufio.NewScanner(f)
	n := 0
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		sum, name, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("bad line %q", line)
		}
		path := filepath.Join(root, "src", "crypto", "tls", name)
		if rest, ok := strings.CutPrefix(name, "internal/fips140/"); ok {
			path = filepath.Join(root, "src", "crypto", "internal", "fips140", rest)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (crypto/tls changed upstream: redo the fork)", name, err)
		}
		got := sha256.Sum256(data)
		if hex.EncodeToString(got[:]) != sum {
			t.Errorf("%s changed upstream (toolchain %s): redo the fork, see CUVEN.md", name, runtime.Version())
		}
		n++
	}
	if n < 20 {
		t.Fatalf("only %d upstream files listed", n)
	}
}
