//go:build fieldlab && advlab && linux

package speed

import (
	"slices"
	"testing"
)

// The fair cost cell's pinning: a client process gets the last ClientCPUs of the rows' CPUs and GOMAXPROCS on its
// command line; off, the command line is NamespaceArgs's.
func TestPinClient(t *testing.T) {
	oldRows, oldN := RowCPUs, ClientCPUs
	t.Cleanup(func() { RowCPUs, ClientCPUs = oldRows, oldN })
	RowCPUs = "4,5,6,7"
	a := NamespaceArgs("fl-c", "/bin/client", "-x")
	ClientCPUs = 0
	if got := pinClient(slices.Clone(a)); !slices.Equal(got, a) {
		t.Fatalf("off: %q", got)
	}
	ClientCPUs = 2
	want := []string{"taskset", "-c", "6,7", "env", "GOMAXPROCS=2", "ip", "netns", "exec", "fl-c", "/bin/client", "-x"}
	if got := pinClient(slices.Clone(a)); !slices.Equal(got, want) {
		t.Fatalf("pinned: %q", got)
	}
	RowCPUs = ""
	got := pinClient([]string{"ip", "netns", "exec", "fl-c", "/bin/client"})
	if got[0] != "taskset" && got[0] != "env" || !slices.Contains(got, "GOMAXPROCS=2") || got[len(got)-1] != "/bin/client" {
		t.Fatalf("no split: %q", got)
	}
}
