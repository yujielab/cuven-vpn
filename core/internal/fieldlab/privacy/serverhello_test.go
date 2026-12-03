//go:build fieldlab

package privacy

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// TestServerGroupsFromRuns reads the ServerHello groups of TestMeasure's kept captures (FIELDLAB_OUT/runs) and logs
// them; it checks nothing when the captures are absent.
func TestServerGroupsFromRuns(t *testing.T) {
	out := os.Getenv("FIELDLAB_OUT")
	files, _ := filepath.Glob(filepath.Join(out, "runs", "*-default", "client.pcap"))
	if len(files) == 0 {
		t.Skip("no captures")
	}
	server := netip.MustParseAddrPort("10.200.0.1:443")
	for _, f := range files {
		packets, err := ReadPcap(f)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, g := range ServerGroups(packets, server) {
			names = append(names, groupName(g))
		}
		t.Logf("%s: %v", filepath.Base(filepath.Dir(f)), names)
	}
}
